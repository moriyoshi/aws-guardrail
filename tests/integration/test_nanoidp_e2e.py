"""E2E integration tests using nanoidp as a real OIDC Identity Provider.

Unlike test_mock_sts.py (which uses a minimal hand-rolled OIDC mock),
these tests exercise the full OIDC flow with a real IdP implementation:
  nanoidp issues JWTs -> proxy validates via OIDC discovery + JWKS ->
  mock STS exchanges JWT for temp credentials -> proxy re-signs requests
"""

from __future__ import annotations

import socket
import tempfile
import threading
from collections.abc import Iterator
from pathlib import Path
from typing import Any
from xml.etree import ElementTree

import boto3
import pytest
import requests
import yaml
from botocore.exceptions import ClientError
from werkzeug.serving import make_server

from conftest import GuardrailStarter, PolicyDict, parse_audit_log, wait_for_port

# ---------------------------------------------------------------------------
# nanoidp fixture
# ---------------------------------------------------------------------------


class NanoIDPServer:
    """Wraps a nanoidp Flask app running on a random port."""

    def __init__(self, url: str) -> None:
        self.url = url


@pytest.fixture(scope="module")
def nanoidp_server() -> Iterator[NanoIDPServer]:
    """Start a nanoidp OIDC provider on a random port."""
    from nanoidp.app import create_app

    tmpdir = tempfile.mkdtemp(prefix="nanoidp-test-")
    config_dir = Path(tmpdir)

    # Keys directory (nanoidp auto-generates RSA keys on startup)
    keys_dir = config_dir / "keys"
    keys_dir.mkdir()

    # Pick a random port
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        s.bind(("127.0.0.1", 0))
        _, port = s.getsockname()

    issuer = f"http://127.0.0.1:{port}"

    settings: dict[str, Any] = {
        "server": {"host": "127.0.0.1", "port": port},
        "oauth": {
            "issuer": issuer,
            "audience": "test-app",
            "token_expiry_minutes": 60,
            "clients": [
                {
                    "client_id": "test-client",
                    "client_secret": "test-secret",
                    "description": "Integration test client",
                },
            ],
        },
        "jwt": {"algorithm": "RS256", "keys_dir": str(keys_dir)},
        "session": {"secret_key": "test-session-secret"},
        "logging": {
            "level": "WARNING",
            "verbose_logging": False,
            "log_token_requests": False,
        },
    }

    users: dict[str, Any] = {
        "default_user": "testuser",
        "users": {
            "testuser": {
                "password": "testpass",
                "email": "testuser@example.com",
                "roles": ["USER"],
                "tenant": "default",
            },
        },
    }

    with open(config_dir / "settings.yaml", "w") as f:
        yaml.dump(settings, f)
    with open(config_dir / "users.yaml", "w") as f:
        yaml.dump(users, f)

    app = create_app(config_dir=str(config_dir))
    srv = make_server("127.0.0.1", port, app)
    thread = threading.Thread(target=srv.serve_forever, daemon=True)
    thread.start()

    wait_for_port(port, timeout=5.0)

    yield NanoIDPServer(url=issuer)

    srv.shutdown()


def get_token(nanoidp_url: str, grant_type: str = "client_credentials", **kwargs: str) -> str:
    """Obtain a JWT access token from nanoidp."""
    data: dict[str, str] = {"grant_type": grant_type, **kwargs}
    resp = requests.post(
        f"{nanoidp_url}/token",
        data=data,
        auth=("test-client", "test-secret"),
    )
    assert resp.status_code == 200, f"nanoidp /token failed ({resp.status_code}): {resp.text}"
    return resp.json()["access_token"]


# ---------------------------------------------------------------------------
# Shared helpers
# ---------------------------------------------------------------------------

ALLOW_ALL_POLICY: PolicyDict = {
    "statements": [
        {
            "sid": "allow-everything",
            "effect": "Allow",
            "actions": ["*"],
            "resources": ["*"],
        }
    ],
}

STS_NS = "https://sts.amazonaws.com/doc/2011-06-15/"


def parse_sts_response(xml_text: str) -> dict[str, str]:
    """Extract credentials from STS AssumeRoleWithWebIdentity XML response."""
    root = ElementTree.fromstring(xml_text)
    result = root.find(f"{{{STS_NS}}}AssumeRoleWithWebIdentityResult")
    assert result is not None, f"Missing AssumeRoleWithWebIdentityResult in:\n{xml_text}"
    creds = result.find(f"{{{STS_NS}}}Credentials")
    assert creds is not None, f"Missing Credentials in:\n{xml_text}"
    return {
        "AccessKeyId": creds.findtext(f"{{{STS_NS}}}AccessKeyId", ""),
        "SecretAccessKey": creds.findtext(f"{{{STS_NS}}}SecretAccessKey", ""),
        "SessionToken": creds.findtext(f"{{{STS_NS}}}SessionToken", ""),
    }


def assume_role_via_proxy(proxy_url: str, token: str) -> requests.Response:
    """Send AssumeRoleWithWebIdentity to the proxy."""
    return requests.post(
        proxy_url + "/",
        data={
            "Action": "AssumeRoleWithWebIdentity",
            "Version": "2011-06-15",
            "WebIdentityToken": token,
            "RoleArn": "arn:aws:iam::123456789012:role/test-role",
            "RoleSessionName": "e2e-test",
        },
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Host": "sts.amazonaws.com",
        },
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestNanoIDPE2E:
    """E2E tests: nanoidp -> mock STS -> credential injection -> moto backend."""

    def test_client_credentials_flow(
        self,
        guardrail_with_moto: GuardrailStarter,
        nanoidp_server: NanoIDPServer,
    ) -> None:
        """client_credentials grant -> STS -> temp creds -> EC2 call succeeds."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": nanoidp_server.url, "audience": "test-app"},
                    ],
                },
            },
        )

        token = get_token(nanoidp_server.url, grant_type="client_credentials")
        sts_resp = assume_role_via_proxy(ctx["proxy_url"], token)
        assert sts_resp.status_code == 200, f"STS failed: {sts_resp.text}"

        creds = parse_sts_response(sts_resp.text)
        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name="ap-northeast-1",
        )
        ec2 = session.client("ec2", endpoint_url=ctx["proxy_url"])
        result = ec2.describe_vpcs()
        assert result["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_password_grant_flow(
        self,
        guardrail_with_moto: GuardrailStarter,
        nanoidp_server: NanoIDPServer,
    ) -> None:
        """password grant -> STS -> temp creds -> S3 call succeeds."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": nanoidp_server.url, "audience": "test-app"},
                    ],
                },
            },
        )

        token = get_token(
            nanoidp_server.url,
            grant_type="password",
            username="testuser",
            password="testpass",
        )
        sts_resp = assume_role_via_proxy(ctx["proxy_url"], token)
        assert sts_resp.status_code == 200, f"STS failed: {sts_resp.text}"

        creds = parse_sts_response(sts_resp.text)
        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name="ap-northeast-1",
        )
        s3 = session.client("s3", endpoint_url=ctx["proxy_url"])
        result = s3.list_buckets()
        assert result["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_audience_mismatch_rejected(
        self,
        guardrail_with_moto: GuardrailStarter,
        nanoidp_server: NanoIDPServer,
    ) -> None:
        """Token with aud=test-app rejected when proxy expects aud=other-app."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": nanoidp_server.url, "audience": "other-app"},
                    ],
                },
            },
        )

        token = get_token(nanoidp_server.url)
        sts_resp = assume_role_via_proxy(ctx["proxy_url"], token)
        assert sts_resp.status_code == 403

    def test_policy_enforcement_with_nanoidp_creds(
        self,
        guardrail_with_moto: GuardrailStarter,
        nanoidp_server: NanoIDPServer,
    ) -> None:
        """Policy deny rules apply to requests authenticated via nanoidp tokens."""
        policy: PolicyDict = {
            "statements": [
                {
                    "sid": "allow-ec2-read",
                    "effect": "Allow",
                    "actions": ["ec2:Describe*"],
                    "resources": ["*"],
                },
                {
                    "sid": "deny-s3",
                    "effect": "Deny",
                    "actions": ["s3:*"],
                    "resources": ["*"],
                },
            ],
        }

        ctx = guardrail_with_moto(
            policies={"default": policy},
            credential_mode="inject",
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": nanoidp_server.url, "audience": "test-app"},
                    ],
                },
            },
        )

        token = get_token(nanoidp_server.url)
        sts_resp = assume_role_via_proxy(ctx["proxy_url"], token)
        assert sts_resp.status_code == 200
        creds = parse_sts_response(sts_resp.text)

        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name="ap-northeast-1",
        )

        # EC2 allowed
        ec2 = session.client("ec2", endpoint_url=ctx["proxy_url"])
        assert ec2.describe_instances()["ResponseMetadata"]["HTTPStatusCode"] == 200

        # S3 denied
        s3 = session.client("s3", endpoint_url=ctx["proxy_url"])
        with pytest.raises(ClientError) as exc_info:
            s3.list_buckets()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_audit_trail_full_flow(
        self,
        guardrail_with_moto: GuardrailStarter,
        nanoidp_server: NanoIDPServer,
    ) -> None:
        """Full flow produces correct audit entries: MockSTS for token exchange, Allow for API call."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            audit_to_file=True,
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": nanoidp_server.url, "audience": "test-app"},
                    ],
                },
            },
        )

        # Step 1: Token exchange
        token = get_token(nanoidp_server.url)
        sts_resp = assume_role_via_proxy(ctx["proxy_url"], token)
        assert sts_resp.status_code == 200
        creds = parse_sts_response(sts_resp.text)

        # Step 2: API call with temp creds
        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name="ap-northeast-1",
        )
        ec2 = session.client("ec2", endpoint_url=ctx["proxy_url"])
        ec2.describe_instances()

        # Verify audit trail
        assert ctx["audit_log_path"] is not None
        entries = parse_audit_log(ctx["audit_log_path"], min_entries=2)

        sts_entries = [e for e in entries if e.get("decision") == "MockSTS"]
        assert len(sts_entries) >= 1, f"Expected MockSTS audit entry, got decisions: {[e.get('decision') for e in entries]}"

        allow_entries = [e for e in entries if e.get("decision") == "Allow"]
        assert len(allow_entries) >= 1, f"Expected Allow audit entry, got decisions: {[e.get('decision') for e in entries]}"
