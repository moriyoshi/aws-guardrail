"""Integration tests for the mock STS endpoint (AssumeRoleWithWebIdentity).

Tests the full flow:
1. Mock OIDC provider serves discovery + JWKS
2. Proxy with STS auth config routes AssumeRoleWithWebIdentity to mock STS
3. Mock STS validates JWT, returns temporary credentials
4. Client uses temp credentials for subsequent AWS calls through the proxy
"""

from __future__ import annotations

import base64
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Any
from xml.etree import ElementTree

import boto3
import pytest
import requests
from botocore.exceptions import ClientError
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from conftest import GuardrailStarter, PolicyDict, parse_audit_log

# ---------------------------------------------------------------------------
# JWT / OIDC helpers
# ---------------------------------------------------------------------------


def _b64url(data: bytes) -> str:
    """Base64url encode without padding."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_uint(n: int) -> str:
    """Encode a big integer as base64url (no padding), big-endian, no leading zeros."""
    length = (n.bit_length() + 7) // 8
    return _b64url(n.to_bytes(length, byteorder="big"))


def generate_rsa_keypair() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def create_jwt(key: rsa.RSAPrivateKey, kid: str, claims: dict[str, Any]) -> str:
    """Create a RS256-signed JWT."""
    header = json.dumps({"alg": "RS256", "kid": kid, "typ": "JWT"}).encode()
    payload = json.dumps(claims).encode()
    signing_input = _b64url(header) + "." + _b64url(payload)
    signature = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + _b64url(signature)


def jwks_from_key(key: rsa.RSAPrivateKey, kid: str) -> dict[str, Any]:
    """Build a JWKS document from an RSA private key."""
    pub = key.public_key().public_numbers()
    return {
        "keys": [
            {
                "kty": "RSA",
                "alg": "RS256",
                "kid": kid,
                "use": "sig",
                "n": _b64url_uint(pub.n),
                "e": _b64url_uint(pub.e),
            }
        ]
    }


# ---------------------------------------------------------------------------
# Mock OIDC provider
# ---------------------------------------------------------------------------


class MockOIDCProvider:
    """A simple HTTP server that serves OIDC discovery and JWKS endpoints."""

    def __init__(self, key: rsa.RSAPrivateKey, kid: str) -> None:
        self.key = key
        self.kid = kid
        self._server: HTTPServer | None = None
        self._thread: threading.Thread | None = None
        self.url: str = ""

    def start(self) -> None:
        jwks = jwks_from_key(self.key, self.kid)
        provider = self

        class Handler(BaseHTTPRequestHandler):
            def do_GET(self) -> None:
                if self.path == "/.well-known/openid-configuration":
                    body = json.dumps(
                        {
                            "issuer": provider.url,
                            "jwks_uri": provider.url + "/jwks",
                        }
                    ).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                elif self.path == "/jwks":
                    body = json.dumps(jwks).encode()
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json")
                    self.end_headers()
                    self.wfile.write(body)
                else:
                    self.send_error(404)

            def log_message(self, format: str, *args: Any) -> None:
                pass  # suppress logs

        self._server = HTTPServer(("127.0.0.1", 0), Handler)
        port = self._server.server_address[1]
        self.url = f"http://127.0.0.1:{port}"
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()

    def stop(self) -> None:
        if self._server:
            self._server.shutdown()


@pytest.fixture
def oidc_provider() -> MockOIDCProvider:
    """Start a mock OIDC provider with a fresh RSA key."""
    key = generate_rsa_keypair()
    provider = MockOIDCProvider(key, kid="test-key-1")
    provider.start()
    yield provider  # type: ignore[misc]
    provider.stop()


# ---------------------------------------------------------------------------
# Helpers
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

CLIENT_AKID = "AKIATESTCLIENT00001"
CLIENT_SECRET = "testclientsecretkey1234567890abcdef"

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
        "Expiration": creds.findtext(f"{{{STS_NS}}}Expiration", ""),
    }


def call_assume_role_with_web_identity(
    proxy_url: str, token: str, role_arn: str = "arn:aws:iam::123456789012:role/test-role"
) -> requests.Response:
    """Send a raw AssumeRoleWithWebIdentity POST to the proxy."""
    return requests.post(
        proxy_url + "/",
        data={
            "Action": "AssumeRoleWithWebIdentity",
            "Version": "2011-06-15",
            "WebIdentityToken": token,
            "RoleArn": role_arn,
            "RoleSessionName": "integration-test",
        },
        headers={
            "Content-Type": "application/x-www-form-urlencoded",
            "Host": "sts.amazonaws.com",
        },
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestMockSTS:
    """Integration tests for the mock STS endpoint."""

    def test_assume_role_with_web_identity_returns_credentials(
        self,
        guardrail_with_moto: GuardrailStarter,
        oidc_provider: MockOIDCProvider,
    ) -> None:
        """Valid JWT -> STS returns temporary credentials."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": oidc_provider.url, "audience": "test-app"},
                    ],
                },
            },
        )

        token = create_jwt(
            oidc_provider.key,
            oidc_provider.kid,
            {
                "iss": oidc_provider.url,
                "sub": "user@example.com",
                "aud": "test-app",
                "exp": int(time.time()) + 3600,
                "iat": int(time.time()),
            },
        )

        resp = call_assume_role_with_web_identity(ctx["proxy_url"], token)
        assert resp.status_code == 200, f"STS call failed: {resp.text}"

        creds = parse_sts_response(resp.text)
        assert creds["AccessKeyId"].startswith("ASIA"), f"Expected ASIA prefix, got {creds['AccessKeyId']}"
        assert creds["SecretAccessKey"] != ""
        assert creds["SessionToken"] != ""
        assert creds["Expiration"] != ""

    def test_invalid_jwt_rejected(
        self,
        guardrail_with_moto: GuardrailStarter,
        oidc_provider: MockOIDCProvider,
    ) -> None:
        """Invalid JWT -> STS returns 403."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": oidc_provider.url, "audience": "test-app"},
                    ],
                },
            },
        )

        resp = call_assume_role_with_web_identity(ctx["proxy_url"], "not-a-jwt")
        assert resp.status_code == 403
        assert "InvalidIdentityToken" in resp.text

    def test_wrong_audience_rejected(
        self,
        guardrail_with_moto: GuardrailStarter,
        oidc_provider: MockOIDCProvider,
    ) -> None:
        """JWT with wrong audience -> STS returns 403."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": oidc_provider.url, "audience": "correct-app"},
                    ],
                },
            },
        )

        token = create_jwt(
            oidc_provider.key,
            oidc_provider.kid,
            {
                "iss": oidc_provider.url,
                "sub": "user@example.com",
                "aud": "wrong-app",
                "exp": int(time.time()) + 3600,
            },
        )

        resp = call_assume_role_with_web_identity(ctx["proxy_url"], token)
        assert resp.status_code == 403

    def test_temp_creds_usable_for_aws_calls(
        self,
        guardrail_with_moto: GuardrailStarter,
        oidc_provider: MockOIDCProvider,
    ) -> None:
        """Temp credentials from mock STS can be used to make AWS API calls through the proxy."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": oidc_provider.url, "audience": "test-app"},
                    ],
                },
            },
        )

        # Step 1: Get temp creds via STS.
        token = create_jwt(
            oidc_provider.key,
            oidc_provider.kid,
            {
                "iss": oidc_provider.url,
                "sub": "user@example.com",
                "aud": "test-app",
                "exp": int(time.time()) + 3600,
                "iat": int(time.time()),
            },
        )

        resp = call_assume_role_with_web_identity(ctx["proxy_url"], token)
        assert resp.status_code == 200, f"STS call failed: {resp.text}"
        creds = parse_sts_response(resp.text)

        # Step 2: Use temp creds to make an EC2 API call through the proxy.
        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name="ap-northeast-1",
        )
        ec2 = session.client("ec2", endpoint_url=ctx["proxy_url"])
        resp2 = ec2.describe_instances()
        assert resp2["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_temp_creds_policy_enforcement(
        self,
        guardrail_with_moto: GuardrailStarter,
        oidc_provider: MockOIDCProvider,
    ) -> None:
        """Policy enforcement applies to requests made with temp creds."""
        deny_iam_policy: PolicyDict = {
            "statements": [
                {
                    "sid": "allow-ec2",
                    "effect": "Allow",
                    "actions": ["ec2:Describe*"],
                    "resources": ["*"],
                },
                {
                    "sid": "deny-iam-write",
                    "effect": "Deny",
                    "actions": ["iam:Create*"],
                    "resources": ["*"],
                },
            ],
        }

        ctx = guardrail_with_moto(
            policies={"default": deny_iam_policy},
            credential_mode="inject",
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": oidc_provider.url, "audience": "test-app"},
                    ],
                },
            },
        )

        # Get temp creds.
        token = create_jwt(
            oidc_provider.key,
            oidc_provider.kid,
            {
                "iss": oidc_provider.url,
                "sub": "user@example.com",
                "aud": "test-app",
                "exp": int(time.time()) + 3600,
                "iat": int(time.time()),
            },
        )

        resp = call_assume_role_with_web_identity(ctx["proxy_url"], token)
        assert resp.status_code == 200
        creds = parse_sts_response(resp.text)

        session = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name="ap-northeast-1",
        )

        # EC2 Describe should be allowed.
        ec2 = session.client("ec2", endpoint_url=ctx["proxy_url"])
        resp2 = ec2.describe_instances()
        assert resp2["ResponseMetadata"]["HTTPStatusCode"] == 200

        # IAM CreateUser should be denied.
        iam = session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
        with pytest.raises(ClientError) as exc_info:
            iam.create_user(UserName="test-user")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_sts_audit_logging(
        self,
        guardrail_with_moto: GuardrailStarter,
        oidc_provider: MockOIDCProvider,
    ) -> None:
        """Mock STS requests produce a MockSTS audit entry."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            audit_to_file=True,
            authentication={
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": oidc_provider.url, "audience": "test-app"},
                    ],
                },
            },
        )

        token = create_jwt(
            oidc_provider.key,
            oidc_provider.kid,
            {
                "iss": oidc_provider.url,
                "sub": "user@example.com",
                "aud": "test-app",
                "exp": int(time.time()) + 3600,
                "iat": int(time.time()),
            },
        )

        resp = call_assume_role_with_web_identity(ctx["proxy_url"], token)
        assert resp.status_code == 200

        assert ctx["audit_log_path"] is not None
        entries = parse_audit_log(ctx["audit_log_path"], min_entries=1)
        assert len(entries) >= 1

        sts_entries = [e for e in entries if e.get("decision") == "MockSTS"]
        assert len(sts_entries) >= 1, f"Expected MockSTS audit entry, got: {entries}"
        assert "AssumeRoleWithWebIdentity" in sts_entries[0].get("action", "")

    def test_static_client_auth_with_sts(
        self,
        guardrail_with_moto: GuardrailStarter,
        oidc_provider: MockOIDCProvider,
    ) -> None:
        """Static client credentials and STS can coexist."""
        ctx = guardrail_with_moto(
            policies={"default": ALLOW_ALL_POLICY},
            credential_mode="inject",
            authentication={
                "clients": [
                    {
                        "accessKeyId": CLIENT_AKID,
                        "secretAccessKey": CLIENT_SECRET,
                    }
                ],
                "sts": {
                    "enabled": True,
                    "providers": [
                        {"issuer": oidc_provider.url, "audience": "test-app"},
                    ],
                },
            },
        )

        # Static client can make calls.
        session_static = boto3.Session(
            aws_access_key_id=CLIENT_AKID,
            aws_secret_access_key=CLIENT_SECRET,
            region_name="ap-northeast-1",
        )
        ec2_static = session_static.client("ec2", endpoint_url=ctx["proxy_url"])
        resp = ec2_static.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # OIDC client can also get temp creds and make calls.
        token = create_jwt(
            oidc_provider.key,
            oidc_provider.kid,
            {
                "iss": oidc_provider.url,
                "sub": "oidc-user@example.com",
                "aud": "test-app",
                "exp": int(time.time()) + 3600,
                "iat": int(time.time()),
            },
        )

        sts_resp = call_assume_role_with_web_identity(ctx["proxy_url"], token)
        assert sts_resp.status_code == 200
        creds = parse_sts_response(sts_resp.text)

        session_oidc = boto3.Session(
            aws_access_key_id=creds["AccessKeyId"],
            aws_secret_access_key=creds["SecretAccessKey"],
            aws_session_token=creds["SessionToken"],
            region_name="ap-northeast-1",
        )
        ec2_oidc = session_oidc.client("ec2", endpoint_url=ctx["proxy_url"])
        resp2 = ec2_oidc.describe_instances()
        assert resp2["ResponseMetadata"]["HTTPStatusCode"] == 200
