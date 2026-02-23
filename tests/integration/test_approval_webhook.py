"""Integration tests for webhook approval workflow.

Starts an in-process HTTP server as the webhook endpoint.
Uses RequireApproval effect.
"""

from __future__ import annotations

import json
import time
from collections.abc import Iterator
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, HTTPServer
from threading import Thread
from typing import Any, Callable

import boto3
import pytest
from botocore.exceptions import ClientError

from conftest import GuardrailStarter, PolicyDict, find_free_port

# ---------------------------------------------------------------------------
# Webhook server helper
# ---------------------------------------------------------------------------


class _WebhookHandler(BaseHTTPRequestHandler):
    response_fn: Callable[[dict[str, Any]], dict[str, Any]]
    received: list[dict[str, Any]]

    def do_POST(self) -> None:
        content_length = int(self.headers.get("Content-Length", 0))
        body = self.rfile.read(content_length)
        payload = json.loads(body)
        self.server.received.append(payload)  # type: ignore[attr-defined]

        result = self.server.response_fn(payload)  # type: ignore[attr-defined]
        response_body = json.dumps(result).encode()

        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(response_body)))
        self.end_headers()
        self.wfile.write(response_body)

    def log_message(self, format: str, *args: Any) -> None:
        pass  # Suppress HTTP server logs.


@contextmanager
def webhook_server(
    response_fn: Callable[[dict[str, Any]], dict[str, Any]],
) -> Iterator[tuple[str, list[dict[str, Any]]]]:
    """Start a webhook HTTP server. Yields (url, received_payloads)."""
    port = find_free_port()
    server = HTTPServer(("127.0.0.1", port), _WebhookHandler)
    server.response_fn = response_fn  # type: ignore[attr-defined]
    server.received = []  # type: ignore[attr-defined]

    thread = Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{port}", server.received  # type: ignore[attr-defined]
    finally:
        server.shutdown()


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


REQUIRE_APPROVAL_ALL: PolicyDict = {
    "statements": [
        {
            "sid": "approve-all",
            "effect": "RequireApproval",
            "actions": ["*"],
            "resources": ["*"],
        }
    ],
}


class TestApprovalWebhook:
    """Test webhook approval workflow."""

    def test_webhook_approves_request(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Webhook returns approved: true -> EC2 DescribeInstances succeeds."""
        with webhook_server(lambda _: {"approved": True}) as (url, _):
            ctx = guardrail_with_moto(
                policies={"default": REQUIRE_APPROVAL_ALL},
                approval={"enabled": True, "method": "webhook", "webhookUrl": url, "timeout": "10s"},
            )
            ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

            resp = ec2.describe_instances()
            assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_webhook_denies_request(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Webhook returns approved: false -> 403."""
        with webhook_server(lambda _: {"approved": False}) as (url, _):
            ctx = guardrail_with_moto(
                policies={"default": REQUIRE_APPROVAL_ALL},
                approval={"enabled": True, "method": "webhook", "webhookUrl": url, "timeout": "10s"},
            )
            ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

            with pytest.raises(ClientError) as exc_info:
                ec2.describe_instances()
            assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_webhook_receives_correct_payload(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Capture webhook payload -> assert fields present and correct."""
        with webhook_server(lambda _: {"approved": True}) as (url, received):
            ctx = guardrail_with_moto(
                policies={"default": REQUIRE_APPROVAL_ALL},
                approval={"enabled": True, "method": "webhook", "webhookUrl": url, "timeout": "10s"},
            )
            ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])
            ec2.describe_instances()

            assert len(received) >= 1
            payload = received[0]
            assert payload["service"] == "ec2"
            assert payload["action"] == "ec2:DescribeInstances"
            assert payload["region"] == "ap-northeast-1"
            assert "method" in payload
            assert "path" in payload

    def test_allow_policy_bypasses_webhook(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow for EC2, RequireApproval for IAM -> EC2 reads don't hit webhook, IAM does."""
        policies: dict[str, PolicyDict] = {
            "allow-ec2": {
                "statements": [
                    {
                        "sid": "allow-ec2",
                        "effect": "Allow",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                    }
                ],
            },
            "approve-iam": {
                "statements": [
                    {
                        "sid": "approve-iam",
                        "effect": "RequireApproval",
                        "actions": ["iam:*"],
                        "resources": ["*"],
                    }
                ],
            },
            "default": {"include": ["allow-ec2", "approve-iam"]},
        }
        with webhook_server(lambda _: {"approved": True}) as (url, received):
            ctx = guardrail_with_moto(
                policies=policies,
                approval={"enabled": True, "method": "webhook", "webhookUrl": url, "timeout": "10s"},
            )
            ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

            # EC2 should succeed without webhook (only Allow matches).
            resp = ec2.describe_instances()
            assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

            # The webhook should not have been called for EC2.
            ec2_calls = [r for r in received if r["service"] == "ec2"]
            assert len(ec2_calls) == 0

            # IAM should go through webhook (RequireApproval matches).
            iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
            iam.list_users()

            iam_calls = [r for r in received if r["service"] == "iam"]
            assert len(iam_calls) == 1

    def test_explicit_deny_overrides_require_approval(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Deny for TerminateInstances + RequireApproval for ec2:*
        -> TerminateInstances denied without webhook call."""
        policies: dict[str, PolicyDict] = {
            "approve-ec2": {
                "statements": [
                    {
                        "sid": "approve-all-ec2",
                        "effect": "RequireApproval",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                    }
                ],
            },
            "deny-terminate": {
                "statements": [
                    {
                        "sid": "deny-terminate",
                        "effect": "Deny",
                        "actions": ["ec2:TerminateInstances"],
                        "resources": ["*"],
                    }
                ],
            },
            "default": {"include": ["approve-ec2", "deny-terminate"]},
        }
        with webhook_server(lambda _: {"approved": True}) as (url, received):
            ctx = guardrail_with_moto(
                policies=policies,
                approval={"enabled": True, "method": "webhook", "webhookUrl": url, "timeout": "10s"},
            )
            ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

            with pytest.raises(ClientError) as exc_info:
                ec2.terminate_instances(InstanceIds=["i-1234567890abcdef0"])
            assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

            # Webhook should not have been called.
            terminate_calls = [r for r in received if "TerminateInstances" in r.get("action", "")]
            assert len(terminate_calls) == 0

    def test_webhook_timeout_causes_deny(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Webhook sleeps 3s, approval timeout 1s -> 403."""

        def slow_response(_: dict[str, Any]) -> dict[str, Any]:
            time.sleep(3)
            return {"approved": True}

        with webhook_server(slow_response) as (url, _):
            ctx = guardrail_with_moto(
                policies={"default": REQUIRE_APPROVAL_ALL},
                approval={"enabled": True, "method": "webhook", "webhookUrl": url, "timeout": "1s"},
            )
            ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

            with pytest.raises(ClientError) as exc_info:
                ec2.describe_instances()
            assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
