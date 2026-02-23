"""Integration tests for audit log JSONL output.

Verifies that the proxy writes correct structured audit log entries
to a file when audit_to_file=True.
"""

from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError

from conftest import GuardrailStarter, PolicyDict, parse_audit_log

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

DENY_ALL_POLICY: PolicyDict = {
    "statements": [
        {
            "sid": "deny-everything",
            "effect": "Deny",
            "actions": ["*"],
            "resources": ["*"],
        }
    ],
}


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestAuditLogging:
    """Verify audit log JSONL entries are correct."""

    def test_allowed_request_logged(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow-all policy, EC2 DescribeInstances -> audit entry has decision=Allow."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY}, audit_to_file=True)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        assert ctx["audit_log_path"] is not None
        entries = parse_audit_log(ctx["audit_log_path"], min_entries=1)
        assert len(entries) >= 1

        entry = entries[0]
        assert entry["decision"] == "Allow"
        assert entry["action"] == "ec2:DescribeInstances"
        assert entry["statusCode"] == 200
        assert entry["timestamp"] != ""

    def test_denied_request_logged(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Deny-all policy -> entry has decision=Deny, statusCode=403."""
        ctx = guardrail_with_moto(policies={"default": DENY_ALL_POLICY}, audit_to_file=True)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError):
            ec2.describe_instances()

        assert ctx["audit_log_path"] is not None
        entries = parse_audit_log(ctx["audit_log_path"], min_entries=1)
        assert len(entries) >= 1

        entry = entries[0]
        assert entry["decision"] == "Deny"
        assert entry["statusCode"] == 403

    def test_implicit_deny_logged(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Empty policies -> entry has decision=ImplicitDeny."""
        ctx = guardrail_with_moto(policies={}, audit_to_file=True)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError):
            ec2.describe_instances()

        assert ctx["audit_log_path"] is not None
        entries = parse_audit_log(ctx["audit_log_path"], min_entries=1)
        assert len(entries) >= 1

        entry = entries[0]
        assert entry["decision"] == "ImplicitDeny"

    def test_statement_id_in_log(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Deny with sid: 'block-ec2' -> statementId=block-ec2 in entry."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "block-ec2",
                        "effect": "Deny",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies, audit_to_file=True)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError):
            ec2.describe_instances()

        assert ctx["audit_log_path"] is not None
        entries = parse_audit_log(ctx["audit_log_path"], min_entries=1)
        assert len(entries) >= 1
        assert entries[0]["statementId"] == "block-ec2"

    def test_multiple_requests_logged(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """3 different service calls -> 3 entries with correct service/action."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY}, audit_to_file=True)

        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])
        ec2.describe_instances()

        iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
        iam.list_users()

        sts = testing_session.client("sts", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
        sts.get_caller_identity()

        assert ctx["audit_log_path"] is not None
        entries = parse_audit_log(ctx["audit_log_path"], min_entries=3)
        assert len(entries) >= 3

        actions = [e["action"] for e in entries]
        assert "ec2:DescribeInstances" in actions
        assert "iam:ListUsers" in actions
        assert "sts:GetCallerIdentity" in actions

    def test_all_required_fields_present(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """One allowed request -> assert all required fields are non-empty."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY}, audit_to_file=True)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        ec2.describe_instances()

        assert ctx["audit_log_path"] is not None
        entries = parse_audit_log(ctx["audit_log_path"], min_entries=1)
        assert len(entries) >= 1

        entry = entries[0]
        required_fields = ["timestamp", "service", "region", "action", "decision", "host", "method", "path", "statusCode"]
        for field in required_fields:
            assert field in entry, f"Missing field: {field}"
            assert entry[field] != "" and entry[field] != 0, f"Empty field: {field}={entry[field]}"

    def test_approval_not_configured_error_logged(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """RequireApproval policy + approval disabled -> entry has error field."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "approve-ec2",
                        "effect": "RequireApproval",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(
            policies=policies,
            approval={"enabled": False},
            audit_to_file=True,
        )
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError):
            ec2.describe_instances()

        assert ctx["audit_log_path"] is not None
        entries = parse_audit_log(ctx["audit_log_path"], min_entries=1)
        assert len(entries) >= 1
        assert "error" in entries[0]
        assert "approval required but not configured" in entries[0]["error"]
