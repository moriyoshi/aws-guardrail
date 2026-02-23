"""Integration tests for multiple policy document interactions.

Tests deny-override semantics when multiple policy documents are provided.
"""

from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError

from conftest import GuardrailStarter, PolicyDict


class TestMultiPolicy:
    """Test deny-override semantics with multiple policies."""

    def test_deny_in_second_policy_overrides_allow(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Policy A: Allow ec2:*, Policy B: Deny ec2:DescribeInstances
        -> DescribeInstances denied, DescribeVpcs allowed."""
        policies: dict[str, PolicyDict] = {
            "allow-ec2": {
                "statements": [
                    {
                        "sid": "allow-all-ec2",
                        "effect": "Allow",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                    }
                ],
            },
            "deny-describe-instances": {
                "statements": [
                    {
                        "sid": "deny-di",
                        "effect": "Deny",
                        "actions": ["ec2:DescribeInstances"],
                        "resources": ["*"],
                    }
                ],
            },
            "default": {"include": ["allow-ec2", "deny-describe-instances"]},
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        # DescribeInstances should be denied.
        with pytest.raises(ClientError) as exc_info:
            ec2.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

        # DescribeVpcs should be allowed.
        resp = ec2.describe_vpcs()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_allow_aggregated_across_policies(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Policy A: Allow ec2:*, Policy B: Allow iam:* -> both work."""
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
            "allow-iam": {
                "statements": [
                    {
                        "sid": "allow-iam",
                        "effect": "Allow",
                        "actions": ["iam:*"],
                        "resources": ["*"],
                    }
                ],
            },
            "default": {"include": ["allow-ec2", "allow-iam"]},
        }
        ctx = guardrail_with_moto(policies=policies)

        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])
        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
        resp = iam.list_users()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_three_policies_deny_wins(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """A: Allow *, B: Allow *, C: Deny ec2:* -> EC2 denied, IAM allowed."""
        policies: dict[str, PolicyDict] = {
            "allow-all-1": {
                "statements": [{"sid": "a1", "effect": "Allow", "actions": ["*"], "resources": ["*"]}],
            },
            "allow-all-2": {
                "statements": [{"sid": "a2", "effect": "Allow", "actions": ["*"], "resources": ["*"]}],
            },
            "deny-ec2": {
                "statements": [{"sid": "d1", "effect": "Deny", "actions": ["ec2:*"], "resources": ["*"]}],
            },
            "default": {"include": ["allow-all-1", "allow-all-2", "deny-ec2"]},
        }
        ctx = guardrail_with_moto(policies=policies)

        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])
        with pytest.raises(ClientError) as exc_info:
            ec2.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

        iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
        resp = iam.list_users()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_require_approval_overrides_allow(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """A: Allow ec2:*, B: RequireApproval ec2:*
        -> with approval disabled, EC2 denied."""
        policies: dict[str, PolicyDict] = {
            "allow-ec2": {
                "statements": [{"sid": "a1", "effect": "Allow", "actions": ["ec2:*"], "resources": ["*"]}],
            },
            "require-approval-ec2": {
                "statements": [{"sid": "ra1", "effect": "RequireApproval", "actions": ["ec2:*"], "resources": ["*"]}],
            },
            "default": {"include": ["allow-ec2", "require-approval-ec2"]},
        }
        ctx = guardrail_with_moto(policies=policies, approval={"enabled": False})

        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])
        with pytest.raises(ClientError) as exc_info:
            ec2.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_deny_overrides_require_approval(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """A: RequireApproval ec2:*, B: Deny ec2:TerminateInstances
        -> TerminateInstances gets 403 without needing approver."""
        policies: dict[str, PolicyDict] = {
            "require-approval-ec2": {
                "statements": [{"sid": "ra1", "effect": "RequireApproval", "actions": ["ec2:*"], "resources": ["*"]}],
            },
            "deny-terminate": {
                "statements": [{"sid": "d1", "effect": "Deny", "actions": ["ec2:TerminateInstances"], "resources": ["*"]}],
            },
            "default": {"include": ["require-approval-ec2", "deny-terminate"]},
        }
        ctx = guardrail_with_moto(policies=policies, approval={"enabled": False})

        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])
        with pytest.raises(ClientError) as exc_info:
            ec2.terminate_instances(InstanceIds=["i-1234567890abcdef0"])
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
