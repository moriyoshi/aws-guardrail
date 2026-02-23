"""Integration tests for IAM-style condition operators through the full proxy pipeline."""

from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError

from conftest import GuardrailStarter, PolicyDict


class TestConditions:
    """Test condition operators end-to-end."""

    def test_string_equals_matching_region(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow with StringEquals aws:RequestedRegion [ap-northeast-1] -> allowed."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-apne1",
                        "effect": "Allow",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringEquals": {"aws:RequestedRegion": ["ap-northeast-1"]},
                        },
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="ap-northeast-1")

        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_string_equals_non_matching_region(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Same policy -> us-east-1 implicitly denied (condition doesn't match Allow)."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-apne1",
                        "effect": "Allow",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringEquals": {"aws:RequestedRegion": ["ap-northeast-1"]},
                        },
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        with pytest.raises(ClientError) as exc_info:
            ec2.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_deny_with_string_equals_condition(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow * + Deny with StringEquals region [us-east-1]
        -> us-east-1 denied, ap-northeast-1 allowed."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-all",
                        "effect": "Allow",
                        "actions": ["*"],
                        "resources": ["*"],
                    },
                    {
                        "sid": "deny-use1",
                        "effect": "Deny",
                        "actions": ["*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringEquals": {"aws:RequestedRegion": ["us-east-1"]},
                        },
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)

        # us-east-1 should be denied.
        ec2_use1 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
        with pytest.raises(ClientError) as exc_info:
            ec2_use1.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

        # ap-northeast-1 should be allowed.
        ec2_apne1 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="ap-northeast-1")
        resp = ec2_apne1.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_string_like_wildcard_pattern(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow with StringLike aws:RequestedRegion [ap-*]
        -> ap-northeast-1 allowed, us-east-1 denied."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-ap",
                        "effect": "Allow",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringLike": {"aws:RequestedRegion": ["ap-*"]},
                        },
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)

        # ap-northeast-1 should be allowed.
        ec2_ap = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="ap-northeast-1")
        resp = ec2_ap.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # us-east-1 should be implicitly denied.
        ec2_us = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
        with pytest.raises(ClientError) as exc_info:
            ec2_us.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_string_not_like(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow * + Deny with StringNotLike aws:RequestedRegion [ap-*]
        -> ap-northeast-1 allowed, us-east-1 denied."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-all",
                        "effect": "Allow",
                        "actions": ["*"],
                        "resources": ["*"],
                    },
                    {
                        "sid": "deny-non-ap",
                        "effect": "Deny",
                        "actions": ["*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringNotLike": {"aws:RequestedRegion": ["ap-*"]},
                        },
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)

        # ap-northeast-1 should be allowed (StringNotLike ap-* is false -> Deny doesn't fire).
        ec2_ap = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="ap-northeast-1")
        resp = ec2_ap.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # us-east-1 should be denied (StringNotLike ap-* is true -> Deny fires).
        ec2_us = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
        with pytest.raises(ClientError) as exc_info:
            ec2_us.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_source_ip_equals(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow with StringEquals aws:SourceIP [127.0.0.1]
        -> all test requests allowed (always from localhost)."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-localhost",
                        "effect": "Allow",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringEquals": {"aws:SourceIP": ["127.0.0.1"]},
                        },
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_source_ip_deny_different(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow * + Deny with StringEquals aws:SourceIP [10.0.0.1]
        -> all requests allowed (deny condition can't match 127.0.0.1)."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-all",
                        "effect": "Allow",
                        "actions": ["*"],
                        "resources": ["*"],
                    },
                    {
                        "sid": "deny-other-ip",
                        "effect": "Deny",
                        "actions": ["*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringEquals": {"aws:SourceIP": ["10.0.0.1"]},
                        },
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_unknown_condition_key_fails_closed(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow with StringEquals aws:UnknownKey [x] -> implicit deny."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-unknown",
                        "effect": "Allow",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringEquals": {"aws:UnknownKey": ["x"]},
                        },
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError) as exc_info:
            ec2.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_multiple_conditions_are_anded(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Deny with both region AND sourceIP conditions -> only fires when both match."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-all",
                        "effect": "Allow",
                        "actions": ["*"],
                        "resources": ["*"],
                    },
                    {
                        "sid": "deny-both-match",
                        "effect": "Deny",
                        "actions": ["*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringEquals": {
                                "aws:RequestedRegion": ["us-east-1"],
                                "aws:SourceIP": ["127.0.0.1"],
                            },
                        },
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)

        # us-east-1 from 127.0.0.1: both conditions match -> denied.
        ec2_us = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="us-east-1")
        with pytest.raises(ClientError) as exc_info:
            ec2_us.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

        # ap-northeast-1 from 127.0.0.1: region doesn't match -> Deny doesn't fire.
        ec2_ap = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="ap-northeast-1")
        resp = ec2_ap.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
