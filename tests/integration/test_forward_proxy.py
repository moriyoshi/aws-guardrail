"""Integration tests for forward proxy mode.

Tests the forward proxy (HTTP_PROXY style) using mode: forward.
No upstream is set -- the proxy forwards to whatever absolute URL the client sends.
Since moto is HTTP, all requests go as plain HTTP through the forward proxy
(no CONNECT), so the proxy can inspect and enforce policies.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import boto3
import botocore.config
import pytest
from botocore.exceptions import ClientError

from conftest import GuardrailStarter, PolicyDict

if TYPE_CHECKING:
    pass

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


def _make_client(
    testing_session: boto3.Session,
    service: str,
    moto_endpoint: str,
    proxy_url: str,
    region_name: str = "ap-northeast-1",
) -> boto3.client:  # type: ignore[type-arg]
    """Create a boto3 client configured to use the forward proxy."""
    proxy_config = botocore.config.Config(
        proxies={"http": proxy_url},
    )
    return testing_session.client(
        service,
        endpoint_url=moto_endpoint,
        region_name=region_name,
        config=proxy_config,
    )


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


class TestForwardProxy:
    """Test forward proxy mode."""

    def test_allow_ec2_through_forward_proxy(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Allow-all -> DescribeInstances through forward proxy succeeds."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY}, mode="forward", tls={"autoGenerate": True})
        ec2 = _make_client(testing_session, "ec2", ctx["moto_endpoint"], ctx["proxy_url"])

        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_deny_ec2_through_forward_proxy(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Deny-all -> 403."""
        ctx = guardrail_with_moto(policies={"default": DENY_ALL_POLICY}, mode="forward", tls={"autoGenerate": True})
        ec2 = _make_client(testing_session, "ec2", ctx["moto_endpoint"], ctx["proxy_url"])

        with pytest.raises(ClientError) as exc_info:
            ec2.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_s3_read_allowed_write_denied(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Read-only policy -> GetObject ok, PutObject 403."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-reads",
                        "effect": "Allow",
                        "actions": ["s3:GetObject", "s3:ListBuckets", "s3:ListObjectsV2", "s3:HeadObject"],
                        "resources": ["*"],
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies, mode="forward", tls={"autoGenerate": True})

        # Create bucket and object via moto directly.
        moto_s3 = testing_session.client("s3", endpoint_url=moto_server)
        try:
            moto_s3.create_bucket(
                Bucket="fwd-test-bucket",
                CreateBucketConfiguration={"LocationConstraint": "ap-northeast-1"},
            )
        except moto_s3.exceptions.BucketAlreadyOwnedByYou:
            pass
        moto_s3.put_object(Bucket="fwd-test-bucket", Key="file.txt", Body=b"forward-proxy-data")

        proxy_s3 = _make_client(testing_session, "s3", ctx["moto_endpoint"], ctx["proxy_url"])

        # Read should work.
        resp = proxy_s3.get_object(Bucket="fwd-test-bucket", Key="file.txt")
        assert resp["Body"].read() == b"forward-proxy-data"

        # Write should be denied.
        with pytest.raises(ClientError) as exc_info:
            proxy_s3.put_object(Bucket="fwd-test-bucket", Key="new.txt", Body=b"nope")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_dynamodb_through_forward_proxy(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Create table via moto, GetItem through forward proxy."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY}, mode="forward", tls={"autoGenerate": True})

        # Create table via moto directly.
        moto_ddb = testing_session.client("dynamodb", endpoint_url=moto_server)
        try:
            moto_ddb.create_table(
                TableName="fwd-table",
                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                AttributeDefinitions=[{"AttributeName": "pk", "AttributeType": "S"}],
                BillingMode="PAY_PER_REQUEST",
            )
        except moto_ddb.exceptions.ResourceInUseException:
            pass
        moto_ddb.put_item(TableName="fwd-table", Item={"pk": {"S": "k1"}, "val": {"S": "v1"}})

        proxy_ddb = _make_client(testing_session, "dynamodb", ctx["moto_endpoint"], ctx["proxy_url"])
        resp = proxy_ddb.get_item(TableName="fwd-table", Key={"pk": {"S": "k1"}})
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert resp["Item"]["val"]["S"] == "v1"

    def test_multi_service_through_forward_proxy(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Multiple services (EC2, IAM) through same forward proxy."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY}, mode="forward", tls={"autoGenerate": True})

        ec2 = _make_client(testing_session, "ec2", ctx["moto_endpoint"], ctx["proxy_url"])
        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        iam = _make_client(testing_session, "iam", ctx["moto_endpoint"], ctx["proxy_url"], region_name="us-east-1")
        resp = iam.list_users()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_region_restriction_through_forward_proxy(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Condition-based region deny works in forward proxy mode."""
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
                        "sid": "deny-non-apne1",
                        "effect": "Deny",
                        "actions": ["*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringNotEquals": {"aws:RequestedRegion": ["ap-northeast-1"]},
                        },
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies, mode="forward", tls={"autoGenerate": True})

        # ap-northeast-1 should work.
        ec2_ap = _make_client(testing_session, "ec2", ctx["moto_endpoint"], ctx["proxy_url"], region_name="ap-northeast-1")
        resp = ec2_ap.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # us-east-1 should be denied.
        ec2_us = _make_client(testing_session, "ec2", ctx["moto_endpoint"], ctx["proxy_url"], region_name="us-east-1")
        with pytest.raises(ClientError) as exc_info:
            ec2_us.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
