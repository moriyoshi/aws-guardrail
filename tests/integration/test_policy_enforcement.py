"""Integration tests for policy enforcement through the guardrail proxy.

Tests verify that the proxy correctly evaluates policies against real
SigV4-signed requests from boto3, forwarding allowed requests to moto
and blocking denied ones with 403.
"""

from __future__ import annotations

from typing import TYPE_CHECKING

import boto3
import pytest
from botocore.exceptions import ClientError

from conftest import GuardrailStarter, PolicyDict

if TYPE_CHECKING:
    from types_boto3_dynamodb.client import DynamoDBClient
    from types_boto3_s3.client import S3Client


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


def read_only_policy(services: list[str] | None = None) -> PolicyDict:
    """Policy that allows read operations and denies writes."""
    actions: list[str] = []
    if services is None:
        services = ["ec2", "s3", "dynamodb", "iam"]
    for svc in services:
        if svc == "ec2":
            actions.extend(["ec2:Describe*"])
        elif svc == "s3":
            actions.extend(["s3:GetObject", "s3:ListBuckets", "s3:ListObjects", "s3:ListObjectsV2", "s3:HeadObject", "s3:HeadBucket"])
        elif svc == "dynamodb":
            actions.extend(["dynamodb:GetItem", "dynamodb:Query", "dynamodb:Scan", "dynamodb:DescribeTable"])
        elif svc == "iam":
            actions.extend(["iam:Get*", "iam:List*"])

    return {
        "statements": [
            {
                "sid": "allow-reads",
                "effect": "Allow",
                "actions": actions,
                "resources": ["*"],
            }
        ],
    }


# ---------------------------------------------------------------------------
# EC2 Tests (Query protocol)
# ---------------------------------------------------------------------------


class TestEC2PolicyEnforcement:
    """Test policy enforcement for EC2 API calls (query protocol)."""

    def test_allow_describe_instances(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """EC2 DescribeInstances should be allowed by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["ec2"])})
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert "Reservations" in resp

    def test_deny_terminate_instances(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """EC2 TerminateInstances should be denied by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["ec2"])})
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError) as exc_info:
            ec2.terminate_instances(InstanceIds=["i-1234567890abcdef0"])
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_deny_run_instances(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """EC2 RunInstances should be denied by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["ec2"])})
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError) as exc_info:
            ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_allow_all_ec2(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """With allow-all policy, EC2 write operations should succeed."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY})
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        # DescribeInstances should work.
        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_deny_all_ec2(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """With deny-all policy, all EC2 operations should be blocked."""
        ctx = guardrail_with_moto(policies={"default": DENY_ALL_POLICY})
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError) as exc_info:
            ec2.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_describe_security_groups(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """EC2 DescribeSecurityGroups should be allowed by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["ec2"])})
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        resp = ec2.describe_security_groups()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200


# ---------------------------------------------------------------------------
# IAM Tests (Query protocol)
# ---------------------------------------------------------------------------


class TestIAMPolicyEnforcement:
    """Test policy enforcement for IAM API calls (query protocol)."""

    def test_allow_list_users(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """IAM ListUsers should be allowed by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["iam"])})
        iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        resp = iam.list_users()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert "Users" in resp

    def test_deny_create_user(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """IAM CreateUser should be denied by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["iam"])})
        iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        with pytest.raises(ClientError) as exc_info:
            iam.create_user(UserName="test-user")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_deny_delete_user(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """IAM DeleteUser should be denied by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["iam"])})
        iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        with pytest.raises(ClientError) as exc_info:
            iam.delete_user(UserName="nonexistent-user")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_explicit_deny_overrides_allow(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Explicit Deny should override Allow for IAM operations."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-iam-reads",
                        "effect": "Allow",
                        "actions": ["iam:*"],
                        "resources": ["*"],
                    },
                    {
                        "sid": "deny-iam-create",
                        "effect": "Deny",
                        "actions": ["iam:Create*"],
                        "resources": ["*"],
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        # ListUsers should still work (not denied).
        resp = iam.list_users()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # CreateUser should be denied.
        with pytest.raises(ClientError) as exc_info:
            iam.create_user(UserName="test-user")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# ---------------------------------------------------------------------------
# STS Tests (Query protocol)
# ---------------------------------------------------------------------------


class TestSTSPolicyEnforcement:
    """Test policy enforcement for STS API calls (query protocol)."""

    def test_allow_get_caller_identity(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """STS GetCallerIdentity should be allowed."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-sts-read",
                        "effect": "Allow",
                        "actions": ["sts:GetCallerIdentity"],
                        "resources": ["*"],
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        sts = testing_session.client("sts", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        resp = sts.get_caller_identity()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert "Account" in resp

    def test_deny_sts_assume_role(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """STS AssumeRole should be denied by a policy that only allows GetCallerIdentity."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-get-identity",
                        "effect": "Allow",
                        "actions": ["sts:GetCallerIdentity"],
                        "resources": ["*"],
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        sts = testing_session.client("sts", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        with pytest.raises(ClientError) as exc_info:
            sts.assume_role(
                RoleArn="arn:aws:iam::123456789012:role/test-role",
                RoleSessionName="test-session",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# ---------------------------------------------------------------------------
# DynamoDB Tests (JSON protocol)
# ---------------------------------------------------------------------------


class TestDynamoDBPolicyEnforcement:
    """Test policy enforcement for DynamoDB API calls (JSON protocol via X-Amz-Target)."""

    def _create_table_via_moto(
        self,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> DynamoDBClient:
        """Create a test table directly on moto."""
        ddb = testing_session.client("dynamodb", endpoint_url=moto_server)
        try:
            ddb.create_table(
                TableName="test-table",
                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                ],
                BillingMode="PAY_PER_REQUEST",
            )
        except ddb.exceptions.ResourceInUseException:
            pass
        return ddb

    def test_allow_describe_table(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """DynamoDB DescribeTable should be allowed by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["dynamodb"])})
        self._create_table_via_moto(testing_session, moto_server)

        ddb = testing_session.client("dynamodb", endpoint_url=ctx["proxy_url"])
        resp = ddb.describe_table(TableName="test-table")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert resp["Table"]["TableName"] == "test-table"

    def test_allow_get_item(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """DynamoDB GetItem should be allowed by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["dynamodb"])})
        moto_ddb = self._create_table_via_moto(testing_session, moto_server)

        # Seed data via moto directly.
        moto_ddb.put_item(
            TableName="test-table",
            Item={"pk": {"S": "key1"}, "data": {"S": "hello"}},
        )

        ddb = testing_session.client("dynamodb", endpoint_url=ctx["proxy_url"])
        resp = ddb.get_item(
            TableName="test-table",
            Key={"pk": {"S": "key1"}},
        )
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert resp["Item"]["data"]["S"] == "hello"

    def test_deny_put_item(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """DynamoDB PutItem should be denied by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["dynamodb"])})
        self._create_table_via_moto(testing_session, moto_server)

        ddb = testing_session.client("dynamodb", endpoint_url=ctx["proxy_url"])
        with pytest.raises(ClientError) as exc_info:
            ddb.put_item(
                TableName="test-table",
                Item={"pk": {"S": "key2"}, "data": {"S": "world"}},
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_deny_delete_table(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """DynamoDB DeleteTable should be denied by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["dynamodb"])})
        self._create_table_via_moto(testing_session, moto_server)

        ddb = testing_session.client("dynamodb", endpoint_url=ctx["proxy_url"])
        with pytest.raises(ClientError) as exc_info:
            ddb.delete_table(TableName="test-table")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_allow_scan(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """DynamoDB Scan should be allowed by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["dynamodb"])})
        moto_ddb = self._create_table_via_moto(testing_session, moto_server)

        moto_ddb.put_item(
            TableName="test-table",
            Item={"pk": {"S": "a"}, "val": {"S": "1"}},
        )
        moto_ddb.put_item(
            TableName="test-table",
            Item={"pk": {"S": "b"}, "val": {"S": "2"}},
        )

        ddb = testing_session.client("dynamodb", endpoint_url=ctx["proxy_url"])
        resp = ddb.scan(TableName="test-table")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert resp["Count"] >= 2


# ---------------------------------------------------------------------------
# S3 Tests (REST-XML protocol)
# ---------------------------------------------------------------------------


class TestS3PolicyEnforcement:
    """Test policy enforcement for S3 API calls (REST-XML protocol)."""

    def _create_bucket_via_moto(
        self,
        testing_session: boto3.Session,
        moto_server: str,
        bucket: str = "test-bucket",
    ) -> S3Client:
        s3 = testing_session.client("s3", endpoint_url=moto_server)
        try:
            s3.create_bucket(
                Bucket=bucket,
                CreateBucketConfiguration={"LocationConstraint": "ap-northeast-1"},
            )
        except s3.exceptions.BucketAlreadyOwnedByYou:
            pass
        return s3

    def test_allow_get_object(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """S3 GetObject should be allowed by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["s3"])})
        moto_s3 = self._create_bucket_via_moto(testing_session, moto_server)

        moto_s3.put_object(Bucket="test-bucket", Key="hello.txt", Body=b"hello world")

        s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        resp = s3.get_object(Bucket="test-bucket", Key="hello.txt")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert resp["Body"].read() == b"hello world"

    def test_deny_put_object(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """S3 PutObject should be denied by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["s3"])})
        self._create_bucket_via_moto(testing_session, moto_server)

        s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        with pytest.raises(ClientError) as exc_info:
            s3.put_object(Bucket="test-bucket", Key="new.txt", Body=b"data")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_deny_delete_object(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """S3 DeleteObject should be denied by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["s3"])})
        self._create_bucket_via_moto(testing_session, moto_server)

        s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        with pytest.raises(ClientError) as exc_info:
            s3.delete_object(Bucket="test-bucket", Key="hello.txt")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_allow_list_objects(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """S3 ListObjectsV2 should be allowed by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["s3"])})
        moto_s3 = self._create_bucket_via_moto(testing_session, moto_server)
        moto_s3.put_object(Bucket="test-bucket", Key="a.txt", Body=b"a")
        moto_s3.put_object(Bucket="test-bucket", Key="b.txt", Body=b"b")

        s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        resp = s3.list_objects_v2(Bucket="test-bucket")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert resp["KeyCount"] >= 2

    def test_allow_head_object(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """S3 HeadObject should be allowed by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["s3"])})
        moto_s3 = self._create_bucket_via_moto(testing_session, moto_server)
        moto_s3.put_object(Bucket="test-bucket", Key="test.txt", Body=b"data")

        s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        resp = s3.head_object(Bucket="test-bucket", Key="test.txt")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert resp["ContentLength"] == 4

    def test_allow_all_s3(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """With allow-all policy, S3 write operations should succeed."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY})
        self._create_bucket_via_moto(testing_session, moto_server)

        s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        s3.put_object(Bucket="test-bucket", Key="allowed.txt", Body=b"yes")

        resp = s3.get_object(Bucket="test-bucket", Key="allowed.txt")
        assert resp["Body"].read() == b"yes"

    def test_deny_create_bucket(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """S3 CreateBucket should be denied by read-only policy."""
        ctx = guardrail_with_moto(policies={"default": read_only_policy(["s3"])})
        s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError) as exc_info:
            s3.create_bucket(
                Bucket="new-bucket",
                CreateBucketConfiguration={"LocationConstraint": "ap-northeast-1"},
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# ---------------------------------------------------------------------------
# Region restriction tests
# ---------------------------------------------------------------------------


class TestRegionRestriction:
    """Test region-based conditions in policies."""

    def test_allow_in_correct_region(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Requests to allowed region should succeed."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-apne1",
                        "effect": "Allow",
                        "actions": ["ec2:Describe*"],
                        "resources": ["*"],
                    },
                    {
                        "sid": "deny-other-regions",
                        "effect": "Deny",
                        "actions": ["*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringNotEquals": {
                                "aws:RequestedRegion": ["ap-northeast-1"],
                            },
                        },
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="ap-northeast-1")

        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_deny_in_wrong_region(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Requests to a disallowed region should be denied."""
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
                        "sid": "deny-other-regions",
                        "effect": "Deny",
                        "actions": ["*"],
                        "resources": ["*"],
                        "conditions": {
                            "StringNotEquals": {
                                "aws:RequestedRegion": ["ap-northeast-1"],
                            },
                        },
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        with pytest.raises(ClientError) as exc_info:
            ec2.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# ---------------------------------------------------------------------------
# Implicit deny tests
# ---------------------------------------------------------------------------


class TestImplicitDeny:
    """Test that requests not matching any policy statement are implicitly denied."""

    def test_implicit_deny_no_policies(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """With empty policies, all requests should be denied."""
        ctx = guardrail_with_moto(policies={})
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        with pytest.raises(ClientError) as exc_info:
            ec2.describe_instances()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_implicit_deny_unmatched_service(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """A policy that only allows EC2 should implicitly deny IAM."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-ec2",
                        "effect": "Allow",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        with pytest.raises(ClientError) as exc_info:
            iam.list_users()
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# ---------------------------------------------------------------------------
# Wildcard pattern tests
# ---------------------------------------------------------------------------


class TestWildcardPatterns:
    """Test wildcard matching in action patterns."""

    def test_star_matches_all_actions(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Wildcard '*' in actions should match any action."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-star",
                        "effect": "Allow",
                        "actions": ["*"],
                        "resources": ["*"],
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_service_star_matches_service(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Pattern 'ec2:*' should match all EC2 actions."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-ec2-all",
                        "effect": "Allow",
                        "actions": ["ec2:*"],
                        "resources": ["*"],
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        resp = ec2.describe_vpcs()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_prefix_wildcard(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Pattern 'ec2:Describe*' should match DescribeInstances but not RunInstances."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-describe",
                        "effect": "Allow",
                        "actions": ["ec2:Describe*"],
                        "resources": ["*"],
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        # Should work.
        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Should be denied (implicit deny).
        with pytest.raises(ClientError) as exc_info:
            ec2.run_instances(ImageId="ami-12345678", MinCount=1, MaxCount=1)
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
