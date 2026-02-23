"""Integration tests for resource ARN-based policies.

Tests policy evaluation against specific resource ARNs (not just "*").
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


class TestS3ResourcePolicies:
    """Test resource ARN-based policies for S3."""

    def _create_bucket(
        self,
        testing_session: boto3.Session,
        moto_server: str,
        bucket: str,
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

    def test_s3_allow_specific_bucket(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Allow s3:* on arn:aws:s3:::allowed-bucket* -> allowed-bucket works, other-bucket denied."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-specific-bucket",
                        "effect": "Allow",
                        "actions": ["s3:*"],
                        "resources": ["arn:aws:s3:::allowed-bucket*"],
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)

        moto_s3 = self._create_bucket(testing_session, moto_server, "allowed-bucket")
        moto_s3.put_object(Bucket="allowed-bucket", Key="test.txt", Body=b"hello")

        self._create_bucket(testing_session, moto_server, "other-bucket")
        moto_s3.put_object(Bucket="other-bucket", Key="test.txt", Body=b"hello")

        proxy_s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])

        # allowed-bucket should work.
        resp = proxy_s3.list_objects_v2(Bucket="allowed-bucket")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # other-bucket should be denied.
        with pytest.raises(ClientError) as exc_info:
            proxy_s3.list_objects_v2(Bucket="other-bucket")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_s3_allow_object_in_bucket(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Allow s3:GetObject on arn:aws:s3:::my-bucket/* -> GetObject from my-bucket allowed."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-get-from-bucket",
                        "effect": "Allow",
                        "actions": ["s3:GetObject"],
                        "resources": ["arn:aws:s3:::my-bucket/*"],
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)

        moto_s3 = self._create_bucket(testing_session, moto_server, "my-bucket")
        moto_s3.put_object(Bucket="my-bucket", Key="file.txt", Body=b"data")

        self._create_bucket(testing_session, moto_server, "other-bucket")
        moto_s3.put_object(Bucket="other-bucket", Key="file.txt", Body=b"data")

        proxy_s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])

        # GetObject from my-bucket should work.
        resp = proxy_s3.get_object(Bucket="my-bucket", Key="file.txt")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # GetObject from other-bucket should be denied.
        with pytest.raises(ClientError) as exc_info:
            proxy_s3.get_object(Bucket="other-bucket", Key="file.txt")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_s3_deny_specific_bucket(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Allow s3:* on * + Deny s3:* on arn:aws:s3:::forbidden*
        -> forbidden-bucket denied, other buckets allowed."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-all-s3",
                        "effect": "Allow",
                        "actions": ["s3:*"],
                        "resources": ["*"],
                    },
                    {
                        "sid": "deny-forbidden",
                        "effect": "Deny",
                        "actions": ["s3:*"],
                        "resources": ["arn:aws:s3:::forbidden*"],
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies)

        moto_s3 = self._create_bucket(testing_session, moto_server, "forbidden-bucket")
        moto_s3.put_object(Bucket="forbidden-bucket", Key="test.txt", Body=b"data")

        self._create_bucket(testing_session, moto_server, "ok-bucket")
        moto_s3.put_object(Bucket="ok-bucket", Key="test.txt", Body=b"data")

        proxy_s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])

        # forbidden-bucket should be denied.
        with pytest.raises(ClientError) as exc_info:
            proxy_s3.list_objects_v2(Bucket="forbidden-bucket")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

        # ok-bucket should be allowed.
        resp = proxy_s3.list_objects_v2(Bucket="ok-bucket")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200


class TestDynamoDBResourcePolicies:
    """Test resource ARN-based policies for DynamoDB."""

    def _create_table(
        self,
        testing_session: boto3.Session,
        moto_server: str,
        table_name: str,
    ) -> DynamoDBClient:
        ddb = testing_session.client("dynamodb", endpoint_url=moto_server)
        try:
            ddb.create_table(
                TableName=table_name,
                KeySchema=[{"AttributeName": "pk", "KeyType": "HASH"}],
                AttributeDefinitions=[
                    {"AttributeName": "pk", "AttributeType": "S"},
                ],
                BillingMode="PAY_PER_REQUEST",
            )
        except ddb.exceptions.ResourceInUseException:
            pass
        return ddb

    def test_dynamodb_allow_specific_table(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Allow dynamodb:* on specific table ARN -> allowed-table ok, other-table denied."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-specific-table",
                        "effect": "Allow",
                        "actions": ["dynamodb:*"],
                        "resources": ["arn:aws:dynamodb:ap-northeast-1:123456789012:table/allowed-table"],
                    }
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies, account_id="123456789012")

        moto_ddb = self._create_table(testing_session, moto_server, "allowed-table")
        moto_ddb.put_item(TableName="allowed-table", Item={"pk": {"S": "key1"}, "data": {"S": "hello"}})

        self._create_table(testing_session, moto_server, "other-table")
        moto_ddb.put_item(TableName="other-table", Item={"pk": {"S": "key1"}, "data": {"S": "hello"}})

        proxy_ddb = testing_session.client("dynamodb", endpoint_url=ctx["proxy_url"])

        # allowed-table should work.
        resp = proxy_ddb.get_item(TableName="allowed-table", Key={"pk": {"S": "key1"}})
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # other-table should be denied.
        with pytest.raises(ClientError) as exc_info:
            proxy_ddb.get_item(TableName="other-table", Key={"pk": {"S": "key1"}})
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_dynamodb_deny_specific_table(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Allow dynamodb:* on * + Deny on specific table -> that table denied."""
        policies: dict[str, PolicyDict] = {
            "default": {
                "statements": [
                    {
                        "sid": "allow-all-ddb",
                        "effect": "Allow",
                        "actions": ["dynamodb:*"],
                        "resources": ["*"],
                    },
                    {
                        "sid": "deny-specific-table",
                        "effect": "Deny",
                        "actions": ["dynamodb:*"],
                        "resources": ["arn:aws:dynamodb:ap-northeast-1:123456789012:table/forbidden-table"],
                    },
                ],
            }
        }
        ctx = guardrail_with_moto(policies=policies, account_id="123456789012")

        moto_ddb = self._create_table(testing_session, moto_server, "forbidden-table")
        moto_ddb.put_item(TableName="forbidden-table", Item={"pk": {"S": "key1"}, "data": {"S": "hello"}})

        self._create_table(testing_session, moto_server, "ok-table")
        moto_ddb.put_item(TableName="ok-table", Item={"pk": {"S": "key1"}, "data": {"S": "hello"}})

        proxy_ddb = testing_session.client("dynamodb", endpoint_url=ctx["proxy_url"])

        # forbidden-table should be denied.
        with pytest.raises(ClientError) as exc_info:
            proxy_ddb.get_item(TableName="forbidden-table", Key={"pk": {"S": "key1"}})
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

        # ok-table should be allowed.
        resp = proxy_ddb.get_item(TableName="ok-table", Key={"pk": {"S": "key1"}})
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
