"""Integration tests verifying the proxy correctly parses requests across
all supported AWS protocol types (query, ec2, json, rest-json, rest-xml)
and enforces policies on them.
"""

from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError

from conftest import GuardrailStarter, PolicyDict

# ---------------------------------------------------------------------------
# Mixed-service policy: allow reads across services, deny writes
# ---------------------------------------------------------------------------

MIXED_POLICY: PolicyDict = {
    "statements": [
        {
            "sid": "allow-ec2-reads",
            "effect": "Allow",
            "actions": ["ec2:Describe*"],
            "resources": ["*"],
        },
        {
            "sid": "allow-iam-reads",
            "effect": "Allow",
            "actions": ["iam:Get*", "iam:List*"],
            "resources": ["*"],
        },
        {
            "sid": "allow-dynamodb-reads",
            "effect": "Allow",
            "actions": [
                "dynamodb:GetItem",
                "dynamodb:Query",
                "dynamodb:Scan",
                "dynamodb:DescribeTable",
                "dynamodb:ListTables",
            ],
            "resources": ["*"],
        },
        {
            "sid": "allow-s3-reads",
            "effect": "Allow",
            "actions": [
                "s3:GetObject",
                "s3:HeadObject",
                "s3:ListBuckets",
                "s3:ListObjectsV2",
                "s3:ListObjects",
            ],
            "resources": ["*"],
        },
        {
            "sid": "allow-sts",
            "effect": "Allow",
            "actions": ["sts:*"],
            "resources": ["*"],
        },
        {
            "sid": "allow-sqs-reads",
            "effect": "Allow",
            "actions": ["sqs:GetQueueUrl", "sqs:GetQueueAttributes", "sqs:ListQueues"],
            "resources": ["*"],
        },
    ],
}


class TestMultiProtocolEnforcement:
    """Test that the proxy correctly identifies and enforces policies across
    different AWS protocol types in a single test run."""

    def test_ec2_query_protocol(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """EC2 uses ec2query protocol — Action is in POST body."""
        ctx = guardrail_with_moto(policies={"default": MIXED_POLICY})
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = ec2.describe_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            ec2.create_tags(
                Resources=["i-12345"],
                Tags=[{"Key": "Name", "Value": "test"}],
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_iam_query_protocol(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """IAM uses awsQuery protocol — Action is in POST body."""
        ctx = guardrail_with_moto(policies={"default": MIXED_POLICY})
        iam = testing_session.client("iam", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        # Read allowed.
        resp = iam.list_users()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            iam.create_user(UserName="forbidden-user")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_sts_query_protocol(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """STS uses awsQuery protocol."""
        ctx = guardrail_with_moto(policies={"default": MIXED_POLICY})
        sts = testing_session.client("sts", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        resp = sts.get_caller_identity()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert "Account" in resp

    def test_dynamodb_json_protocol(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """DynamoDB uses awsJson1.0 — action in X-Amz-Target header."""
        ctx = guardrail_with_moto(policies={"default": MIXED_POLICY})

        # Setup: create table via moto.
        moto_ddb = testing_session.client("dynamodb", endpoint_url=moto_server)
        try:
            moto_ddb.create_table(
                TableName="proto-test",
                KeySchema=[{"AttributeName": "id", "KeyType": "HASH"}],
                AttributeDefinitions=[
                    {"AttributeName": "id", "AttributeType": "S"},
                ],
                BillingMode="PAY_PER_REQUEST",
            )
        except moto_ddb.exceptions.ResourceInUseException:
            pass

        moto_ddb.put_item(
            TableName="proto-test",
            Item={"id": {"S": "1"}, "name": {"S": "test"}},
        )

        proxy_ddb = testing_session.client("dynamodb", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = proxy_ddb.get_item(
            TableName="proto-test",
            Key={"id": {"S": "1"}},
        )
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert resp["Item"]["name"]["S"] == "test"

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            proxy_ddb.put_item(
                TableName="proto-test",
                Item={"id": {"S": "2"}, "name": {"S": "bad"}},
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_s3_restxml_protocol(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """S3 uses REST-XML — action from HTTP method + URI + query params."""
        ctx = guardrail_with_moto(policies={"default": MIXED_POLICY})

        # Setup: create bucket and object via moto.
        moto_s3 = testing_session.client("s3", endpoint_url=moto_server)
        try:
            moto_s3.create_bucket(
                Bucket="proto-bucket",
                CreateBucketConfiguration={"LocationConstraint": "ap-northeast-1"},
            )
        except moto_s3.exceptions.BucketAlreadyOwnedByYou:
            pass
        moto_s3.put_object(Bucket="proto-bucket", Key="data.bin", Body=b"binary-data")

        proxy_s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = proxy_s3.get_object(Bucket="proto-bucket", Key="data.bin")
        assert resp["Body"].read() == b"binary-data"

        # List allowed.
        list_resp = proxy_s3.list_objects_v2(Bucket="proto-bucket")
        assert list_resp["KeyCount"] == 1

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            proxy_s3.put_object(Bucket="proto-bucket", Key="new.bin", Body=b"nope")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_sqs_query_protocol(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """SQS uses awsQuery protocol."""
        ctx = guardrail_with_moto(policies={"default": MIXED_POLICY})

        # Setup: create queue via moto.
        moto_sqs = testing_session.client("sqs", endpoint_url=moto_server)
        moto_sqs.create_queue(QueueName="test-queue")

        proxy_sqs = testing_session.client("sqs", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = proxy_sqs.list_queues()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied (SendMessage).
        with pytest.raises(ClientError) as exc_info:
            # Get queue URL first (which is allowed).
            url_resp = proxy_sqs.get_queue_url(QueueName="test-queue")
            # Replace the queue URL host with our proxy.
            queue_url = url_resp["QueueUrl"]
            proxy_sqs.send_message(QueueUrl=queue_url, MessageBody="hello")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


class TestDataIntegrity:
    """Test that the proxy forwards data correctly without corruption."""

    def test_large_s3_object(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Large objects should pass through the proxy without corruption."""
        ctx = guardrail_with_moto(
            policies={
                "default": {
                    "statements": [
                        {
                            "sid": "a",
                            "effect": "Allow",
                            "actions": ["*"],
                            "resources": ["*"],
                        }
                    ],
                }
            }
        )

        moto_s3 = testing_session.client("s3", endpoint_url=moto_server)
        try:
            moto_s3.create_bucket(
                Bucket="large-test",
                CreateBucketConfiguration={"LocationConstraint": "ap-northeast-1"},
            )
        except moto_s3.exceptions.BucketAlreadyOwnedByYou:
            pass

        # 1MB of data.
        data = b"X" * (1024 * 1024)
        moto_s3.put_object(Bucket="large-test", Key="big.bin", Body=data)

        proxy_s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        resp = proxy_s3.get_object(Bucket="large-test", Key="big.bin")
        received = resp["Body"].read()
        assert len(received) == len(data)
        assert received == data

    def test_metadata_preservation(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Custom metadata and content-type should be preserved through the proxy."""
        ctx = guardrail_with_moto(
            policies={
                "default": {
                    "statements": [
                        {
                            "sid": "a",
                            "effect": "Allow",
                            "actions": ["*"],
                            "resources": ["*"],
                        }
                    ],
                }
            }
        )

        moto_s3 = testing_session.client("s3", endpoint_url=moto_server)
        try:
            moto_s3.create_bucket(
                Bucket="meta-test",
                CreateBucketConfiguration={"LocationConstraint": "ap-northeast-1"},
            )
        except moto_s3.exceptions.BucketAlreadyOwnedByYou:
            pass

        moto_s3.put_object(
            Bucket="meta-test",
            Key="doc.pdf",
            Body=b"pdf-content",
            ContentType="application/pdf",
            Metadata={"author": "test-user", "version": "1.0"},
        )

        proxy_s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        resp = proxy_s3.head_object(Bucket="meta-test", Key="doc.pdf")
        assert resp["ContentType"] == "application/pdf"
        # Go's net/http canonicalizes header names, so x-amz-meta-author
        # becomes X-Amz-Meta-Author, which boto3 sees as "Author" not "author".
        # Compare metadata case-insensitively.
        meta_lower = {k.lower(): v for k, v in resp["Metadata"].items()}
        assert meta_lower["author"] == "test-user"
        assert meta_lower["version"] == "1.0"
