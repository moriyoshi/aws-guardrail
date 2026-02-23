"""Integration tests for error handling and edge cases."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import TYPE_CHECKING

import boto3

from conftest import GuardrailStarter, PolicyDict

if TYPE_CHECKING:
    pass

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


class TestEdgeCases:
    """Test error handling and edge cases."""

    def test_concurrent_requests(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """20 concurrent allowed requests via ThreadPoolExecutor -> all succeed."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY})

        def make_request(_: int) -> int:
            ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])
            resp = ec2.describe_instances()
            return resp["ResponseMetadata"]["HTTPStatusCode"]

        with ThreadPoolExecutor(max_workers=10) as executor:
            futures = [executor.submit(make_request, i) for i in range(20)]
            results = [f.result() for f in as_completed(futures)]

        assert all(r == 200 for r in results)
        assert len(results) == 20

    def test_sequential_requests_connection_reuse(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """10 sequential requests -> all succeed (keep-alive handling)."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY})
        ec2 = testing_session.client("ec2", endpoint_url=ctx["proxy_url"])

        for _ in range(10):
            resp = ec2.describe_instances()
            assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

    def test_large_s3_object_near_limit(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """~5MB S3 PutObject + GetObject round-trip through proxy."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY})

        moto_s3 = testing_session.client("s3", endpoint_url=moto_server)
        try:
            moto_s3.create_bucket(
                Bucket="large-edge-test",
                CreateBucketConfiguration={"LocationConstraint": "ap-northeast-1"},
            )
        except moto_s3.exceptions.BucketAlreadyOwnedByYou:
            pass

        # 5MB of data.
        data = b"A" * (5 * 1024 * 1024)

        proxy_s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        proxy_s3.put_object(Bucket="large-edge-test", Key="big.bin", Body=data)

        resp = proxy_s3.get_object(Bucket="large-edge-test", Key="big.bin")
        received = resp["Body"].read()
        assert len(received) == len(data)
        assert received == data

    def test_head_request(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """HeadObject through proxy -> 200 with correct ContentLength, empty body."""
        ctx = guardrail_with_moto(policies={"default": ALLOW_ALL_POLICY})

        moto_s3 = testing_session.client("s3", endpoint_url=moto_server)
        try:
            moto_s3.create_bucket(
                Bucket="head-test",
                CreateBucketConfiguration={"LocationConstraint": "ap-northeast-1"},
            )
        except moto_s3.exceptions.BucketAlreadyOwnedByYou:
            pass
        moto_s3.put_object(Bucket="head-test", Key="doc.txt", Body=b"hello world")

        proxy_s3 = testing_session.client("s3", endpoint_url=ctx["proxy_url"])
        resp = proxy_s3.head_object(Bucket="head-test", Key="doc.txt")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200
        assert resp["ContentLength"] == 11
