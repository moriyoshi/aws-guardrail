"""Integration tests verifying the proxy correctly parses and enforces policies
across ALL moto-supported AWS services, grouped by protocol type.

Each test creates a read-only policy for the target service, verifies that
a read operation is allowed, and that a write operation is denied with 403.
"""

from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError

from conftest import GuardrailStarter, PolicyDict

# ---------------------------------------------------------------------------
# Helper: build a read-only policy for a given service
# ---------------------------------------------------------------------------


def read_only_policy(service: str, read_actions: list[str], write_actions: list[str] | None = None) -> PolicyDict:
    """Build a policy that allows specific read actions for a service."""
    return {
        "statements": [
            {
                "sid": f"allow-{service}-reads",
                "effect": "Allow",
                "actions": read_actions,
                "resources": ["*"],
            },
        ],
    }


def allow_all_policy() -> PolicyDict:
    return {
        "statements": [
            {"sid": "a", "effect": "Allow", "actions": ["*"], "resources": ["*"]},
        ],
    }


# ===========================================================================
# QUERY PROTOCOL SERVICES
# ===========================================================================


class TestQueryProtocol:
    """Services using awsQuery protocol — Action is in POST body."""

    def test_sns(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """SNS uses awsQuery protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "sns",
                    ["sns:ListTopics", "sns:GetTopicAttributes"],
                )
            }
        )
        sns = testing_session.client("sns", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = sns.list_topics()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            sns.create_topic(Name="test-topic")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_autoscaling(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Auto Scaling uses awsQuery protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "autoscaling",
                    ["autoscaling:Describe*"],
                )
            }
        )
        asg = testing_session.client("autoscaling", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = asg.describe_auto_scaling_groups()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            asg.create_launch_configuration(
                LaunchConfigurationName="test-lc",
                ImageId="ami-12345678",
                InstanceType="t2.micro",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_cloudformation(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """CloudFormation uses awsQuery protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "cloudformation",
                    ["cloudformation:List*", "cloudformation:Describe*"],
                )
            }
        )
        cfn = testing_session.client("cloudformation", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = cfn.list_stacks()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            cfn.create_stack(
                StackName="test-stack",
                TemplateBody='{"AWSTemplateFormatVersion":"2010-09-09","Resources":{}}',
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_elasticache(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """ElastiCache uses awsQuery protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "elasticache",
                    ["elasticache:Describe*"],
                )
            }
        )
        ec = testing_session.client("elasticache", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = ec.describe_cache_clusters()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            ec.create_cache_cluster(
                CacheClusterId="test-cluster",
                Engine="redis",
                CacheNodeType="cache.t2.micro",
                NumCacheNodes=1,
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_elb(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """ELB (Classic) uses awsQuery protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "elasticloadbalancing",
                    ["elasticloadbalancing:Describe*"],
                )
            }
        )
        elb = testing_session.client("elb", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = elb.describe_load_balancers()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            elb.create_load_balancer(
                LoadBalancerName="test-lb",
                Listeners=[
                    {
                        "Protocol": "HTTP",
                        "LoadBalancerPort": 80,
                        "InstanceProtocol": "HTTP",
                        "InstancePort": 80,
                    }
                ],
                AvailabilityZones=["ap-northeast-1a"],
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_rds(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """RDS uses awsQuery protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "rds",
                    ["rds:Describe*"],
                )
            }
        )
        rds = testing_session.client("rds", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = rds.describe_db_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            rds.create_db_instance(
                DBInstanceIdentifier="test-db",
                DBInstanceClass="db.t2.micro",
                Engine="mysql",
                MasterUsername="admin",
                MasterUserPassword="password",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_redshift(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Redshift uses awsQuery protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "redshift",
                    ["redshift:Describe*"],
                )
            }
        )
        rs = testing_session.client("redshift", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = rs.describe_clusters()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            rs.create_cluster(
                ClusterIdentifier="test-cluster",
                NodeType="dc2.large",
                MasterUsername="admin",
                MasterUserPassword="Password1!",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_elasticbeanstalk(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Elastic Beanstalk uses awsQuery protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "elasticbeanstalk",
                    ["elasticbeanstalk:Describe*", "elasticbeanstalk:List*"],
                )
            }
        )
        eb = testing_session.client("elasticbeanstalk", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = eb.describe_applications()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            eb.create_application(ApplicationName="test-app")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# ===========================================================================
# JSON 1.0 PROTOCOL SERVICES
# ===========================================================================


class TestJson10Protocol:
    """Services using awsJson1.0 — action in X-Amz-Target header."""

    def test_kms(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """KMS uses awsJson1.0 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "kms",
                    ["kms:ListKeys", "kms:ListAliases", "kms:DescribeKey"],
                )
            }
        )
        kms = testing_session.client("kms", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = kms.list_keys()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            kms.create_key(Description="test-key")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_stepfunctions(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Step Functions uses awsJson1.0 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "states",
                    ["states:List*", "states:Describe*"],
                )
            }
        )
        sfn = testing_session.client("stepfunctions", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = sfn.list_state_machines()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            sfn.create_state_machine(
                name="test-sm",
                definition='{"StartAt":"Pass","States":{"Pass":{"Type":"Pass","End":true}}}',
                roleArn="arn:aws:iam::123456789012:role/test",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_swf(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """SWF uses awsJson1.0 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "swf",
                    ["swf:Describe*", "swf:List*"],
                )
            }
        )
        # Setup: register domain via moto so describe works.
        moto_swf = testing_session.client("swf", endpoint_url=moto_server)
        try:
            moto_swf.register_domain(
                name="test-domain",
                workflowExecutionRetentionPeriodInDays="10",
            )
        except moto_swf.exceptions.DomainAlreadyExistsFault:
            pass

        swf = testing_session.client("swf", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = swf.describe_domain(name="test-domain")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            swf.register_domain(
                name="test-domain-2",
                workflowExecutionRetentionPeriodInDays="10",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_cloudwatch(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """CloudWatch uses awsJson1.0 protocol (endpoint prefix: monitoring)."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "monitoring",
                    ["monitoring:List*", "monitoring:Describe*", "monitoring:Get*"],
                )
            }
        )
        cw = testing_session.client("cloudwatch", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = cw.list_dashboards()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            cw.put_metric_data(
                Namespace="TestNamespace",
                MetricData=[
                    {
                        "MetricName": "TestMetric",
                        "Value": 1.0,
                    }
                ],
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# ===========================================================================
# JSON 1.1 PROTOCOL SERVICES
# ===========================================================================


class TestJson11Protocol:
    """Services using awsJson1.1 — action in X-Amz-Target header."""

    def test_kinesis(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Kinesis uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "kinesis",
                    ["kinesis:List*", "kinesis:Describe*"],
                )
            }
        )
        kin = testing_session.client("kinesis", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = kin.list_streams()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            kin.create_stream(StreamName="test-stream", ShardCount=1)
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_logs(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """CloudWatch Logs uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "logs",
                    ["logs:Describe*", "logs:Get*", "logs:List*"],
                )
            }
        )
        logs = testing_session.client("logs", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = logs.describe_log_groups()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            logs.create_log_group(logGroupName="test-log-group")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_events(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """EventBridge uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "events",
                    ["events:List*", "events:Describe*"],
                )
            }
        )
        eb = testing_session.client("events", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = eb.list_rules()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            eb.put_rule(
                Name="test-rule",
                ScheduleExpression="rate(5 minutes)",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_secretsmanager(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Secrets Manager uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "secretsmanager",
                    ["secretsmanager:List*", "secretsmanager:Describe*", "secretsmanager:Get*"],
                )
            }
        )
        sm = testing_session.client("secretsmanager", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = sm.list_secrets()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            sm.create_secret(Name="test-secret", SecretString="hunter2")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_ssm(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """SSM uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "ssm",
                    ["ssm:Describe*", "ssm:Get*", "ssm:List*"],
                )
            }
        )
        ssm = testing_session.client("ssm", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = ssm.describe_parameters()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            ssm.put_parameter(
                Name="/test/param",
                Value="test-value",
                Type="String",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_acm(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """ACM uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "acm",
                    ["acm:List*", "acm:Describe*", "acm:Get*"],
                )
            }
        )
        acm = testing_session.client("acm", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = acm.list_certificates()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            acm.request_certificate(DomainName="example.com")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_ecs(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """ECS uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "ecs",
                    ["ecs:List*", "ecs:Describe*"],
                )
            }
        )
        ecs = testing_session.client("ecs", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = ecs.list_clusters()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            ecs.create_cluster(clusterName="test-cluster")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_organizations(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Organizations uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "organizations",
                    ["organizations:List*", "organizations:Describe*"],
                )
            }
        )

        # Setup: create org via moto so list operations return data.
        moto_org = testing_session.client("organizations", endpoint_url=moto_server, region_name="us-east-1")
        try:
            moto_org.create_organization(FeatureSet="ALL")
        except moto_org.exceptions.AlreadyInOrganizationException:
            pass

        org = testing_session.client("organizations", endpoint_url=ctx["proxy_url"], region_name="us-east-1")

        # Read allowed.
        resp = org.list_accounts()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            org.create_account(
                Email="test@example.com",
                AccountName="test-account",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_cognito_idp(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Cognito User Pools uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "cognito-idp",
                    ["cognito-idp:List*", "cognito-idp:Describe*"],
                )
            }
        )
        cidp = testing_session.client("cognito-idp", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = cidp.list_user_pools(MaxResults=10)
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            cidp.create_user_pool(PoolName="test-pool")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_glue(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Glue uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "glue",
                    ["glue:Get*", "glue:List*"],
                )
            }
        )
        glue = testing_session.client("glue", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = glue.get_databases()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            glue.create_database(
                DatabaseInput={"Name": "test-db"},
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_config(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """AWS Config uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "config",
                    ["config:Describe*", "config:Get*", "config:List*"],
                )
            }
        )
        config = testing_session.client("config", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = config.describe_config_rules()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            config.put_config_rule(
                ConfigRule={
                    "ConfigRuleName": "test-rule",
                    "Source": {
                        "Owner": "AWS",
                        "SourceIdentifier": "S3_BUCKET_VERSIONING_ENABLED",
                    },
                },
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_firehose(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Firehose uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "firehose",
                    ["firehose:List*", "firehose:Describe*"],
                )
            }
        )
        fh = testing_session.client("firehose", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = fh.list_delivery_streams()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            fh.create_delivery_stream(
                DeliveryStreamName="test-stream",
                DeliveryStreamType="DirectPut",
                ExtendedS3DestinationConfiguration={
                    "RoleARN": "arn:aws:iam::123456789012:role/test",
                    "BucketARN": "arn:aws:s3:::test-bucket",
                },
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_cloudtrail(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """CloudTrail uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "cloudtrail",
                    ["cloudtrail:Describe*", "cloudtrail:Get*", "cloudtrail:List*"],
                )
            }
        )
        ct = testing_session.client("cloudtrail", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = ct.describe_trails()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            ct.create_trail(
                Name="test-trail",
                S3BucketName="test-bucket",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_codebuild(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """CodeBuild uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "codebuild",
                    ["codebuild:List*", "codebuild:Batch*"],
                )
            }
        )
        cb = testing_session.client("codebuild", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = cb.list_projects()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            cb.create_project(
                name="test-project",
                source={"type": "NO_SOURCE", "buildspec": "version: 0.2"},
                artifacts={"type": "NO_ARTIFACTS"},
                environment={
                    "type": "LINUX_CONTAINER",
                    "image": "aws/codebuild/standard:1.0",
                    "computeType": "BUILD_GENERAL1_SMALL",
                },
                serviceRole="arn:aws:iam::123456789012:role/test",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_cognito_identity(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Cognito Identity uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "cognito-identity",
                    ["cognito-identity:List*", "cognito-identity:Describe*"],
                )
            }
        )
        ci = testing_session.client("cognito-identity", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = ci.list_identity_pools(MaxResults=10)
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            ci.create_identity_pool(
                IdentityPoolName="test-pool",
                AllowUnauthenticatedIdentities=False,
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_emr(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """EMR uses awsJson1.1 protocol (endpoint prefix: elasticmapreduce)."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "elasticmapreduce",
                    ["elasticmapreduce:List*", "elasticmapreduce:Describe*"],
                )
            }
        )
        emr = testing_session.client("emr", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = emr.list_clusters()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            emr.run_job_flow(
                Name="test-cluster",
                Instances={
                    "MasterInstanceType": "m5.xlarge",
                    "SlaveInstanceType": "m5.xlarge",
                    "InstanceCount": 1,
                },
                ReleaseLabel="emr-6.0.0",
                JobFlowRole="EMR_EC2_DefaultRole",
                ServiceRole="EMR_DefaultRole",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_sagemaker(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """SageMaker uses awsJson1.1 protocol (endpoint prefix: api.sagemaker)."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "api.sagemaker",
                    ["api.sagemaker:List*", "api.sagemaker:Describe*"],
                )
            }
        )
        sm = testing_session.client("sagemaker", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = sm.list_notebook_instances()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            sm.create_endpoint(
                EndpointName="test-endpoint",
                EndpointConfigName="test-config",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_datasync(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """DataSync uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "datasync",
                    ["datasync:List*", "datasync:Describe*"],
                )
            }
        )
        ds = testing_session.client("datasync", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = ds.list_tasks()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            ds.create_location_s3(
                S3BucketArn="arn:aws:s3:::test-bucket",
                S3Config={"BucketAccessRoleArn": "arn:aws:iam::123456789012:role/test"},
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_mediastore(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """MediaStore uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "mediastore",
                    ["mediastore:List*", "mediastore:Describe*", "mediastore:Get*"],
                )
            }
        )
        ms = testing_session.client("mediastore", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = ms.list_containers()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            ms.create_container(ContainerName="test-container")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_wafv2(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """WAFv2 uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "wafv2",
                    ["wafv2:List*", "wafv2:Get*", "wafv2:Describe*"],
                )
            }
        )
        waf = testing_session.client("wafv2", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = waf.list_web_acls(Scope="REGIONAL")
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            waf.create_web_acl(
                Name="test-acl",
                Scope="REGIONAL",
                DefaultAction={"Allow": {}},
                VisibilityConfig={
                    "SampledRequestsEnabled": True,
                    "CloudWatchMetricsEnabled": True,
                    "MetricName": "test-acl-metric",
                },
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_athena(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Athena uses awsJson1.1 protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "athena",
                    ["athena:List*", "athena:Get*"],
                )
            }
        )
        ath = testing_session.client("athena", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = ath.list_work_groups()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            ath.create_work_group(
                Name="test-workgroup",
                Configuration={"ResultConfiguration": {"OutputLocation": "s3://test/"}},
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# ===========================================================================
# REST-JSON PROTOCOL SERVICES
# ===========================================================================


class TestRestJsonProtocol:
    """Services using REST-JSON — action from HTTP method + URI."""

    def test_lambda(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
    ) -> None:
        """Lambda uses REST-JSON protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "lambda",
                    ["lambda:List*", "lambda:Get*"],
                )
            }
        )

        proxy_lam = testing_session.client("lambda", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = proxy_lam.list_functions()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            proxy_lam.create_function(
                FunctionName="test-func",
                Runtime="python3.11",
                Role="arn:aws:iam::123456789012:role/test",
                Handler="handler.handler",
                Code={"ZipFile": b"fake-zip"},
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_apigatewayv2(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """API Gateway V2 uses REST-JSON protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "apigateway",
                    ["apigateway:GetApis"],
                )
            }
        )
        apigw = testing_session.client("apigatewayv2", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = apigw.get_apis()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            apigw.create_api(Name="test-api", ProtocolType="HTTP")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_eks(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """EKS uses REST-JSON protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "eks",
                    ["eks:List*", "eks:Describe*"],
                )
            }
        )
        eks = testing_session.client("eks", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = eks.list_clusters()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            eks.create_cluster(
                name="test-cluster",
                roleArn="arn:aws:iam::123456789012:role/test",
                resourcesVpcConfig={"subnetIds": ["subnet-12345"]},
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_glacier(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Glacier uses REST-JSON protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "glacier",
                    ["glacier:List*", "glacier:Describe*", "glacier:Get*"],
                )
            }
        )
        gl = testing_session.client("glacier", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = gl.list_vaults()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            gl.create_vault(vaultName="test-vault")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_guardduty(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """GuardDuty uses REST-JSON protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "guardduty",
                    ["guardduty:List*", "guardduty:Get*"],
                )
            }
        )
        gd = testing_session.client("guardduty", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = gd.list_detectors()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            gd.create_detector(Enable=True)
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_mq(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """MQ uses REST-JSON protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "mq",
                    ["mq:ListBrokers"],
                )
            }
        )
        mq = testing_session.client("mq", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = mq.list_brokers()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            mq.create_broker(
                BrokerName="test-broker",
                EngineType="ACTIVEMQ",
                EngineVersion="5.15.0",
                HostInstanceType="mq.m5.large",
                DeploymentMode="SINGLE_INSTANCE",
                Users=[{"Username": "admin", "Password": "Password1!"}],
                PubliclyAccessible=False,
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_appsync(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """AppSync uses REST-JSON protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "appsync",
                    ["appsync:List*", "appsync:Get*"],
                )
            }
        )
        aps = testing_session.client("appsync", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = aps.list_graphql_apis()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            aps.create_graphql_api(
                name="test-api",
                authenticationType="API_KEY",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_pinpoint(
        self,
        guardrail_with_moto: GuardrailStarter,
        testing_session: boto3.Session,
        moto_server: str,
    ) -> None:
        """Pinpoint uses REST-JSON protocol (signing name: mobiletargeting)."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "pinpoint",
                    ["pinpoint:GetApps"],
                )
            }
        )
        # Setup: create app via moto so we have something to read.
        moto_pp = testing_session.client("pinpoint", endpoint_url=moto_server)
        moto_pp.create_app(CreateApplicationRequest={"Name": "test-app"})

        pp = testing_session.client("pinpoint", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = pp.get_apps()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            pp.create_app(CreateApplicationRequest={"Name": "denied-app"})
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_opensearch(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """OpenSearch uses REST-JSON protocol (endpoint prefix: es)."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "es",
                    ["es:ListDomainNames"],
                )
            }
        )
        # Use opensearch client which uses the 2021-01-01 API paths matching our servicedb.
        oss = testing_session.client("opensearch", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = oss.list_domain_names()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            oss.create_domain(DomainName="test-domain")
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_batch(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Batch uses REST-JSON protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "batch",
                    ["batch:List*", "batch:Describe*"],
                )
            }
        )
        batch = testing_session.client("batch", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = batch.describe_compute_environments()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            batch.create_compute_environment(
                computeEnvironmentName="test-env",
                type="MANAGED",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403


# ===========================================================================
# REST-XML PROTOCOL SERVICES
# ===========================================================================


class TestRestXmlProtocol:
    """Services using REST-XML — action from HTTP method + URI."""

    def test_route53(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """Route53 uses REST-XML protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "route53",
                    ["route53:List*", "route53:Get*"],
                )
            }
        )
        r53 = testing_session.client("route53", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = r53.list_hosted_zones()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            r53.create_hosted_zone(
                Name="example.com",
                CallerReference="unique-ref-1",
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403

    def test_cloudfront(self, guardrail_with_moto: GuardrailStarter, testing_session: boto3.Session) -> None:
        """CloudFront uses REST-XML protocol."""
        ctx = guardrail_with_moto(
            policies={
                "default": read_only_policy(
                    "cloudfront",
                    ["cloudfront:List*", "cloudfront:Get*"],
                )
            }
        )
        cf = testing_session.client("cloudfront", endpoint_url=ctx["proxy_url"])

        # Read allowed.
        resp = cf.list_distributions()
        assert resp["ResponseMetadata"]["HTTPStatusCode"] == 200

        # Write denied.
        with pytest.raises(ClientError) as exc_info:
            cf.create_distribution(
                DistributionConfig={
                    "CallerReference": "unique-ref-1",
                    "Origins": {
                        "Quantity": 1,
                        "Items": [
                            {
                                "Id": "origin-1",
                                "DomainName": "example.com",
                            }
                        ],
                    },
                    "DefaultCacheBehavior": {
                        "TargetOriginId": "origin-1",
                        "ViewerProtocolPolicy": "redirect-to-https",
                        "ForwardedValues": {
                            "QueryString": False,
                            "Cookies": {"Forward": "none"},
                        },
                        "MinTTL": 0,
                    },
                    "Comment": "test",
                    "Enabled": True,
                },
            )
        assert exc_info.value.response["ResponseMetadata"]["HTTPStatusCode"] == 403
