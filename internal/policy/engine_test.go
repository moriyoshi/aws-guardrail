package policy

import (
	"testing"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
	"github.com/moriyoshi/aws-guardrail/internal/config"
)

func testStatements() []config.Statement {
	return []config.Statement{
		{
			SID:       "allow-reads",
			Effect:    config.EffectAllow,
			Actions:   []string{"ec2:Describe*", "s3:Get*", "s3:List*"},
			Resources: []string{"*"},
		},
		{
			SID:       "approve-terminate",
			Effect:    config.EffectRequireApproval,
			Actions:   []string{"ec2:TerminateInstances", "ec2:StopInstances"},
			Resources: []string{"*"},
		},
		{
			SID:       "deny-iam-write",
			Effect:    config.EffectDeny,
			Actions:   []string{"iam:Create*", "iam:Delete*", "iam:Put*"},
			Resources: []string{"*"},
		},
		{
			SID:       "region-restrict",
			Effect:    config.EffectDeny,
			Actions:   []string{"*"},
			Resources: []string{"*"},
			Conditions: map[string]map[string][]string{
				"StringNotEquals": {
					"aws:RequestedRegion": {"ap-northeast-1"},
				},
			},
		},
	}
}

func TestEngine_AllowReads(t *testing.T) {
	e := NewEngine(testStatements())
	req := &awsparse.AWSRequest{
		Service: "ec2",
		Action:  "DescribeInstances",
		Region:  "ap-northeast-1",
	}
	decision, stmt := e.Evaluate(req)
	if decision != DecisionAllow {
		t.Errorf("got %s, want Allow", decision)
	}
	if stmt == nil || stmt.SID != "allow-reads" {
		t.Errorf("expected allow-reads statement")
	}
}

func TestEngine_DenyIAMWrite(t *testing.T) {
	e := NewEngine(testStatements())
	req := &awsparse.AWSRequest{
		Service: "iam",
		Action:  "CreateUser",
		Region:  "ap-northeast-1",
	}
	decision, stmt := e.Evaluate(req)
	if decision != DecisionDeny {
		t.Errorf("got %s, want Deny", decision)
	}
	if stmt == nil || stmt.SID != "deny-iam-write" {
		t.Errorf("expected deny-iam-write statement")
	}
}

func TestEngine_RequireApproval(t *testing.T) {
	e := NewEngine(testStatements())
	req := &awsparse.AWSRequest{
		Service: "ec2",
		Action:  "TerminateInstances",
		Region:  "ap-northeast-1",
	}
	decision, stmt := e.Evaluate(req)
	if decision != DecisionRequireApproval {
		t.Errorf("got %s, want RequireApproval", decision)
	}
	if stmt == nil || stmt.SID != "approve-terminate" {
		t.Errorf("expected approve-terminate statement")
	}
}

func TestEngine_RegionDeny(t *testing.T) {
	e := NewEngine(testStatements())
	req := &awsparse.AWSRequest{
		Service: "ec2",
		Action:  "DescribeInstances",
		Region:  "us-east-1",
	}
	decision, _ := e.Evaluate(req)
	if decision != DecisionDeny {
		t.Errorf("got %s, want Deny (region restriction)", decision)
	}
}

func TestEngine_ImplicitDeny(t *testing.T) {
	e := NewEngine(testStatements())
	req := &awsparse.AWSRequest{
		Service: "sqs",
		Action:  "SendMessage",
		Region:  "ap-northeast-1",
	}
	decision, _ := e.Evaluate(req)
	if decision != DecisionImplicitDeny {
		t.Errorf("got %s, want ImplicitDeny", decision)
	}
}

func TestEngine_DenyOverridesApproval(t *testing.T) {
	stmts := []config.Statement{
		{
			SID:       "approve-all",
			Effect:    config.EffectRequireApproval,
			Actions:   []string{"*"},
			Resources: []string{"*"},
		},
		{
			SID:       "deny-specific",
			Effect:    config.EffectDeny,
			Actions:   []string{"ec2:TerminateInstances"},
			Resources: []string{"*"},
		},
	}
	e := NewEngine(stmts)
	req := &awsparse.AWSRequest{
		Service: "ec2",
		Action:  "TerminateInstances",
	}
	decision, stmt := e.Evaluate(req)
	if decision != DecisionDeny {
		t.Errorf("got %s, want Deny (deny overrides approval)", decision)
	}
	if stmt == nil || stmt.SID != "deny-specific" {
		t.Errorf("expected deny-specific statement")
	}
}

func TestEngine_MultiPolicyDenyOverridesAllow(t *testing.T) {
	// Statements from two different policies flattened together.
	// Deny should override allow.
	stmts := []config.Statement{
		{
			SID:       "allow-describe",
			Effect:    config.EffectAllow,
			Actions:   []string{"ec2:Describe*"},
			Resources: []string{"*"},
		},
		{
			SID:       "deny-describe-instances",
			Effect:    config.EffectDeny,
			Actions:   []string{"ec2:DescribeInstances"},
			Resources: []string{"*"},
		},
	}
	e := NewEngine(stmts)

	// DescribeInstances should be denied (deny overrides allow).
	req := &awsparse.AWSRequest{
		Service: "ec2",
		Action:  "DescribeInstances",
	}
	decision, stmt := e.Evaluate(req)
	if decision != DecisionDeny {
		t.Errorf("DescribeInstances: got %s, want Deny", decision)
	}
	if stmt == nil || stmt.SID != "deny-describe-instances" {
		t.Errorf("expected deny-describe-instances statement")
	}

	// DescribeVpcs should still be allowed.
	req2 := &awsparse.AWSRequest{
		Service: "ec2",
		Action:  "DescribeVpcs",
	}
	decision2, stmt2 := e.Evaluate(req2)
	if decision2 != DecisionAllow {
		t.Errorf("DescribeVpcs: got %s, want Allow", decision2)
	}
	if stmt2 == nil || stmt2.SID != "allow-describe" {
		t.Errorf("expected allow-describe statement")
	}
}

func TestEngine_NoAction(t *testing.T) {
	e := NewEngine(testStatements())
	req := &awsparse.AWSRequest{
		Service: "ec2",
		Region:  "ap-northeast-1",
	}
	decision, _ := e.Evaluate(req)
	if decision != DecisionImplicitDeny {
		t.Errorf("got %s, want ImplicitDeny for empty action", decision)
	}
}
