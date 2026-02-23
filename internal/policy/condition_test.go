package policy

import (
	"testing"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
	"github.com/moriyoshi/aws-guardrail/internal/config"
)

func TestResolveConditionKey(t *testing.T) {
	req := &awsparse.AWSRequest{
		Region:      "us-east-1",
		SourceIP:    "192.168.1.1",
		AccessKeyID: "AKIAIOSFODNN7EXAMPLE",
	}

	tests := []struct {
		key    string
		want   string
		wantOK bool
	}{
		{"aws:RequestedRegion", "us-east-1", true},
		{"aws:SourceIp", "192.168.1.1", true},
		{"aws:AccessKeyId", "AKIAIOSFODNN7EXAMPLE", true},
		{"aws:unknown", "", false},
	}

	for _, tt := range tests {
		got, ok := resolveConditionKey(tt.key, req)
		if got != tt.want || ok != tt.wantOK {
			t.Errorf("resolveConditionKey(%q) = (%q, %v), want (%q, %v)", tt.key, got, ok, tt.want, tt.wantOK)
		}
	}
}

func TestEvaluateCondition_StringEquals(t *testing.T) {
	if !evaluateCondition("StringEquals", "us-east-1", []string{"us-east-1", "us-west-2"}) {
		t.Error("StringEquals should match")
	}
	if evaluateCondition("StringEquals", "eu-west-1", []string{"us-east-1", "us-west-2"}) {
		t.Error("StringEquals should not match")
	}
}

func TestEvaluateCondition_StringNotEquals(t *testing.T) {
	if !evaluateCondition("StringNotEquals", "eu-west-1", []string{"us-east-1"}) {
		t.Error("StringNotEquals should match when different")
	}
	if evaluateCondition("StringNotEquals", "us-east-1", []string{"us-east-1"}) {
		t.Error("StringNotEquals should not match when same")
	}
}

func TestEvaluateCondition_StringLike(t *testing.T) {
	if !evaluateCondition("StringLike", "us-east-1", []string{"us-*"}) {
		t.Error("StringLike should match wildcard")
	}
	if evaluateCondition("StringLike", "eu-west-1", []string{"us-*"}) {
		t.Error("StringLike should not match non-matching wildcard")
	}
}

func TestEvaluateCondition_StringNotLike(t *testing.T) {
	if !evaluateCondition("StringNotLike", "eu-west-1", []string{"us-*"}) {
		t.Error("StringNotLike should match when pattern doesn't match")
	}
	if evaluateCondition("StringNotLike", "us-east-1", []string{"us-*"}) {
		t.Error("StringNotLike should not match when pattern matches")
	}
}

func TestEvaluateCondition_StringEqualsIgnoreCase(t *testing.T) {
	if !evaluateCondition("StringEqualsIgnoreCase", "Us-East-1", []string{"us-east-1"}) {
		t.Error("StringEqualsIgnoreCase should match")
	}
}

func TestEvaluateCondition_ArnLike(t *testing.T) {
	arn := "arn:aws:s3:::my-bucket/my-prefix/*"
	if !evaluateCondition("ArnLike", arn, []string{"arn:aws:s3:::my-bucket/*"}) {
		t.Error("ArnLike should match wildcard ARN")
	}
}

func TestEvaluateCondition_ArnLike_Basic(t *testing.T) {
	// Basic ARN matching: wildcard in resource segment.
	if !evaluateCondition("ArnLike", "arn:aws:s3:::my-bucket", []string{"arn:aws:s3:::*"}) {
		t.Error("ArnLike should match arn:aws:s3:::* against arn:aws:s3:::my-bucket")
	}
}

func TestEvaluateCondition_ArnLike_WildcardRegion(t *testing.T) {
	// Wildcards in region and account segments.
	if !evaluateCondition("ArnLike", "arn:aws:ec2:us-east-1:123456:instance/i-abc", []string{"arn:aws:ec2:*:*:instance/*"}) {
		t.Error("ArnLike should match wildcards in region and account segments")
	}
}

func TestEvaluateCondition_ArnLike_SegmentMismatch(t *testing.T) {
	// Different number of colon-separated segments should not match.
	if evaluateCondition("ArnLike", "arn:aws:s3:::my-bucket:extra", []string{"arn:aws:s3:::*"}) {
		t.Error("ArnLike should not match when segment counts differ")
	}
}

func TestEvaluateCondition_ArnLike_WildcardDoesNotCrossSegments(t *testing.T) {
	// A wildcard in one segment must not match across colon boundaries.
	// Pattern has 4 segments, value has 6 — must not match.
	if evaluateCondition("ArnLike", "arn:aws:s3:::my-bucket", []string{"arn:*:my-bucket"}) {
		t.Error("ArnLike wildcard should not match across segment boundaries")
	}
}

func TestEvaluateCondition_ArnNotLike(t *testing.T) {
	// ArnNotLike returns true when the ARN does NOT match.
	if !evaluateCondition("ArnNotLike", "arn:aws:s3:::other-bucket", []string{"arn:aws:s3:::my-bucket"}) {
		t.Error("ArnNotLike should return true when ARN does not match")
	}
	// ArnNotLike returns false when the ARN matches.
	if evaluateCondition("ArnNotLike", "arn:aws:s3:::my-bucket", []string{"arn:aws:s3:::my-bucket"}) {
		t.Error("ArnNotLike should return false when ARN matches")
	}
	// ArnNotLike with wildcard pattern.
	if evaluateCondition("ArnNotLike", "arn:aws:s3:::my-bucket", []string{"arn:aws:s3:::*"}) {
		t.Error("ArnNotLike should return false when wildcard pattern matches")
	}
}

func TestEvaluateCondition_Unknown(t *testing.T) {
	// Unknown operators must fail closed to prevent policy bypass.
	if evaluateCondition("NumericEquals", "42", []string{"42"}) {
		t.Error("unknown operator should fail closed (return false)")
	}
}

func TestUnknownConditionKey_FailsClosed(t *testing.T) {
	// A policy using an unknown condition key must not match, to prevent bypass.
	stmts := []config.Statement{{
		SID:       "allow-with-unknown-key",
		Effect:    config.EffectAllow,
		Actions:   []string{"*"},
		Resources: []string{"*"},
		Conditions: map[string]map[string][]string{
			"StringEquals": {
				"aws:SomeUnknownKey": {"any-value"},
			},
		},
	}}

	engine := NewEngine(stmts)
	req := &awsparse.AWSRequest{
		Service: "ec2",
		Action:  "DescribeInstances",
	}
	decision, _ := engine.Evaluate(req)
	if decision != DecisionImplicitDeny {
		t.Errorf("expected ImplicitDeny for unknown condition key, got %s", decision)
	}
}

func TestSourceIPCondition(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-from-office",
		Effect:    config.EffectAllow,
		Actions:   []string{"*"},
		Resources: []string{"*"},
		Conditions: map[string]map[string][]string{
			"StringEquals": {
				"aws:SourceIp": {"10.0.0.1"},
			},
		},
	}}

	engine := NewEngine(stmts)

	// Matching IP.
	req := &awsparse.AWSRequest{
		Service:  "ec2",
		Action:   "DescribeInstances",
		SourceIP: "10.0.0.1",
	}
	decision, _ := engine.Evaluate(req)
	if decision != DecisionAllow {
		t.Errorf("expected Allow for matching IP, got %s", decision)
	}

	// Non-matching IP.
	req.SourceIP = "192.168.1.1"
	decision, _ = engine.Evaluate(req)
	if decision != DecisionImplicitDeny {
		t.Errorf("expected ImplicitDeny for non-matching IP, got %s", decision)
	}
}
