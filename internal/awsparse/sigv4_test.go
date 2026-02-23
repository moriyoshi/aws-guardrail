package awsparse

import "testing"

func TestParseSigV4(t *testing.T) {
	auth := "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/ec2/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123"
	info := ParseSigV4(auth)
	if info == nil {
		t.Fatal("expected non-nil SigV4Info")
	}
	if info.AccessKeyID != "AKIAIOSFODNN7EXAMPLE" {
		t.Errorf("AccessKeyID = %q, want AKIAIOSFODNN7EXAMPLE", info.AccessKeyID)
	}
	if info.Region != "us-east-1" {
		t.Errorf("Region = %q, want us-east-1", info.Region)
	}
	if info.Service != "ec2" {
		t.Errorf("Service = %q, want ec2", info.Service)
	}
	if info.Date != "20260101" {
		t.Errorf("Date = %q, want 20260101", info.Date)
	}
	if info.Signature != "abc123" {
		t.Errorf("Signature = %q, want abc123", info.Signature)
	}
}

func TestParseSigV4_NotSigV4(t *testing.T) {
	info := ParseSigV4("Bearer token123")
	if info != nil {
		t.Error("expected nil for non-SigV4 header")
	}
}

func TestParseSigV4_EmptyString(t *testing.T) {
	info := ParseSigV4("")
	if info != nil {
		t.Error("expected nil for empty string")
	}
}

func TestParseSigV4_NoCredentialField(t *testing.T) {
	// AWS4-HMAC-SHA256 prefix present but no Credential= field.
	auth := "AWS4-HMAC-SHA256 SignedHeaders=host;x-amz-date, Signature=abc123"
	info := ParseSigV4(auth)
	// Currently returns a non-nil struct with empty fields.
	// Ideally this should return nil, but the production code does not check for missing Credential.
	if info == nil {
		t.Fatal("expected non-nil result (current behavior)")
	}
	if info.Service != "" {
		t.Errorf("expected empty Service for missing Credential, got %q", info.Service)
	}
	if info.Region != "" {
		t.Errorf("expected empty Region for missing Credential, got %q", info.Region)
	}
	if info.AccessKeyID != "" {
		t.Errorf("expected empty AccessKeyID for missing Credential, got %q", info.AccessKeyID)
	}
}

func TestParseSigV4_TooFewCredentialParts(t *testing.T) {
	// Credential= present but only 3 slash-separated parts instead of the required 5.
	auth := "AWS4-HMAC-SHA256 Credential=AKID/20260101/us-east-1, SignedHeaders=host, Signature=abc"
	info := ParseSigV4(auth)
	// Currently returns a non-nil struct with empty fields because len(segments) < 4.
	// Ideally this should return nil.
	if info == nil {
		t.Fatal("expected non-nil result (current behavior)")
	}
	if info.Service != "" {
		t.Errorf("expected empty Service for malformed Credential, got %q", info.Service)
	}
	if info.Region != "" {
		t.Errorf("expected empty Region for malformed Credential, got %q", info.Region)
	}
}
