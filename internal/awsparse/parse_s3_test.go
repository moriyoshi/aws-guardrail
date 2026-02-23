package awsparse

import (
	"net/http"
	"testing"
)

func TestParseS3GetObject(t *testing.T) {
	req, _ := http.NewRequest("GET", "http://127.0.0.1:8080/proto-bucket/data.bin", nil)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=testing/20260224/ap-northeast-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123")
	req.Host = "127.0.0.1:8080"

	awsReq, err := ParseRequest(req, nil)
	if err != nil {
		t.Fatalf("Error: %v", err)
	}
	if awsReq.Service != "s3" {
		t.Errorf("expected service s3, got %q", awsReq.Service)
	}
	if awsReq.Region != "ap-northeast-1" {
		t.Errorf("expected region ap-northeast-1, got %q", awsReq.Region)
	}
	if awsReq.Action != "GetObject" {
		t.Errorf("expected action GetObject, got %q", awsReq.Action)
	}
}

func TestParseDynamoDBGetItem(t *testing.T) {
	body := []byte(`{"TableName":"proto-test","Key":{"id":{"S":"1"}}}`)
	req, _ := http.NewRequest("POST", "http://127.0.0.1:8080/", nil)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=testing/20260224/ap-northeast-1/dynamodb/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123")
	req.Header.Set("X-Amz-Target", "DynamoDB_20120810.GetItem")
	req.Host = "127.0.0.1:8080"

	awsReq, err := ParseRequest(req, body)
	if err != nil {
		t.Fatalf("Error: %v", err)
	}
	if awsReq.Service != "dynamodb" {
		t.Errorf("expected service dynamodb, got %q", awsReq.Service)
	}
	if awsReq.Region != "ap-northeast-1" {
		t.Errorf("expected region ap-northeast-1, got %q", awsReq.Region)
	}
	if awsReq.Action != "GetItem" {
		t.Errorf("expected action GetItem, got %q", awsReq.Action)
	}
}

func TestParseS3ListBuckets(t *testing.T) {
	req, _ := http.NewRequest("GET", "http://127.0.0.1:8080/", nil)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=testing/20260224/ap-northeast-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123")
	req.Host = "127.0.0.1:8080"

	awsReq, err := ParseRequest(req, nil)
	if err != nil {
		t.Fatalf("Error: %v", err)
	}
	if awsReq.Service != "s3" {
		t.Errorf("expected service s3, got %q", awsReq.Service)
	}
	if awsReq.Action != "ListBuckets" {
		t.Errorf("expected action ListBuckets, got %q", awsReq.Action)
	}
}

func TestParseS3HeadObject(t *testing.T) {
	req, _ := http.NewRequest("HEAD", "http://127.0.0.1:8080/meta-test/doc.pdf", nil)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=testing/20260224/ap-northeast-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123")
	req.Host = "127.0.0.1:8080"

	awsReq, err := ParseRequest(req, nil)
	if err != nil {
		t.Fatalf("Error: %v", err)
	}
	if awsReq.Service != "s3" {
		t.Errorf("expected service s3, got %q", awsReq.Service)
	}
	if awsReq.Action != "HeadObject" {
		t.Errorf("expected HeadObject, got %q", awsReq.Action)
	}
}

func TestParseS3PutObject(t *testing.T) {
	req, _ := http.NewRequest("PUT", "http://127.0.0.1:8080/bucket/key.txt", nil)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=testing/20260224/ap-northeast-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123")
	req.Host = "127.0.0.1:8080"

	awsReq, err := ParseRequest(req, nil)
	if err != nil {
		t.Fatalf("Error: %v", err)
	}
	if awsReq.Service != "s3" {
		t.Errorf("expected service s3, got %q", awsReq.Service)
	}
	if awsReq.Action != "PutObject" {
		t.Errorf("expected PutObject, got %q", awsReq.Action)
	}
}

func TestParseS3ListObjectsV2(t *testing.T) {
	req, _ := http.NewRequest("GET", "http://127.0.0.1:8080/proto-bucket?list-type=2&encoding-type=url", nil)
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=testing/20260224/ap-northeast-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123")
	req.Host = "127.0.0.1:8080"

	awsReq, err := ParseRequest(req, nil)
	if err != nil {
		t.Fatalf("Error: %v", err)
	}
	if awsReq.Service != "s3" {
		t.Errorf("expected service s3, got %q", awsReq.Service)
	}
	if awsReq.Action != "ListObjectsV2" {
		t.Errorf("expected ListObjectsV2, got %q", awsReq.Action)
	}
}
