package awsparse

import (
	"context"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// mockResolver is a test helper that returns a fixed account ID.
type mockResolver struct {
	accountID string
}

func (r *mockResolver) ResolveAccountID(_ context.Context, _ string) (string, error) {
	return r.accountID, nil
}

func makeRequest(method, rawURL string, body string, headers map[string]string) *http.Request {
	u, _ := url.Parse(rawURL)
	r := &http.Request{
		Method: method,
		URL:    u,
		Host:   u.Host,
		Header: http.Header{},
	}
	if body != "" {
		r.Body = http.NoBody // will use body []byte directly
	}
	for k, v := range headers {
		r.Header.Set(k, v)
	}
	return r
}

func TestResolveResources_S3GetObject_VirtualHosted(t *testing.T) {
	req := &AWSRequest{
		Service:     "s3",
		Region:      "us-east-1",
		Action:      "GetObject",
		Host:        "my-bucket.s3.us-east-1.amazonaws.com",
		Method:      "GET",
		Path:        "/my-key/sub/path",
		AccessKeyID: "AKID",
	}
	r := makeRequest("GET", "https://my-bucket.s3.us-east-1.amazonaws.com/my-key/sub/path", "", nil)

	err := ResolveResources(context.Background(), req, r, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 1 {
		t.Fatalf("expected 1 resource, got %d: %v", len(req.Resources), req.Resources)
	}
	expected := "arn:aws:s3:::my-bucket/my-key/sub/path"
	if req.Resources[0] != expected {
		t.Errorf("got %q, want %q", req.Resources[0], expected)
	}
}

func TestResolveResources_S3GetObject_PathStyle(t *testing.T) {
	req := &AWSRequest{
		Service:     "s3",
		Region:      "us-east-1",
		Action:      "GetObject",
		Host:        "s3.us-east-1.amazonaws.com",
		Method:      "GET",
		Path:        "/my-bucket/my-key",
		AccessKeyID: "AKID",
	}
	r := makeRequest("GET", "https://s3.us-east-1.amazonaws.com/my-bucket/my-key", "", nil)

	err := ResolveResources(context.Background(), req, r, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 1 {
		t.Fatalf("expected 1 resource, got %d: %v", len(req.Resources), req.Resources)
	}
	expected := "arn:aws:s3:::my-bucket/my-key"
	if req.Resources[0] != expected {
		t.Errorf("got %q, want %q", req.Resources[0], expected)
	}
}

func TestResolveResources_S3ListObjectsV2_BucketOnly(t *testing.T) {
	req := &AWSRequest{
		Service:     "s3",
		Region:      "us-east-1",
		Action:      "ListObjectsV2",
		Host:        "my-bucket.s3.us-east-1.amazonaws.com",
		Method:      "GET",
		Path:        "/",
		AccessKeyID: "AKID",
	}
	r := makeRequest("GET", "https://my-bucket.s3.us-east-1.amazonaws.com/?list-type=2", "", nil)

	err := ResolveResources(context.Background(), req, r, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 1 {
		t.Fatalf("expected 1 resource, got %d: %v", len(req.Resources), req.Resources)
	}
	expected := "arn:aws:s3:::my-bucket"
	if req.Resources[0] != expected {
		t.Errorf("got %q, want %q", req.Resources[0], expected)
	}
}

func TestResolveResources_EC2TerminateInstances_MultiValued(t *testing.T) {
	body := "Action=TerminateInstances&InstanceId.1=i-abc123&InstanceId.2=i-def456&Version=2016-11-15"
	req := &AWSRequest{
		Service:     "ec2",
		Region:      "us-east-1",
		Action:      "TerminateInstances",
		AccessKeyID: "AKID",
	}
	r := makeRequest("POST", "https://ec2.us-east-1.amazonaws.com/", body, nil)
	resolver := &mockResolver{accountID: "123456789012"}

	err := ResolveResources(context.Background(), req, r, []byte(body), resolver)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 2 {
		t.Fatalf("expected 2 resources, got %d: %v", len(req.Resources), req.Resources)
	}

	expected1 := "arn:aws:ec2:us-east-1:123456789012:instance/i-abc123"
	expected2 := "arn:aws:ec2:us-east-1:123456789012:instance/i-def456"
	if req.Resources[0] != expected1 {
		t.Errorf("resource[0] = %q, want %q", req.Resources[0], expected1)
	}
	if req.Resources[1] != expected2 {
		t.Errorf("resource[1] = %q, want %q", req.Resources[1], expected2)
	}
}

func TestResolveResources_IAMCreateRole_Query(t *testing.T) {
	body := "Action=CreateRole&RoleName=my-role&AssumeRolePolicyDocument=%7B%7D&Version=2010-05-08"
	req := &AWSRequest{
		Service:     "iam",
		Region:      "us-east-1",
		Action:      "CreateRole",
		AccessKeyID: "AKID",
	}
	r := makeRequest("POST", "https://iam.amazonaws.com/", body, nil)
	resolver := &mockResolver{accountID: "123456789012"}

	err := ResolveResources(context.Background(), req, r, []byte(body), resolver)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 1 {
		t.Fatalf("expected 1 resource, got %d: %v", len(req.Resources), req.Resources)
	}
	expected := "arn:aws:iam:us-east-1:123456789012:role/my-role"
	if req.Resources[0] != expected {
		t.Errorf("got %q, want %q", req.Resources[0], expected)
	}
}

func TestResolveResources_DynamoDB_JSON(t *testing.T) {
	body := `{"TableName":"my-table","Key":{"id":{"S":"123"}}}`
	req := &AWSRequest{
		Service:     "dynamodb",
		Region:      "us-west-2",
		Action:      "GetItem",
		AccessKeyID: "AKID",
	}
	r := makeRequest("POST", "https://dynamodb.us-west-2.amazonaws.com/", body, nil)
	resolver := &mockResolver{accountID: "123456789012"}

	err := ResolveResources(context.Background(), req, r, []byte(body), resolver)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 1 {
		t.Fatalf("expected 1 resource, got %d: %v", len(req.Resources), req.Resources)
	}
	expected := "arn:aws:dynamodb:us-west-2:123456789012:table/my-table"
	if req.Resources[0] != expected {
		t.Errorf("got %q, want %q", req.Resources[0], expected)
	}
}

func TestResolveResources_SNS_PassThroughARN(t *testing.T) {
	body := "Action=Publish&TopicArn=arn%3Aaws%3Asns%3Aus-east-1%3A123456789012%3Amy-topic&Message=hello"
	req := &AWSRequest{
		Service:     "sns",
		Region:      "us-east-1",
		Action:      "Publish",
		AccessKeyID: "AKID",
	}
	r := makeRequest("POST", "https://sns.us-east-1.amazonaws.com/", body, nil)
	resolver := &mockResolver{accountID: "123456789012"}

	err := ResolveResources(context.Background(), req, r, []byte(body), resolver)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 1 {
		t.Fatalf("expected 1 resource, got %d: %v", len(req.Resources), req.Resources)
	}
	expected := "arn:aws:sns:us-east-1:123456789012:my-topic"
	if req.Resources[0] != expected {
		t.Errorf("got %q, want %q", req.Resources[0], expected)
	}
}

func TestResolveResources_SQS_QueueURL(t *testing.T) {
	body := `{"QueueUrl":"https://sqs.us-east-1.amazonaws.com/123456789012/my-queue","MessageBody":"hello"}`
	req := &AWSRequest{
		Service:     "sqs",
		Region:      "us-east-1",
		Action:      "SendMessage",
		AccessKeyID: "AKID",
	}
	r := makeRequest("POST", "https://sqs.us-east-1.amazonaws.com/", body, nil)
	resolver := &mockResolver{accountID: "123456789012"}

	err := ResolveResources(context.Background(), req, r, []byte(body), resolver)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 1 {
		t.Fatalf("expected 1 resource, got %d: %v", len(req.Resources), req.Resources)
	}
	expected := "arn:aws:sqs:us-east-1:123456789012:my-queue"
	if req.Resources[0] != expected {
		t.Errorf("got %q, want %q", req.Resources[0], expected)
	}
}

func TestResolveResources_NoBinding(t *testing.T) {
	req := &AWSRequest{
		Service: "unknown-service",
		Action:  "SomeAction",
	}
	r := makeRequest("GET", "https://example.com/", "", nil)

	err := ResolveResources(context.Background(), req, r, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 0 {
		t.Errorf("expected no resources, got %v", req.Resources)
	}
}

func TestResolveResources_MissingParam_GracefulSkip(t *testing.T) {
	// EC2 with no InstanceId in body.
	body := "Action=TerminateInstances&Version=2016-11-15"
	req := &AWSRequest{
		Service:     "ec2",
		Region:      "us-east-1",
		Action:      "TerminateInstances",
		AccessKeyID: "AKID",
	}
	r := makeRequest("POST", "https://ec2.us-east-1.amazonaws.com/", body, nil)
	resolver := &mockResolver{accountID: "123456789012"}

	err := ResolveResources(context.Background(), req, r, []byte(body), resolver)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	// No resources since param is missing — graceful skip.
	if len(req.Resources) != 0 {
		t.Errorf("expected no resources for missing param, got %v", req.Resources)
	}
}

func TestResolveResources_EmptyAction(t *testing.T) {
	req := &AWSRequest{
		Service: "s3",
		Action:  "",
	}
	r := makeRequest("GET", "https://s3.amazonaws.com/", "", nil)

	err := ResolveResources(context.Background(), req, r, nil, nil)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(req.Resources) != 0 {
		t.Errorf("expected no resources, got %v", req.Resources)
	}
}

func TestSQSURLToARN(t *testing.T) {
	tests := []struct {
		url  string
		want string
	}{
		{"https://sqs.us-east-1.amazonaws.com/123456789012/my-queue", "arn:aws:sqs:us-east-1:123456789012:my-queue"},
		{"https://sqs.eu-west-1.amazonaws.com/987654321098/test-q", "arn:aws:sqs:eu-west-1:987654321098:test-q"},
		{"invalid-url", ""},
	}
	for _, tt := range tests {
		got := sqsURLToARN(tt.url)
		if got != tt.want {
			t.Errorf("sqsURLToARN(%q) = %q, want %q", tt.url, got, tt.want)
		}
	}
}

func TestExtractPlaceholders(t *testing.T) {
	tests := []struct {
		template string
		want     []string
	}{
		{"function:{FunctionName}", []string{"FunctionName"}},
		{"instance/{InstanceId}", []string{"InstanceId"}},
		{"{Bucket}/{Key}", []string{"Bucket", "Key"}},
		{"function:{FunctionName}:{Alias}", []string{"FunctionName", "Alias"}},
		{"no-placeholders", nil},
	}
	for _, tt := range tests {
		got := extractPlaceholders(tt.template)
		if len(got) != len(tt.want) {
			t.Errorf("extractPlaceholders(%q) = %v, want %v", tt.template, got, tt.want)
			continue
		}
		for i := range got {
			if got[i] != tt.want[i] {
				t.Errorf("extractPlaceholders(%q)[%d] = %q, want %q", tt.template, i, got[i], tt.want[i])
			}
		}
	}
}

func TestExtractS3Params_VirtualHosted(t *testing.T) {
	req := &AWSRequest{Host: "my-bucket.s3.us-east-1.amazonaws.com"}
	r := makeRequest("GET", "https://my-bucket.s3.us-east-1.amazonaws.com/path/to/key", "", nil)
	params := extractS3Params(req, r)

	if params["Bucket"] != "my-bucket" {
		t.Errorf("Bucket = %q, want %q", params["Bucket"], "my-bucket")
	}
	if params["Key"] != "path/to/key" {
		t.Errorf("Key = %q, want %q", params["Key"], "path/to/key")
	}
}

func TestExtractS3Params_PathStyle(t *testing.T) {
	req := &AWSRequest{Host: "s3.us-east-1.amazonaws.com"}
	r := makeRequest("GET", "https://s3.us-east-1.amazonaws.com/my-bucket/my-key", "", nil)
	params := extractS3Params(req, r)

	if params["Bucket"] != "my-bucket" {
		t.Errorf("Bucket = %q, want %q", params["Bucket"], "my-bucket")
	}
	if params["Key"] != "my-key" {
		t.Errorf("Key = %q, want %q", params["Key"], "my-key")
	}
}

func TestExtractFromQueryBody_NumberedParams(t *testing.T) {
	body := "InstanceId.1=i-abc&InstanceId.2=i-def&InstanceId.3=i-ghi"
	got := extractFromQueryBody("InstanceId", []byte(body))
	if len(got) != 3 {
		t.Fatalf("expected 3 values, got %d: %v", len(got), got)
	}
	if got[0] != "i-abc" || got[1] != "i-def" || got[2] != "i-ghi" {
		t.Errorf("got %v", got)
	}
}

func TestExtractFromJSONBody(t *testing.T) {
	body := `{"TableName":"my-table","Other":"value"}`
	got := extractFromJSONBody("TableName", []byte(body))
	if len(got) != 1 || got[0] != "my-table" {
		t.Errorf("got %v, want [my-table]", got)
	}

	got = extractFromJSONBody("Missing", []byte(body))
	if len(got) != 0 {
		t.Errorf("expected empty for missing key, got %v", got)
	}
}

func TestExtractFromJSONBody_Array(t *testing.T) {
	body := `{"Items":["a","b","c"]}`
	got := extractFromJSONBody("Items", []byte(body))
	if len(got) != 3 {
		t.Fatalf("expected 3 values, got %d: %v", len(got), got)
	}
	if strings.Join(got, ",") != "a,b,c" {
		t.Errorf("got %v", got)
	}
}
