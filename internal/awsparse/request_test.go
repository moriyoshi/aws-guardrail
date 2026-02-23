package awsparse

import (
	"net/http"
	"strings"
	"testing"
)

func TestParseRequest_QueryProtocol(t *testing.T) {
	body := "Action=DescribeInstances&Version=2016-11-15"
	r, _ := http.NewRequest("POST", "http://ec2.us-east-1.amazonaws.com/", strings.NewReader(body))
	r.Host = "ec2.us-east-1.amazonaws.com"
	r.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	req, err := ParseRequest(r, []byte(body))
	if err != nil {
		t.Fatal(err)
	}
	if req.Service != "ec2" {
		t.Errorf("Service = %q, want ec2", req.Service)
	}
	if req.Region != "us-east-1" {
		t.Errorf("Region = %q, want us-east-1", req.Region)
	}
	if req.Action != "DescribeInstances" {
		t.Errorf("Action = %q, want DescribeInstances", req.Action)
	}
}

func TestParseRequest_JSONProtocol(t *testing.T) {
	r, _ := http.NewRequest("POST", "http://dynamodb.us-east-1.amazonaws.com/", strings.NewReader("{}"))
	r.Host = "dynamodb.us-east-1.amazonaws.com"
	r.Header.Set("X-Amz-Target", "DynamoDB_20120810.GetItem")

	req, err := ParseRequest(r, []byte("{}"))
	if err != nil {
		t.Fatal(err)
	}
	if req.Service != "dynamodb" {
		t.Errorf("Service = %q, want dynamodb", req.Service)
	}
	if req.Action != "GetItem" {
		t.Errorf("Action = %q, want GetItem", req.Action)
	}
}

func TestParseRequest_RESTProtocol(t *testing.T) {
	r, _ := http.NewRequest("DELETE", "http://lambda.us-east-1.amazonaws.com/2015-03-31/functions/my-func", nil)
	r.Host = "lambda.us-east-1.amazonaws.com"

	req, err := ParseRequest(r, nil)
	if err != nil {
		t.Fatal(err)
	}
	if req.Service != "lambda" {
		t.Errorf("Service = %q, want lambda", req.Service)
	}
	if req.Action != "DeleteFunction" {
		t.Errorf("Action = %q, want DeleteFunction", req.Action)
	}
}

func TestMatchURIPattern(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"/2015-03-31/functions/{FunctionName}", "/2015-03-31/functions/my-func", true},
		{"/2015-03-31/functions/{FunctionName}/invocations", "/2015-03-31/functions/my-func/invocations", true},
		{"/2015-03-31/functions/{FunctionName}", "/2015-03-31/functions/my-func/invocations", false},
		{"/{Key+}", "/any/path/here", true},
	}
	for _, tt := range tests {
		score := matchURIPattern(tt.pattern, tt.path)
		got := score >= 0
		if got != tt.want {
			t.Errorf("matchURIPattern(%q, %q) match=%v (score=%d), want match=%v",
				tt.pattern, tt.path, got, score, tt.want)
		}
	}
}
