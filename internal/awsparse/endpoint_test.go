package awsparse

import "testing"

func TestParseEndpoint(t *testing.T) {
	tests := []struct {
		host        string
		wantService string
		wantRegion  string
	}{
		{"ec2.us-east-1.amazonaws.com", "ec2", "us-east-1"},
		{"iam.amazonaws.com", "iam", "us-east-1"},
		{"dynamodb.ap-northeast-1.amazonaws.com", "dynamodb", "ap-northeast-1"},
		{"mybucket.s3.us-west-2.amazonaws.com", "s3", "us-west-2"},
		{"s3.us-west-2.amazonaws.com", "s3", "us-west-2"},
		{"lambda.eu-west-1.amazonaws.com:443", "lambda", "eu-west-1"},
		{"localhost:8080", "", ""},
		{"example.com", "", ""},
	}
	for _, tt := range tests {
		svc, region := ParseEndpoint(tt.host)
		if svc != tt.wantService || region != tt.wantRegion {
			t.Errorf("ParseEndpoint(%q) = (%q, %q), want (%q, %q)",
				tt.host, svc, region, tt.wantService, tt.wantRegion)
		}
	}
}
