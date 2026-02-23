package wildcard

import "testing"

func TestMatch(t *testing.T) {
	tests := []struct {
		pattern string
		name    string
		want    bool
	}{
		{"*", "anything", true},
		{"*", "", true},
		{"ec2:Describe*", "ec2:DescribeInstances", true},
		{"ec2:Describe*", "ec2:TerminateInstances", false},
		{"s3:Get*", "s3:GetObject", true},
		{"s3:Get*", "s3:PutObject", false},
		{"ec2:*", "ec2:DescribeInstances", true},
		{"iam:Create*", "iam:CreateUser", true},
		{"iam:Create*", "iam:DeleteUser", false},
		{"exact", "exact", true},
		{"exact", "other", false},
		{"a?c", "abc", true},
		{"a?c", "ac", false},
		{"a*c", "ac", true},
		{"a*c", "abbc", true},
		{"a*c", "ab", false},
		{"**", "anything", true},
		{"", "", true},
		{"", "x", false},
	}

	for _, tt := range tests {
		got := Match(tt.pattern, tt.name)
		if got != tt.want {
			t.Errorf("Match(%q, %q) = %v, want %v", tt.pattern, tt.name, got, tt.want)
		}
	}
}

func TestMatchCaseInsensitive(t *testing.T) {
	if !MatchCaseInsensitive("EC2:Describe*", "ec2:describeinstances") {
		t.Error("expected case-insensitive match")
	}
}
