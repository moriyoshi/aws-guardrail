package policy

import (
	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
	"github.com/moriyoshi/aws-guardrail/pkg/wildcard"
)

// matchesAction checks if any action pattern matches the given action string.
// action format: "service:ActionName" (e.g., "ec2:DescribeInstances")
func matchesAction(patterns []string, action string) bool {
	for _, pattern := range patterns {
		if wildcard.MatchCaseInsensitive(pattern, action) {
			return true
		}
	}
	return false
}

// matchesResource checks if any resource pattern matches any of the request's resources.
// If the request has no resources, we match against "*" patterns.
func matchesResource(patterns []string, resources []string) bool {
	if len(resources) == 0 {
		// No resources in request — match if pattern is "*".
		for _, pattern := range patterns {
			if pattern == "*" {
				return true
			}
		}
		return false
	}
	for _, resource := range resources {
		for _, pattern := range patterns {
			if wildcard.Match(pattern, resource) {
				return true
			}
		}
	}
	return false
}

// matchesConditions checks if all conditions in the statement are satisfied.
func matchesConditions(conditions map[string]map[string][]string, req *awsparse.AWSRequest) bool {
	if len(conditions) == 0 {
		return true
	}

	for operator, kvs := range conditions {
		for key, values := range kvs {
			reqValue, ok := resolveConditionKey(key, req)
			if !ok {
				// Unknown condition key — fail closed to prevent policy bypass.
				return false
			}
			if !evaluateCondition(operator, reqValue, values) {
				return false
			}
		}
	}
	return true
}
