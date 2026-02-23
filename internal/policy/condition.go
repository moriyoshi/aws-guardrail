package policy

import (
	"strconv"
	"strings"
	"time"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
	"github.com/moriyoshi/aws-guardrail/pkg/wildcard"
)

// resolveConditionKey resolves a condition key to its value from the request.
// The second return value indicates whether the key was recognized. Unrecognized
// keys must be handled by failing closed to prevent policy bypass.
func resolveConditionKey(key string, req *awsparse.AWSRequest) (string, bool) {
	switch strings.ToLower(key) {
	case "aws:requestedregion":
		return req.Region, true
	case "aws:sourceip":
		return req.SourceIP, true
	case "aws:currenttime":
		return time.Now().UTC().Format(time.RFC3339), true
	case "aws:epochtime":
		return strconv.FormatInt(time.Now().Unix(), 10), true
	case "aws:principalaccount":
		return req.AccountID, true
	case "aws:accesskeyid":
		return req.AccessKeyID, true
	default:
		return "", false
	}
}

// evaluateCondition evaluates a single condition operator against a request value.
func evaluateCondition(operator string, reqValue string, condValues []string) bool {
	switch operator {
	case "StringEquals":
		return stringEquals(reqValue, condValues)
	case "StringNotEquals":
		return stringNotEquals(reqValue, condValues)
	case "StringEqualsIgnoreCase":
		return stringEqualsIgnoreCase(reqValue, condValues)
	case "StringNotEqualsIgnoreCase":
		return stringNotEqualsIgnoreCase(reqValue, condValues)
	case "StringLike":
		return stringLike(reqValue, condValues)
	case "StringNotLike":
		return stringNotLike(reqValue, condValues)
	case "ArnLike":
		return arnLike(reqValue, condValues)
	case "ArnNotLike":
		return arnNotLike(reqValue, condValues)
	case "ArnEquals":
		return stringEquals(reqValue, condValues)
	case "ArnNotEquals":
		return stringNotEquals(reqValue, condValues)
	default:
		// Unknown operator — fail closed. Returning true here would allow an
		// attacker to bypass policy by introducing an unrecognized operator,
		// so we deny by default to maintain a secure posture.
		return false
	}
}

func stringEquals(reqValue string, condValues []string) bool {
	for _, v := range condValues {
		if reqValue == v {
			return true
		}
	}
	return false
}

func stringNotEquals(reqValue string, condValues []string) bool {
	for _, v := range condValues {
		if reqValue == v {
			return false
		}
	}
	return true
}

func stringEqualsIgnoreCase(reqValue string, condValues []string) bool {
	for _, v := range condValues {
		if strings.EqualFold(reqValue, v) {
			return true
		}
	}
	return false
}

func stringNotEqualsIgnoreCase(reqValue string, condValues []string) bool {
	for _, v := range condValues {
		if strings.EqualFold(reqValue, v) {
			return false
		}
	}
	return true
}

// arnMatchSegments checks whether an ARN value matches a pattern by comparing
// each colon-separated segment independently using wildcard matching.
func arnMatchSegments(pattern, value string) bool {
	patSegs := strings.Split(pattern, ":")
	valSegs := strings.Split(value, ":")
	if len(patSegs) != len(valSegs) {
		return false
	}
	for i := range patSegs {
		if !wildcard.Match(patSegs[i], valSegs[i]) {
			return false
		}
	}
	return true
}

func arnLike(reqValue string, condValues []string) bool {
	for _, pattern := range condValues {
		if arnMatchSegments(strings.ToLower(pattern), strings.ToLower(reqValue)) {
			return true
		}
	}
	return false
}

func arnNotLike(reqValue string, condValues []string) bool {
	for _, pattern := range condValues {
		if arnMatchSegments(strings.ToLower(pattern), strings.ToLower(reqValue)) {
			return false
		}
	}
	return true
}

func stringLike(reqValue string, condValues []string) bool {
	for _, pattern := range condValues {
		if wildcard.MatchCaseInsensitive(pattern, reqValue) {
			return true
		}
	}
	return false
}

func stringNotLike(reqValue string, condValues []string) bool {
	for _, pattern := range condValues {
		if wildcard.MatchCaseInsensitive(pattern, reqValue) {
			return false
		}
	}
	return true
}
