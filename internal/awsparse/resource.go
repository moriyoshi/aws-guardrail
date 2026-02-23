package awsparse

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
)

// ResolveResources populates req.Resources with ARNs constructed from request parameters.
// Errors are returned but callers should treat them as non-fatal (best-effort).
func ResolveResources(ctx context.Context, req *AWSRequest, r *http.Request, body []byte, resolver CallerAccountResolver) error {
	if req.Service == "" || req.Action == "" {
		return nil
	}

	// Look up binding: generated (Smithy) first, then fallback table.
	binding, found := lookupBinding(req.Service, req.Action)
	if !found {
		return nil
	}

	svcInfo, _ := LookupService(req.Service)

	// Extract parameter values from the request.
	params, err := extractParams(binding, svcInfo, req, r, body)
	if err != nil {
		return fmt.Errorf("extracting params: %w", err)
	}

	// Build ARNs from the template.
	arns, err := buildARNs(binding, svcInfo, req, params, ctx, resolver)
	if err != nil {
		return fmt.Errorf("building ARNs: %w", err)
	}

	req.Resources = append(req.Resources, arns...)
	return nil
}

// lookupBinding finds a ResourceBinding for the given service and action.
func lookupBinding(service, action string) (ResourceBinding, bool) {
	if svcInfo, ok := LookupService(service); ok {
		if rb, ok := svcInfo.ResourceBindings[action]; ok {
			return rb, true
		}
	}
	if svcBindings, ok := FallbackResourceBindings[service]; ok {
		if rb, ok := svcBindings[action]; ok {
			return rb, true
		}
	}
	return ResourceBinding{}, false
}

// extractParams extracts parameter values from the request based on protocol.
// Returns a map of param name → list of values (multi-valued for EC2 numbered params).
func extractParams(binding ResourceBinding, svcInfo ServiceInfo, req *AWSRequest, r *http.Request, body []byte) (map[string][]string, error) {
	result := map[string][]string{}

	// Determine which placeholders we need to fill.
	placeholders := extractPlaceholders(binding.ARNTemplate)
	if len(placeholders) == 0 {
		return result, nil
	}

	for _, ph := range placeholders {
		paramName := ph
		location := ""
		if ps, ok := binding.Params[ph]; ok {
			if ps.Name != "" {
				paramName = ps.Name
			}
			location = ps.Location
		}

		// S3 special case: extract Bucket and Key from host/path.
		if req.Service == "s3" && (paramName == "Bucket" || paramName == "Key") {
			vals := extractS3Params(req, r)
			if v, ok := vals[paramName]; ok {
				result[ph] = []string{v}
			}
			continue
		}

		values := extractParamValues(paramName, location, svcInfo, r, body)
		if len(values) > 0 {
			result[ph] = values
		}
	}

	return result, nil
}

// extractParamValues extracts values for a parameter from the request.
func extractParamValues(paramName, location string, svcInfo ServiceInfo, r *http.Request, body []byte) []string {
	switch svcInfo.Protocol {
	case "query", "ec2":
		return extractFromQueryBody(paramName, body)
	case "json1.0", "json1.1":
		return extractFromJSONBody(paramName, body)
	case "rest-json":
		if location == "uri" {
			if v := extractFromURI(paramName, svcInfo, r); v != "" {
				return []string{v}
			}
		}
		if location == "querystring" {
			if v := r.URL.Query().Get(paramName); v != "" {
				return []string{v}
			}
		}
		// Fall back to body for rest-json.
		return extractFromJSONBody(paramName, body)
	case "rest-xml":
		if location == "uri" {
			if v := extractFromURI(paramName, svcInfo, r); v != "" {
				return []string{v}
			}
		}
		if location == "querystring" {
			if v := r.URL.Query().Get(paramName); v != "" {
				return []string{v}
			}
		}
		// For REST-XML, try URI params first (most resource IDs are in the URI).
		if v := extractFromURI(paramName, svcInfo, r); v != "" {
			return []string{v}
		}
		return nil
	default:
		// Auto-detect: try query params, then JSON body.
		if v := r.URL.Query().Get(paramName); v != "" {
			return []string{v}
		}
		return extractFromJSONBody(paramName, body)
	}
}

// extractFromQueryBody extracts parameters from a URL-encoded body (query/ec2 protocols).
// Handles EC2-style numbered parameters like InstanceId.1, InstanceId.2, etc.
func extractFromQueryBody(paramName string, body []byte) []string {
	if len(body) == 0 {
		return nil
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return nil
	}

	// Try direct match first.
	if v := vals.Get(paramName); v != "" {
		return []string{v}
	}

	// Try EC2-style numbered params: ParamName.1, ParamName.2, etc.
	// Also try ParamName.member.1, ParamName.member.2 (Query protocol style).
	var results []string
	for i := 1; ; i++ {
		key := fmt.Sprintf("%s.%d", paramName, i)
		v := vals.Get(key)
		if v == "" {
			// Try member.N style.
			key = fmt.Sprintf("%s.member.%d", paramName, i)
			v = vals.Get(key)
		}
		if v == "" {
			break
		}
		results = append(results, v)
	}
	return results
}

// extractFromJSONBody extracts a top-level field from a JSON body.
func extractFromJSONBody(paramName string, body []byte) []string {
	if len(body) == 0 {
		return nil
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(body, &obj); err != nil {
		return nil
	}
	raw, ok := obj[paramName]
	if !ok {
		return nil
	}

	// Try as string first.
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		return []string{s}
	}

	// Try as array of strings.
	var arr []string
	if err := json.Unmarshal(raw, &arr); err == nil {
		return arr
	}

	return nil
}

var uriParamRe = regexp.MustCompile(`\{(\w+)\+?\}`)

// extractFromURI matches the request path against route patterns to extract path parameters.
func extractFromURI(paramName string, svcInfo ServiceInfo, r *http.Request) string {
	for _, route := range svcInfo.Routes {
		if route.Method != r.Method {
			continue
		}
		routePath := route.URI
		if idx := strings.IndexByte(routePath, '?'); idx != -1 {
			routePath = routePath[:idx]
		}

		patternParts := splitPath(routePath)
		pathParts := splitPath(r.URL.Path)

		if len(patternParts) > len(pathParts) {
			continue
		}

		matched := true
		value := ""
		for i, pp := range patternParts {
			if strings.HasPrefix(pp, "{") && strings.HasSuffix(pp, "}") {
				name := pp[1 : len(pp)-1]
				isGreedy := strings.HasSuffix(name, "+")
				if isGreedy {
					name = name[:len(name)-1]
				}
				if name == paramName {
					if isGreedy {
						value = strings.Join(pathParts[i:], "/")
					} else {
						value = pathParts[i]
					}
				}
				if isGreedy {
					break // Greedy consumes rest.
				}
			} else if i >= len(pathParts) || pathParts[i] != pp {
				matched = false
				break
			}
		}

		if matched && value != "" {
			return value
		}
	}
	return ""
}

// extractS3Params extracts Bucket and Key from S3 request host/path.
func extractS3Params(req *AWSRequest, r *http.Request) map[string]string {
	result := map[string]string{}

	host := req.Host
	if idx := strings.LastIndex(host, ":"); idx != -1 {
		host = host[:idx]
	}

	path := strings.TrimPrefix(r.URL.Path, "/")

	// Virtual-hosted style: {bucket}.s3.{region}.amazonaws.com
	// or {bucket}.s3.amazonaws.com
	if strings.HasSuffix(host, ".amazonaws.com") {
		prefix := strings.TrimSuffix(host, ".amazonaws.com")
		parts := strings.SplitN(prefix, ".", 2)
		if len(parts) >= 2 && (parts[1] == "s3" || strings.HasPrefix(parts[1], "s3.") || strings.HasPrefix(parts[1], "s3-")) {
			// Virtual-hosted style.
			result["Bucket"] = parts[0]
			if path != "" {
				result["Key"] = path
			}
			return result
		}
	}

	// Path-style: s3.{region}.amazonaws.com/{bucket}/{key}
	if path != "" {
		parts := strings.SplitN(path, "/", 2)
		result["Bucket"] = parts[0]
		if len(parts) > 1 && parts[1] != "" {
			result["Key"] = parts[1]
		}
	}

	return result
}

// extractPlaceholders returns placeholder names from an ARN template like "function:{FunctionName}".
func extractPlaceholders(template string) []string {
	matches := uriParamRe.FindAllStringSubmatch(template, -1)
	result := make([]string, 0, len(matches))
	for _, m := range matches {
		result = append(result, m[1])
	}
	return result
}

// buildARNs constructs full ARN(s) from the binding template and extracted parameters.
func buildARNs(binding ResourceBinding, svcInfo ServiceInfo, req *AWSRequest, params map[string][]string, ctx context.Context, resolver CallerAccountResolver) ([]string, error) {
	template := binding.ARNTemplate

	// Check if any extracted value is already an ARN — use as-is.
	for _, values := range params {
		for _, v := range values {
			if strings.HasPrefix(v, "arn:") {
				return []string{v}, nil
			}
		}
	}

	// SQS special case: convert QueueUrl to ARN.
	if req.Service == "sqs" {
		if urls, ok := params["QueueArn"]; ok && len(urls) > 0 {
			arn := sqsURLToARN(urls[0])
			if arn != "" {
				return []string{arn}, nil
			}
		}
	}

	// Determine how many ARNs to produce (multi-valued params like EC2 InstanceId).
	maxValues := 1
	multiParam := ""
	for ph, values := range params {
		if len(values) > maxValues {
			maxValues = len(values)
			multiParam = ph
		}
	}

	// Resolve account ID if needed.
	arnNamespace := svcInfo.ArnNamespace
	if arnNamespace == "" {
		arnNamespace = req.Service
	}

	region := req.Region
	accountID := ""

	// S3 uses empty region and account in ARNs.
	if req.Service == "s3" {
		region = ""
		accountID = ""
	} else {
		if resolver != nil && req.AccessKeyID != "" {
			var err error
			accountID, err = resolver.ResolveAccountID(ctx, req.AccessKeyID)
			if err != nil {
				// Non-fatal: continue with empty account.
				accountID = ""
			}
		}
	}

	var arns []string
	for i := 0; i < maxValues; i++ {
		resource := template
		allResolved := true

		for ph, values := range params {
			var val string
			if ph == multiParam {
				if i < len(values) {
					val = values[i]
				} else {
					allResolved = false
					break
				}
			} else {
				if len(values) > 0 {
					val = values[0]
				} else {
					allResolved = false
					break
				}
			}
			resource = strings.ReplaceAll(resource, "{"+ph+"}", val)
		}

		if !allResolved {
			continue
		}

		// Check for unresolved placeholders.
		if strings.Contains(resource, "{") {
			continue
		}

		arn := fmt.Sprintf("arn:aws:%s:%s:%s:%s", arnNamespace, region, accountID, resource)
		arns = append(arns, arn)
	}

	return arns, nil
}

// sqsURLToARN converts an SQS queue URL to an ARN.
// URL format: https://sqs.{region}.amazonaws.com/{account}/{queueName}
func sqsURLToARN(queueURL string) string {
	u, err := url.Parse(queueURL)
	if err != nil {
		return ""
	}

	// Extract region from host.
	host := u.Hostname()
	region := ""
	if strings.HasPrefix(host, "sqs.") && strings.HasSuffix(host, ".amazonaws.com") {
		region = strings.TrimPrefix(host, "sqs.")
		region = strings.TrimSuffix(region, ".amazonaws.com")
	}

	// Path: /{account}/{queueName}
	path := strings.TrimPrefix(u.Path, "/")
	parts := strings.SplitN(path, "/", 2)
	if len(parts) != 2 {
		return ""
	}

	return fmt.Sprintf("arn:aws:sqs:%s:%s:%s", region, parts[0], parts[1])
}
