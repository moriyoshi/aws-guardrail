package awsparse

import (
	"bytes"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// AWSRequest holds parsed information about an AWS API request.
type AWSRequest struct {
	Service     string
	Region      string
	Action      string
	Resources   []string
	Host        string
	Method      string
	Path        string
	SourceIP    string
	AccessKeyID string
	AccountID   string
}

// ParseRequest inspects an HTTP request and extracts AWS service, region, and action.
// The host may come from the Host header (reverse proxy) or from the request URL (forward proxy).
func ParseRequest(r *http.Request, body []byte) (*AWSRequest, error) {
	host := r.Host
	if host == "" {
		host = r.URL.Host
	}

	service, region := ParseEndpoint(host)

	// Try SigV4 header for service/region and access key.
	var accessKeyID string
	if auth := r.Header.Get("Authorization"); auth != "" {
		if info := ParseSigV4(auth); info != nil {
			if service == "" {
				service = ResolveEndpointPrefix(info.Service)
				// Disambiguate when multiple services share the same signing name
				// by checking the X-Amz-Target header prefix (for JSON protocols).
				if target := r.Header.Get("X-Amz-Target"); target != "" {
					if idx := strings.LastIndex(target, "."); idx != -1 {
						targetPrefix := target[:idx]
						svcInfo, ok := LookupService(service)
						if !ok || svcInfo.TargetPrefix != targetPrefix {
							if better := FindServiceByTargetPrefix(info.Service, targetPrefix); better != "" {
								service = better
							}
						}
					}
				}
			}
			if region == "" {
				region = info.Region
			}
			accessKeyID = info.AccessKeyID
		}
	}

	// Extract source IP from RemoteAddr.
	sourceIP := r.RemoteAddr
	if host, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		sourceIP = host
	}

	req := &AWSRequest{
		Service:     service,
		Region:      region,
		Host:        host,
		Method:      r.Method,
		Path:        r.URL.Path,
		SourceIP:    sourceIP,
		AccessKeyID: accessKeyID,
	}

	if service == "" {
		return req, nil
	}

	// Look up service info and parse action based on protocol.
	svcInfo, ok := LookupService(service)
	if !ok {
		return req, nil
	}

	switch svcInfo.Protocol {
	case "query", "ec2":
		req.Action = parseQueryAction(r, body)
	case "json1.0", "json1.1":
		req.Action = parseJSONTarget(r, svcInfo.TargetPrefix)
	case "rest-json", "rest-xml":
		// Include query string for route matching (S3 uses ?acl, ?x-id= etc.)
		requestURI := r.URL.Path
		if r.URL.RawQuery != "" {
			requestURI = r.URL.Path + "?" + r.URL.RawQuery
		}
		req.Action = matchRoute(r.Method, requestURI, svcInfo.Routes)
	}

	return req, nil
}

// parseQueryAction extracts the Action parameter from query or form body.
func parseQueryAction(r *http.Request, body []byte) string {
	// Try URL query parameters first.
	if action := r.URL.Query().Get("Action"); action != "" {
		return action
	}
	// Then try form body.
	if r.Method == http.MethodPost && len(body) > 0 {
		vals, err := url.ParseQuery(string(body))
		if err == nil {
			return vals.Get("Action")
		}
	}
	return ""
}

// parseJSONTarget extracts the action from the X-Amz-Target header.
// Format: "TargetPrefix.ActionName" or "com.amazonaws.xxx.TargetPrefix.ActionName"
// Some services (e.g., CloudTrail) use a long-form prefix in boto3.
func parseJSONTarget(r *http.Request, targetPrefix string) string {
	target := r.Header.Get("X-Amz-Target")
	if target == "" {
		return ""
	}
	if idx := strings.LastIndex(target, "."); idx != -1 {
		prefix := target[:idx]
		action := target[idx+1:]
		// Check if prefix matches exactly or ends with the expected target prefix.
		// Some SDKs send long-form prefixes like "com.amazonaws.cloudtrail.v20131101.CloudTrail_20131101".
		if targetPrefix != "" && prefix != targetPrefix && !strings.HasSuffix(prefix, "."+targetPrefix) {
			return "" // Target prefix mismatch — treat as unknown action.
		}
		return action
	}
	return target
}

// matchRoute matches an HTTP method, path, and query against a service's route table.
// URI patterns may contain {param} and {param+} placeholders, and query qualifiers
// like ?acl or ?x-id=GetObject for disambiguation (especially S3).
func matchRoute(method, requestPath string, routes []RouteEntry) string {
	// Split request path and query.
	path := requestPath
	queryStr := ""
	if idx := strings.IndexByte(requestPath, '?'); idx != -1 {
		path = requestPath[:idx]
		queryStr = requestPath[idx+1:]
	}

	reqQuery, _ := url.ParseQuery(queryStr)

	bestAction := ""
	bestScore := -1

	for _, route := range routes {
		if route.Method != method {
			continue
		}

		// Split route pattern into path and query parts.
		routePath := route.URI
		routeQuery := ""
		if idx := strings.IndexByte(route.URI, '?'); idx != -1 {
			routePath = route.URI[:idx]
			routeQuery = route.URI[idx+1:]
		}

		// Match path pattern.
		pathScore := matchURIPattern(routePath, path)
		if pathScore < 0 {
			continue
		}

		// Check query qualifier.
		queryScore := 0
		if routeQuery != "" {
			if !matchQueryQualifier(routeQuery, reqQuery) {
				continue
			}
			// Routes with query qualifiers are more specific.
			queryScore = 1000
		}

		score := pathScore + queryScore
		if score > bestScore {
			bestScore = score
			bestAction = route.Action
		}
	}

	// If no query-qualified route matched, check x-id query param
	// which AWS SDKs use to disambiguate S3 operations.
	if bestAction == "" {
		if xid := reqQuery.Get("x-id"); xid != "" {
			return xid
		}
	}

	// If still no match, try matching routes that only have x-id qualifiers
	// by ignoring the x-id qualifier. This handles S3 where the Smithy model
	// uses x-id qualifiers (e.g., GET /{Bucket}/{Key+}?x-id=GetObject) but
	// actual SDK requests for basic operations omit x-id.
	if bestAction == "" {
		// Map HTTP methods to preferred action prefixes for disambiguation.
		verbPrefix := httpMethodToActionPrefix(method)

		for _, route := range routes {
			if route.Method != method {
				continue
			}
			routePath := route.URI
			routeQuery := ""
			if idx := strings.IndexByte(route.URI, '?'); idx != -1 {
				routePath = route.URI[:idx]
				routeQuery = route.URI[idx+1:]
			}
			// Only consider routes that are purely x-id qualified (no other qualifiers).
			if routeQuery == "" || !isXIDOnlyQualifier(routeQuery) {
				continue
			}
			pathScore := matchURIPattern(routePath, path)
			if pathScore < 0 {
				continue
			}
			// Prefer actions that match the HTTP verb (e.g., GET→Get*, PUT→Put*).
			bonus := 0
			if verbPrefix != "" && strings.HasPrefix(route.Action, verbPrefix) {
				bonus = 1
			}
			if pathScore+bonus > bestScore {
				bestScore = pathScore + bonus
				bestAction = route.Action
			}
		}
	}

	return bestAction
}

// matchQueryQualifier checks if the request query matches a route's query qualifier.
// Route query can be:
//   - "acl"           → match if request has "acl" key (any value)
//   - "x-id=GetObject" → match if request has x-id=GetObject
func matchQueryQualifier(routeQuery string, reqQuery url.Values) bool {
	parts, _ := url.ParseQuery(routeQuery)
	for key, vals := range parts {
		reqVals, ok := reqQuery[key]
		if !ok {
			return false
		}
		// If route specifies a value, it must match.
		if len(vals) > 0 && vals[0] != "" {
			found := false
			for _, rv := range reqVals {
				if rv == vals[0] {
					found = true
					break
				}
			}
			if !found {
				return false
			}
		}
	}
	return true
}

// httpMethodToActionPrefix maps HTTP methods to common AWS action name prefixes.
func httpMethodToActionPrefix(method string) string {
	switch method {
	case "GET":
		return "Get"
	case "PUT":
		return "Put"
	case "DELETE":
		return "Delete"
	case "POST":
		return "Create"
	default:
		return ""
	}
}

// isXIDOnlyQualifier returns true if the route query contains only "x-id=..." and no other params.
func isXIDOnlyQualifier(routeQuery string) bool {
	parts, _ := url.ParseQuery(routeQuery)
	if len(parts) != 1 {
		return false
	}
	_, ok := parts["x-id"]
	return ok
}

// matchURIPattern matches a Smithy URI pattern against a request path.
// Returns a specificity score (higher = more specific, -1 = no match).
func matchURIPattern(pattern, path string) int {
	patternParts := splitPath(pattern)
	pathParts := splitPath(path)

	score := 0
	pi := 0 // path index

	for _, pp := range patternParts {
		if pi >= len(pathParts) {
			return -1
		}

		if strings.HasPrefix(pp, "{") && strings.HasSuffix(pp, "}") {
			paramName := pp[1 : len(pp)-1]
			if strings.HasSuffix(paramName, "+") {
				// Greedy parameter: matches all remaining segments.
				return score
			}
			// Non-greedy: matches exactly one segment.
			pi++
			continue
		}

		// Literal match.
		if pathParts[pi] != pp {
			return -1
		}
		score++
		pi++
	}

	if pi != len(pathParts) {
		return -1
	}
	return score
}

func splitPath(p string) []string {
	p = strings.Trim(p, "/")
	if p == "" {
		return nil
	}
	return strings.Split(p, "/")
}

// ReadBody reads the request body and returns it, replacing the body
// so it can be read again.
func ReadBody(r *http.Request) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	const maxBodySize = 10 * 1024 * 1024 // 10 MB
	limitedReader := io.LimitReader(r.Body, maxBodySize+1)
	body, err := io.ReadAll(limitedReader)
	if err != nil {
		return nil, err
	}
	if len(body) > maxBodySize {
		return nil, fmt.Errorf("request body exceeds maximum size of %d bytes", maxBodySize)
	}
	r.Body.Close()
	r.Body = io.NopCloser(bytes.NewReader(body))
	return body, nil
}
