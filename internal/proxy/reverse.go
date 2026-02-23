package proxy

import (
	"net/http"
	"net/url"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
)

// ReverseTransport rewrites the request URL to point at the real AWS endpoint
// (or a configured upstream) before forwarding. Used in "reverse" mode where
// the client sends requests to the proxy as if it were AWS (via AWS_ENDPOINT_URL).
type ReverseTransport struct {
	inner    http.RoundTripper
	upstream *url.URL // if set, all requests go here instead of real AWS
}

func NewReverseTransport(inner http.RoundTripper, upstream string) (*ReverseTransport, error) {
	if inner == nil {
		inner = http.DefaultTransport
	}
	t := &ReverseTransport{inner: inner}
	if upstream != "" {
		u, err := url.Parse(upstream)
		if err != nil {
			return nil, err
		}
		t.upstream = u
	}
	return t, nil
}

func (t *ReverseTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""

	if t.upstream != nil {
		// Forward to the configured upstream (e.g. moto for testing).
		outReq.URL = &url.URL{
			Scheme:   t.upstream.Scheme,
			Host:     t.upstream.Host,
			Path:     r.URL.Path,
			RawQuery: r.URL.RawQuery,
		}
		outReq.Host = t.upstream.Host
		return t.inner.RoundTrip(outReq)
	}

	service, region := "", ""

	// In reverse mode, the Host header points to our proxy, not AWS.
	// Extract service and region from SigV4 Authorization header.
	if auth := r.Header.Get("Authorization"); auth != "" {
		if info := awsparse.ParseSigV4(auth); info != nil {
			service = info.Service
			region = info.Region
		}
	}

	if service == "" || region == "" {
		// Cannot determine target — forward as-is (will likely fail at AWS).
		return t.inner.RoundTrip(outReq)
	}

	// The SigV4 service field is the signing name, which may differ from the endpoint prefix.
	endpointPrefix := awsparse.ResolveEndpointPrefix(service)

	// Build the real AWS URL.
	targetHost := endpointPrefix + "." + region + ".amazonaws.com"
	outReq.URL = &url.URL{
		Scheme:   "https",
		Host:     targetHost,
		Path:     r.URL.Path,
		RawQuery: r.URL.RawQuery,
	}
	outReq.Host = targetHost

	return t.inner.RoundTrip(outReq)
}
