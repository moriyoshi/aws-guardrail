package proxy

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/moriyoshi/aws-guardrail/internal/credential"
	"github.com/stretchr/testify/assert"
)

// recordingCredHandler records the Host header seen at signing time.
type recordingCredHandler struct {
	inner    credential.Handler
	seenHost string
}

func (h *recordingCredHandler) Handle(r *http.Request, body []byte, service, region string) error {
	h.seenHost = r.Host
	return h.inner.Handle(r, body, service, region)
}

func TestCredentialTransport_SignsAfterHostRewrite(t *testing.T) {
	// Simulate the reverse proxy transport chain:
	// ReverseTransport → CredentialTransport → upstream
	//
	// The credential handler must see the rewritten Host (real AWS endpoint),
	// not the original proxy Host (localhost:8080).

	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok")
	}))
	defer upstream.Close()

	cred := &recordingCredHandler{inner: credential.NewPassthrough()}
	credTransport := NewCredentialTransport(http.DefaultTransport, cred)
	rt, err := NewReverseTransport(credTransport, upstream.URL)
	assert.NoError(t, err)

	// Client sends request to localhost:8080 (proxy) with SigV4 identifying s3/us-east-1.
	req := httptest.NewRequest("GET", "http://localhost:8080/mybucket/mykey", nil)
	req.Host = "localhost:8080"
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123")

	resp, err := rt.RoundTrip(req)
	assert.NoError(t, err)
	defer resp.Body.Close()

	// The credential handler must have seen the upstream host (not localhost:8080).
	// In production (without upstream override), this would be s3.us-east-1.amazonaws.com.
	// With the test upstream, it sees the test server's host.
	upstreamHost := strings.TrimPrefix(upstream.URL, "http://")
	assert.Equal(t, upstreamHost, cred.seenHost, "credential handler should see the rewritten Host, not the proxy Host")
}

func TestCredentialTransport_ReverseMode_ProductionHost(t *testing.T) {
	// Verify the Host seen by credential handler when no upstream override is set.
	// Without an upstream, ReverseTransport rewrites to the real AWS endpoint.
	// We can't actually connect to AWS, but we can verify the Host is correct
	// by using a recording transport that captures the final request.

	var finalHost string
	captureTransport := roundTripFunc(func(r *http.Request) (*http.Response, error) {
		finalHost = r.Host
		return &http.Response{
			StatusCode: http.StatusOK,
			Body:       io.NopCloser(strings.NewReader("ok")),
		}, nil
	})

	cred := &recordingCredHandler{inner: credential.NewPassthrough()}
	credTransport := NewCredentialTransport(captureTransport, cred)
	rt, err := NewReverseTransport(credTransport, "")
	assert.NoError(t, err)

	req := httptest.NewRequest("GET", "http://localhost:8080/mybucket/mykey", nil)
	req.Host = "localhost:8080"
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/s3/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123")

	resp, err := rt.RoundTrip(req)
	assert.NoError(t, err)
	defer resp.Body.Close()

	// In production reverse mode (no upstream), the Host should be rewritten to real AWS.
	assert.Equal(t, "s3.us-east-1.amazonaws.com", cred.seenHost, "credential handler should see the real AWS Host")
	assert.Equal(t, "s3.us-east-1.amazonaws.com", finalHost, "final transport should see the real AWS Host")
}

// roundTripFunc adapts a function to http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }
