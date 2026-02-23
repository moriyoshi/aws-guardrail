package proxy

import (
	"bytes"
	"fmt"
	"io"
	"net/http"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
	"github.com/moriyoshi/aws-guardrail/internal/credential"
)

// CredentialTransport applies credential handling (signing, passthrough, etc.)
// before forwarding the request to the inner transport. In the reverse proxy
// transport chain, this must be placed AFTER ReverseTransport so that the Host
// header has already been rewritten to the real AWS endpoint before signing.
type CredentialTransport struct {
	inner       http.RoundTripper
	credHandler credential.Handler
}

func NewCredentialTransport(inner http.RoundTripper, credHandler credential.Handler) *CredentialTransport {
	if inner == nil {
		inner = http.DefaultTransport
	}
	return &CredentialTransport{inner: inner, credHandler: credHandler}
}

func (t *CredentialTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	// Read body for credential handling (e.g. SigV4 signing needs the payload hash).
	body, err := io.ReadAll(r.Body)
	if err != nil {
		return nil, fmt.Errorf("credential transport: reading body: %w", err)
	}

	// Extract service/region from SigV4 Authorization header.
	service, region := "", ""
	if auth := r.Header.Get("Authorization"); auth != "" {
		if info := awsparse.ParseSigV4(auth); info != nil {
			service = info.Service
			region = info.Region
		}
	}

	if err := t.credHandler.Handle(r, body, service, region); err != nil {
		return nil, fmt.Errorf("credential transport: %w", err)
	}

	// Restore body for the inner transport.
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))

	return t.inner.RoundTrip(r)
}
