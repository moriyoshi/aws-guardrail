package authn

import (
	"fmt"
	"net/http"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
	"github.com/moriyoshi/aws-guardrail/internal/credential"
)

// AuthResult holds the result of a successful authentication.
type AuthResult struct {
	AccessKeyID         string
	UpstreamCredentials *credential.UpstreamCredentials // nil = use default
}

// Authenticator verifies client identity from an HTTP request.
type Authenticator interface {
	Authenticate(r *http.Request, body []byte) (*AuthResult, error)
}

// SigV4Authenticator verifies AWS SigV4 signatures against a credential store.
type SigV4Authenticator struct {
	store *CredentialStore
}

// NewSigV4Authenticator creates an authenticator backed by the given credential store.
func NewSigV4Authenticator(store *CredentialStore) *SigV4Authenticator {
	return &SigV4Authenticator{store: store}
}

// Authenticate parses the Authorization header, looks up the access key in the
// store, and verifies the SigV4 signature.
func (a *SigV4Authenticator) Authenticate(r *http.Request, body []byte) (*AuthResult, error) {
	auth := r.Header.Get("Authorization")
	if auth == "" {
		return nil, fmt.Errorf("missing Authorization header")
	}

	info := awsparse.ParseSigV4(auth)
	if info == nil {
		return nil, fmt.Errorf("invalid Authorization header: not SigV4")
	}

	cred := a.store.Lookup(info.AccessKeyID)
	if cred == nil {
		return nil, fmt.Errorf("unknown access key: %s", info.AccessKeyID)
	}

	// For temporary credentials, verify the session token matches.
	if cred.SessionToken != "" {
		token := r.Header.Get("X-Amz-Security-Token")
		if token != cred.SessionToken {
			return nil, fmt.Errorf("session token mismatch for access key: %s", info.AccessKeyID)
		}
	}

	err := VerifySigV4(r, body, info, cred.SecretAccessKey)
	if err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}

	return &AuthResult{
		AccessKeyID:         info.AccessKeyID,
		UpstreamCredentials: cred.UpstreamCredentials,
	}, nil
}
