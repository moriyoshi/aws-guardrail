package authn

import (
	"sync"
	"time"

	"github.com/moriyoshi/aws-guardrail/internal/credential"
)

// StoredCredential represents a credential in the store.
type StoredCredential struct {
	AccessKeyID         string
	SecretAccessKey     string
	SessionToken        string                          // non-empty for temporary credentials
	ExpiresAt           time.Time                       // zero for static credentials
	UpstreamCredentials *credential.UpstreamCredentials // nil = use default
}

// CredentialStore is a thread-safe store for client credentials (both static and temporary).
type CredentialStore struct {
	mu          sync.RWMutex
	credentials map[string]*StoredCredential
}

// NewCredentialStore creates an empty credential store.
func NewCredentialStore() *CredentialStore {
	return &CredentialStore{
		credentials: make(map[string]*StoredCredential),
	}
}

// AddStatic adds a static (never-expiring) credential.
func (s *CredentialStore) AddStatic(accessKeyID, secretAccessKey string, upstream *credential.UpstreamCredentials) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credentials[accessKeyID] = &StoredCredential{
		AccessKeyID:         accessKeyID,
		SecretAccessKey:     secretAccessKey,
		UpstreamCredentials: upstream,
	}
}

// AddTemporary adds a temporary credential with an expiry time.
func (s *CredentialStore) AddTemporary(accessKeyID, secretAccessKey, sessionToken string, expiresAt time.Time, upstream *credential.UpstreamCredentials) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.credentials[accessKeyID] = &StoredCredential{
		AccessKeyID:         accessKeyID,
		SecretAccessKey:     secretAccessKey,
		SessionToken:        sessionToken,
		ExpiresAt:           expiresAt,
		UpstreamCredentials: upstream,
	}
}

// Lookup retrieves a credential by access key ID. Returns nil if not found or expired.
func (s *CredentialStore) Lookup(accessKeyID string) *StoredCredential {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cred, ok := s.credentials[accessKeyID]
	if !ok {
		return nil
	}
	if !cred.ExpiresAt.IsZero() && time.Now().After(cred.ExpiresAt) {
		return nil
	}
	return cred
}

// Cleanup removes all expired temporary credentials.
func (s *CredentialStore) Cleanup() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	removed := 0
	for id, cred := range s.credentials {
		if !cred.ExpiresAt.IsZero() && now.After(cred.ExpiresAt) {
			delete(s.credentials, id)
			removed++
		}
	}
	return removed
}
