package authn

import (
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/moriyoshi/aws-guardrail/internal/credential"
)

func TestCredentialStore_AddStaticAndLookup(t *testing.T) {
	store := NewCredentialStore()
	store.AddStatic("AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", nil)

	cred := store.Lookup("AKIAIOSFODNN7EXAMPLE")
	assert.NotNil(t, cred)
	assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", cred.AccessKeyID)
	assert.Equal(t, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", cred.SecretAccessKey)
	assert.Empty(t, cred.SessionToken)
	assert.True(t, cred.ExpiresAt.IsZero())
}

func TestCredentialStore_LookupNotFound(t *testing.T) {
	store := NewCredentialStore()
	cred := store.Lookup("NONEXISTENT")
	assert.Nil(t, cred)
}

func TestCredentialStore_AddTemporaryAndLookup(t *testing.T) {
	store := NewCredentialStore()
	expiry := time.Now().Add(1 * time.Hour)
	store.AddTemporary("ASIAEXAMPLE", "secretKey", "sessionToken123", expiry, nil)

	cred := store.Lookup("ASIAEXAMPLE")
	assert.NotNil(t, cred)
	assert.Equal(t, "ASIAEXAMPLE", cred.AccessKeyID)
	assert.Equal(t, "secretKey", cred.SecretAccessKey)
	assert.Equal(t, "sessionToken123", cred.SessionToken)
	assert.Equal(t, expiry, cred.ExpiresAt)
}

func TestCredentialStore_ExpiredTemporaryReturnsNil(t *testing.T) {
	store := NewCredentialStore()
	expiry := time.Now().Add(-1 * time.Hour) // already expired
	store.AddTemporary("ASIAEXPIRED", "secretKey", "sessionToken", expiry, nil)

	cred := store.Lookup("ASIAEXPIRED")
	assert.Nil(t, cred)
}

func TestCredentialStore_Cleanup(t *testing.T) {
	store := NewCredentialStore()

	// Add one static and two temporary (one expired, one valid).
	store.AddStatic("AKIASTATIC", "secret1", nil)
	store.AddTemporary("ASIAEXPIRED", "secret2", "token2", time.Now().Add(-1*time.Hour), nil)
	store.AddTemporary("ASIAVALID", "secret3", "token3", time.Now().Add(1*time.Hour), nil)

	removed := store.Cleanup()
	assert.Equal(t, 1, removed)

	// Static should still be there.
	assert.NotNil(t, store.Lookup("AKIASTATIC"))
	// Expired should be gone.
	assert.Nil(t, store.Lookup("ASIAEXPIRED"))
	// Valid should still be there.
	assert.NotNil(t, store.Lookup("ASIAVALID"))
}

func TestCredentialStore_StaticWithUpstream(t *testing.T) {
	store := NewCredentialStore()
	upstream := &credential.UpstreamCredentials{
		AccessKeyID:     "AKIAUPSTREAM",
		SecretAccessKey: "upstreamsecret",
		SessionToken:    "upstreamtoken",
	}
	store.AddStatic("AKIACLIENT", "clientsecret", upstream)

	cred := store.Lookup("AKIACLIENT")
	assert.NotNil(t, cred)
	assert.NotNil(t, cred.UpstreamCredentials)
	assert.Equal(t, "AKIAUPSTREAM", cred.UpstreamCredentials.AccessKeyID)
	assert.Equal(t, "upstreamsecret", cred.UpstreamCredentials.SecretAccessKey)
	assert.Equal(t, "upstreamtoken", cred.UpstreamCredentials.SessionToken)
}

func TestCredentialStore_StaticWithoutUpstream(t *testing.T) {
	store := NewCredentialStore()
	store.AddStatic("AKIACLIENT", "clientsecret", nil)

	cred := store.Lookup("AKIACLIENT")
	assert.NotNil(t, cred)
	assert.Nil(t, cred.UpstreamCredentials)
}

func TestCredentialStore_TemporaryWithUpstream(t *testing.T) {
	store := NewCredentialStore()
	upstream := &credential.UpstreamCredentials{
		AccessKeyID:     "AKIAUPSTREAM",
		SecretAccessKey: "upstreamsecret",
	}
	expiry := time.Now().Add(1 * time.Hour)
	store.AddTemporary("ASIATEMP", "tempsecret", "temptoken", expiry, upstream)

	cred := store.Lookup("ASIATEMP")
	assert.NotNil(t, cred)
	assert.NotNil(t, cred.UpstreamCredentials)
	assert.Equal(t, "AKIAUPSTREAM", cred.UpstreamCredentials.AccessKeyID)
}

func TestCredentialStore_Concurrency(t *testing.T) {
	store := NewCredentialStore()
	var wg sync.WaitGroup

	// Concurrent writes.
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := "AKIACONCUR" + string(rune('A'+i%26))
			store.AddStatic(id, "secret", nil)
		}(i)
	}

	// Concurrent reads.
	for i := 0; i < 100; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			id := "AKIACONCUR" + string(rune('A'+i%26))
			store.Lookup(id)
		}(i)
	}

	// Concurrent cleanup.
	for i := 0; i < 10; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			store.Cleanup()
		}()
	}

	wg.Wait()
	// No panics or race conditions is the test pass condition.
}
