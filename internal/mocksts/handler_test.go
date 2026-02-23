package mocksts

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/moriyoshi/aws-guardrail/internal/authn"
)

func TestHandler_AssumeRoleWithWebIdentity_RS256(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.NoError(t, err)

	kid := "test-key-1"
	srv := setupMockOIDCProvider(t, rsaKey, nil, kid)

	store := authn.NewCredentialStore()
	providers := []ProviderConfig{
		{Issuer: srv.URL, Audience: "test-audience"},
	}

	validator := NewOIDCValidator(providers, nil)
	handler := NewHandlerWithValidator(validator, store, 1*time.Hour)

	claims := map[string]interface{}{
		"iss": srv.URL,
		"sub": "user123",
		"aud": "test-audience",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}

	token := createTestRSAToken(rsaKey, kid, claims)

	body := fmt.Sprintf("Action=AssumeRoleWithWebIdentity&WebIdentityToken=%s&RoleArn=arn:aws:iam::123456789012:role/test-role&RoleSessionName=mysession", token)
	req := httptest.NewRequest("POST", "http://sts.amazonaws.com/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)

	respBody := rr.Body.String()
	assert.Contains(t, respBody, "<AssumeRoleWithWebIdentityResponse")
	assert.Contains(t, respBody, "<SubjectFromWebIdentityToken>user123</SubjectFromWebIdentityToken>")
	assert.Contains(t, respBody, "<AccessKeyId>ASIA")
	assert.Contains(t, respBody, "<SecretAccessKey>")
	assert.Contains(t, respBody, "<SessionToken>")
	assert.Contains(t, respBody, "<Expiration>")
	assert.Contains(t, respBody, "assumed-role")
}

func TestHandler_AssumeRoleWithWebIdentity_ES256(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.NoError(t, err)

	kid := "test-key-1"
	srv := setupMockOIDCProvider(t, nil, ecKey, kid)

	store := authn.NewCredentialStore()
	providers := []ProviderConfig{
		{Issuer: srv.URL, Audience: "test-audience"},
	}

	validator := NewOIDCValidator(providers, nil)
	handler := NewHandlerWithValidator(validator, store, 1*time.Hour)

	claims := map[string]interface{}{
		"iss": srv.URL,
		"sub": "user789",
		"aud": "test-audience",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
	}

	token := createTestES256Token(ecKey, kid+"-ec", claims)

	body := fmt.Sprintf("Action=AssumeRoleWithWebIdentity&WebIdentityToken=%s", token)
	req := httptest.NewRequest("POST", "http://sts.amazonaws.com/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "user789")
}

func TestHandler_CredentialStoreIntegration(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "test-key-1"
	srv := setupMockOIDCProvider(t, rsaKey, nil, kid)

	store := authn.NewCredentialStore()
	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: srv.URL, Audience: "test-audience"},
	}, nil)
	handler := NewHandlerWithValidator(validator, store, 1*time.Hour)

	claims := map[string]interface{}{
		"iss": srv.URL,
		"sub": "user123",
		"aud": "test-audience",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
	}

	token := createTestRSAToken(rsaKey, kid, claims)

	body := fmt.Sprintf("Action=AssumeRoleWithWebIdentity&WebIdentityToken=%s", token)
	req := httptest.NewRequest("POST", "http://sts.amazonaws.com/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)

	// Extract the access key from the response.
	respBody := rr.Body.String()
	akStart := strings.Index(respBody, "<AccessKeyId>") + len("<AccessKeyId>")
	akEnd := strings.Index(respBody, "</AccessKeyId>")
	accessKeyID := respBody[akStart:akEnd]

	// Verify the credential was stored.
	cred := store.Lookup(accessKeyID)
	assert.NotNil(t, cred, "issued credential should be in store")
	assert.True(t, strings.HasPrefix(cred.AccessKeyID, "ASIA"))
	assert.NotEmpty(t, cred.SecretAccessKey)
	assert.NotEmpty(t, cred.SessionToken)
	assert.False(t, cred.ExpiresAt.IsZero())
}

func TestHandler_MissingWebIdentityToken(t *testing.T) {
	store := authn.NewCredentialStore()
	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: "https://example.com", Audience: "test"},
	}, nil)
	handler := NewHandlerWithValidator(validator, store, 1*time.Hour)

	body := "Action=AssumeRoleWithWebIdentity"
	req := httptest.NewRequest("POST", "http://sts.amazonaws.com/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), "MissingParameter")
}

func TestHandler_InvalidToken(t *testing.T) {
	store := authn.NewCredentialStore()
	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: "https://example.com", Audience: "test"},
	}, nil)
	handler := NewHandlerWithValidator(validator, store, 1*time.Hour)

	body := "Action=AssumeRoleWithWebIdentity&WebIdentityToken=not-a-jwt"
	req := httptest.NewRequest("POST", "http://sts.amazonaws.com/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusForbidden, rr.Code)
	assert.Contains(t, rr.Body.String(), "InvalidIdentityToken")
}

func TestHandler_UnsupportedAction(t *testing.T) {
	store := authn.NewCredentialStore()
	validator := NewOIDCValidator(nil, nil)
	handler := NewHandlerWithValidator(validator, store, 1*time.Hour)

	body := "Action=AssumeRole&RoleArn=arn:aws:iam::123456789012:role/test"
	req := httptest.NewRequest("POST", "http://sts.amazonaws.com/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
	assert.Contains(t, rr.Body.String(), "InvalidAction")
}

func TestHandler_GETMethodRejected(t *testing.T) {
	store := authn.NewCredentialStore()
	validator := NewOIDCValidator(nil, nil)
	handler := NewHandlerWithValidator(validator, store, 1*time.Hour)

	req := httptest.NewRequest("GET", "http://sts.amazonaws.com/?Action=AssumeRoleWithWebIdentity", nil)

	rr := httptest.NewRecorder()
	handler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestGenerateAccessKeyID(t *testing.T) {
	akid := generateAccessKeyID()
	assert.True(t, strings.HasPrefix(akid, "ASIA"))
	assert.Equal(t, 20, len(akid))
}

func TestXMLEscape(t *testing.T) {
	assert.Equal(t, "&amp;&lt;&gt;&quot;&apos;", xmlEscape("&<>\"'"))
	assert.Equal(t, "hello", xmlEscape("hello"))
}

// Utility: setupMockOIDCProvider is imported from oidc_test.go since we're in the same package.
// We also use createTestRSAToken and createTestES256Token from oidc_test.go.

func TestHandler_FullFlowWithMockProvider(t *testing.T) {
	// Full integration test: generate a key, start OIDC provider, issue a token, call STS, get creds.
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "integration-key"

	// Setup mock OIDC provider.
	var oidcSrv *httptest.Server
	oidcMux := http.NewServeMux()
	oidcMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":"%s","jwks_uri":"%s/jwks"}`, oidcSrv.URL, oidcSrv.URL)
	})
	oidcMux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		jwks := map[string]interface{}{
			"keys": []interface{}{
				map[string]string{
					"kty": "RSA",
					"alg": "RS256",
					"kid": kid,
					"use": "sig",
					"n":   b64url(rsaKey.PublicKey.N.Bytes()),
					"e":   b64url(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
				},
			},
		}
		json.NewEncoder(w).Encode(jwks)
	})
	oidcSrv = httptest.NewServer(oidcMux)
	t.Cleanup(oidcSrv.Close)

	// Create STS handler.
	store := authn.NewCredentialStore()
	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: oidcSrv.URL, Audience: "my-app"},
	}, nil)
	stsHandler := NewHandlerWithValidator(validator, store, 30*time.Minute)

	// Generate JWT.
	token := createTestRSAToken(rsaKey, kid, map[string]interface{}{
		"iss": oidcSrv.URL,
		"sub": "alice@example.com",
		"aud": "my-app",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
	})

	// Call STS.
	body := fmt.Sprintf("Action=AssumeRoleWithWebIdentity&WebIdentityToken=%s&RoleArn=arn:aws:iam::123456789012:role/web-role&RoleSessionName=alice", token)
	req := httptest.NewRequest("POST", "http://sts.amazonaws.com/", strings.NewReader(body))
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	stsHandler.ServeHTTP(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)

	respBody := rr.Body.String()
	assert.Contains(t, respBody, "alice@example.com")
	assert.Contains(t, respBody, "my-app")
	assert.Contains(t, respBody, oidcSrv.URL)

	// Extract and verify credentials are in the store.
	akStart := strings.Index(respBody, "<AccessKeyId>") + len("<AccessKeyId>")
	akEnd := strings.Index(respBody, "</AccessKeyId>")
	accessKeyID := respBody[akStart:akEnd]

	cred := store.Lookup(accessKeyID)
	assert.NotNil(t, cred)
	assert.NotEmpty(t, cred.SessionToken)

	// Verify it expires within expected range (roughly 30 minutes).
	expiresIn := time.Until(cred.ExpiresAt)
	assert.True(t, expiresIn > 29*time.Minute && expiresIn <= 31*time.Minute,
		"expected expiry ~30min, got %v", expiresIn)
}
