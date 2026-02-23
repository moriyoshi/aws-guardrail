package mocksts

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"
)

// Helper to create a base64url-encoded string without padding.
func b64url(data []byte) string {
	return base64.RawURLEncoding.EncodeToString(data)
}

// createTestRSAToken generates a signed JWT using the given RSA key.
func createTestRSAToken(key *rsa.PrivateKey, kid string, claims map[string]interface{}) string {
	header := map[string]string{
		"alg": "RS256",
		"kid": kid,
		"typ": "JWT",
	}
	headerJSON, _ := json.Marshal(header)
	claimsJSON, _ := json.Marshal(claims)

	sigInput := b64url(headerJSON) + "." + b64url(claimsJSON)

	hash := sha256.Sum256([]byte(sigInput))
	sig, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, hash[:])
	if err != nil {
		panic(err)
	}

	return sigInput + "." + b64url(sig)
}

// createTestES256Token generates a signed JWT using the given ECDSA key.
func createTestES256Token(key *ecdsa.PrivateKey, kid string, claims map[string]interface{}) string {
	header := map[string]string{
		"alg": "ES256",
		"kid": kid,
		"typ": "JWT",
	}
	headerJSON, _ := json.Marshal(header)
	claimsJSON, _ := json.Marshal(claims)

	sigInput := b64url(headerJSON) + "." + b64url(claimsJSON)

	hash := sha256.Sum256([]byte(sigInput))
	r, s, err := ecdsa.Sign(rand.Reader, key, hash[:])
	if err != nil {
		panic(err)
	}

	// ES256: r and s are each 32 bytes, padded with leading zeros.
	rBytes := r.Bytes()
	sBytes := s.Bytes()
	sigBytes := make([]byte, 64)
	copy(sigBytes[32-len(rBytes):32], rBytes)
	copy(sigBytes[64-len(sBytes):64], sBytes)

	return sigInput + "." + b64url(sigBytes)
}

// setupMockOIDCProvider sets up a mock HTTP server that serves OIDC discovery and JWKS endpoints.
func setupMockOIDCProvider(t *testing.T, rsaKey *rsa.PrivateKey, ecKey *ecdsa.PrivateKey, kid string) *httptest.Server {
	t.Helper()
	mux := http.NewServeMux()

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		// We'll use the actual server URL dynamically.
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":"ISSUER_PLACEHOLDER","jwks_uri":"JWKS_PLACEHOLDER"}`)
	})

	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		keys := []interface{}{}

		if rsaKey != nil {
			keys = append(keys, map[string]string{
				"kty": "RSA",
				"alg": "RS256",
				"kid": kid,
				"use": "sig",
				"n":   b64url(rsaKey.PublicKey.N.Bytes()),
				"e":   b64url(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
			})
		}

		if ecKey != nil {
			keys = append(keys, map[string]string{
				"kty": "EC",
				"alg": "ES256",
				"kid": kid + "-ec",
				"use": "sig",
				"crv": "P-256",
				"x":   b64url(ecKey.PublicKey.X.Bytes()),
				"y":   b64url(ecKey.PublicKey.Y.Bytes()),
			})
		}

		jwks := map[string]interface{}{"keys": keys}
		json.NewEncoder(w).Encode(jwks)
	})

	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	// Now replace placeholders with actual URLs.
	// We need to wrap the mux to do URL replacement.
	actualMux := http.NewServeMux()
	actualMux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":"%s","jwks_uri":"%s/jwks"}`, srv.URL, srv.URL)
	})
	actualMux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		keys := []interface{}{}

		if rsaKey != nil {
			keys = append(keys, map[string]string{
				"kty": "RSA",
				"alg": "RS256",
				"kid": kid,
				"use": "sig",
				"n":   b64url(rsaKey.PublicKey.N.Bytes()),
				"e":   b64url(big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()),
			})
		}

		if ecKey != nil {
			keys = append(keys, map[string]string{
				"kty": "EC",
				"alg": "ES256",
				"kid": kid + "-ec",
				"use": "sig",
				"crv": "P-256",
				"x":   b64url(ecKey.PublicKey.X.Bytes()),
				"y":   b64url(ecKey.PublicKey.Y.Bytes()),
			})
		}

		jwks := map[string]interface{}{"keys": keys}
		json.NewEncoder(w).Encode(jwks)
	})

	// Close the original server and create a new one with proper handlers.
	srv.Close()
	srv = httptest.NewServer(actualMux)
	t.Cleanup(srv.Close)

	return srv
}

func TestOIDCValidator_RS256(t *testing.T) {
	// Generate RSA key.
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	assert.NoError(t, err)

	kid := "test-key-1"
	srv := setupMockOIDCProvider(t, rsaKey, nil, kid)

	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: srv.URL, Audience: "test-audience"},
	}, nil)

	claims := map[string]interface{}{
		"iss": srv.URL,
		"sub": "user123",
		"aud": "test-audience",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}

	token := createTestRSAToken(rsaKey, kid, claims)

	result, err := validator.ValidateToken(token)
	assert.NoError(t, err)
	assert.Equal(t, "user123", result.Subject)
	assert.Equal(t, srv.URL, result.Issuer)
	assert.Equal(t, "test-audience", result.Audience)
}

func TestOIDCValidator_ES256(t *testing.T) {
	// Generate ECDSA key.
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	assert.NoError(t, err)

	kid := "test-key-1"
	srv := setupMockOIDCProvider(t, nil, ecKey, kid)

	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: srv.URL, Audience: "test-audience"},
	}, nil)

	claims := map[string]interface{}{
		"iss": srv.URL,
		"sub": "user456",
		"aud": "test-audience",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
		"iat": time.Now().Unix(),
	}

	token := createTestES256Token(ecKey, kid+"-ec", claims)

	result, err := validator.ValidateToken(token)
	assert.NoError(t, err)
	assert.Equal(t, "user456", result.Subject)
}

func TestOIDCValidator_ExpiredToken(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "test-key-1"
	srv := setupMockOIDCProvider(t, rsaKey, nil, kid)

	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: srv.URL, Audience: "test-audience"},
	}, nil)

	claims := map[string]interface{}{
		"iss": srv.URL,
		"sub": "user123",
		"aud": "test-audience",
		"exp": time.Now().Add(-1 * time.Hour).Unix(), // expired
		"iat": time.Now().Add(-2 * time.Hour).Unix(),
	}

	token := createTestRSAToken(rsaKey, kid, claims)
	_, err := validator.ValidateToken(token)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "expired")
}

func TestOIDCValidator_WrongAudience(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "test-key-1"
	srv := setupMockOIDCProvider(t, rsaKey, nil, kid)

	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: srv.URL, Audience: "expected-audience"},
	}, nil)

	claims := map[string]interface{}{
		"iss": srv.URL,
		"sub": "user123",
		"aud": "wrong-audience",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
	}

	token := createTestRSAToken(rsaKey, kid, claims)
	_, err := validator.ValidateToken(token)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no matching provider")
}

func TestOIDCValidator_WrongIssuer(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "test-key-1"
	_ = setupMockOIDCProvider(t, rsaKey, nil, kid)

	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: "https://expected-issuer.example.com", Audience: "test-audience"},
	}, nil)

	claims := map[string]interface{}{
		"iss": "https://wrong-issuer.example.com",
		"sub": "user123",
		"aud": "test-audience",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
	}

	token := createTestRSAToken(rsaKey, kid, claims)
	_, err := validator.ValidateToken(token)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no matching provider")
}

func TestOIDCValidator_InvalidJWT(t *testing.T) {
	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: "https://example.com", Audience: "test"},
	}, nil)

	_, err := validator.ValidateToken("not.a.valid.jwt")
	assert.Error(t, err)

	_, err = validator.ValidateToken("notajwt")
	assert.Error(t, err)
}

func TestOIDCValidator_UnsupportedAlgorithm(t *testing.T) {
	// Manually create a JWT with an unsupported algorithm.
	header := map[string]string{"alg": "HS256", "kid": "k1"}
	headerJSON, _ := json.Marshal(header)
	claims := map[string]interface{}{"iss": "https://example.com", "aud": "test"}
	claimsJSON, _ := json.Marshal(claims)

	token := b64url(headerJSON) + "." + b64url(claimsJSON) + "." + b64url([]byte("fake-signature"))

	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: "https://example.com", Audience: "test"},
	}, nil)

	_, err := validator.ValidateToken(token)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported JWT algorithm")
}

func TestOIDCValidator_KeyCaching(t *testing.T) {
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	kid := "test-key-1"

	fetchCount := 0
	mux := http.NewServeMux()
	var srv *httptest.Server

	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		fmt.Fprintf(w, `{"issuer":"%s","jwks_uri":"%s/jwks"}`, srv.URL, srv.URL)
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, r *http.Request) {
		fetchCount++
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

	srv = httptest.NewServer(mux)
	t.Cleanup(srv.Close)

	validator := NewOIDCValidator([]ProviderConfig{
		{Issuer: srv.URL, Audience: "test-audience"},
	}, nil)

	claims := map[string]interface{}{
		"iss": srv.URL,
		"sub": "user123",
		"aud": "test-audience",
		"exp": time.Now().Add(1 * time.Hour).Unix(),
	}

	// First call should fetch JWKS.
	token1 := createTestRSAToken(rsaKey, kid, claims)
	_, err := validator.ValidateToken(token1)
	assert.NoError(t, err)
	assert.Equal(t, 1, fetchCount, "first call should fetch JWKS")

	// Second call should use cache.
	token2 := createTestRSAToken(rsaKey, kid, claims)
	_, err = validator.ValidateToken(token2)
	assert.NoError(t, err)
	assert.Equal(t, 1, fetchCount, "second call should use cached JWKS")
}

func TestBase64URLDecode(t *testing.T) {
	tests := []struct {
		name  string
		input string
	}{
		{"no padding needed", b64url([]byte("abc"))},
		{"with padding", strings.TrimRight(base64.URLEncoding.EncodeToString([]byte("ab")), "=")},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := base64URLDecode(tt.input)
			assert.NoError(t, err)
		})
	}
}
