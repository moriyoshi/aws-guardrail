package mocksts

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/moriyoshi/aws-guardrail/internal/credential"
)

// OIDCValidator validates JWT tokens from configured OIDC providers.
type OIDCValidator struct {
	mu        sync.RWMutex
	providers []ProviderConfig
	// Cache: issuer → discoveryResult
	discoveryCache map[string]*discoveryResult
	// Cache: issuer → jwksResult
	jwksCache  map[string]*jwksResult
	httpClient *http.Client
}

// ProviderConfig describes an allowed OIDC provider.
type ProviderConfig struct {
	Issuer   string
	Audience string
	Upstream *credential.UpstreamCredentials // nil = use default upstream credentials
}

type discoveryResult struct {
	JwksURI   string
	FetchedAt time.Time
}

type jwksResult struct {
	Keys      map[string]*jwkKey // kid → key
	FetchedAt time.Time
}

type jwkKey struct {
	Kty string
	Alg string
	Kid string
	// RSA fields
	N *big.Int
	E int
	// EC fields
	Crv string
	X   *big.Int
	Y   *big.Int
}

// JWTClaims holds the validated claims from a JWT token.
type JWTClaims struct {
	Issuer   string `json:"iss"`
	Subject  string `json:"sub"`
	Audience string `json:"aud"`
	Exp      int64  `json:"exp"`
	Nbf      int64  `json:"nbf"`
	Iat      int64  `json:"iat"`

	// UpstreamCredentials is set by the validator based on the matching provider config.
	// Not part of the JWT payload; populated after validation.
	UpstreamCredentials *credential.UpstreamCredentials `json:"-"`
}

// NewOIDCValidator creates a new OIDC validator for the given providers.
func NewOIDCValidator(providers []ProviderConfig, httpClient *http.Client) *OIDCValidator {
	if httpClient == nil {
		httpClient = &http.Client{Timeout: 10 * time.Second}
	}
	return &OIDCValidator{
		providers:      providers,
		discoveryCache: make(map[string]*discoveryResult),
		jwksCache:      make(map[string]*jwksResult),
		httpClient:     httpClient,
	}
}

// ValidateToken validates a JWT token against configured providers.
// Returns the validated claims on success.
func (v *OIDCValidator) ValidateToken(tokenStr string) (*JWTClaims, error) {
	// Parse the JWT (header.payload.signature).
	parts := strings.Split(tokenStr, ".")
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid JWT: expected 3 parts, got %d", len(parts))
	}

	// Decode header.
	headerBytes, err := base64URLDecode(parts[0])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT header: %w", err)
	}
	var header struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(headerBytes, &header); err != nil {
		return nil, fmt.Errorf("invalid JWT header: %w", err)
	}

	if header.Alg != "RS256" && header.Alg != "ES256" {
		return nil, fmt.Errorf("unsupported JWT algorithm: %s", header.Alg)
	}

	// Decode payload.
	payloadBytes, err := base64URLDecode(parts[1])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT payload: %w", err)
	}

	// Parse claims for issuer to find the right provider.
	var claims JWTClaims
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return nil, fmt.Errorf("invalid JWT claims: %w", err)
	}

	// Handle audience that can be a string or array.
	if claims.Audience == "" {
		// Try parsing as array.
		var rawClaims map[string]json.RawMessage
		if err := json.Unmarshal(payloadBytes, &rawClaims); err == nil {
			if audRaw, ok := rawClaims["aud"]; ok {
				var audArray []string
				if err := json.Unmarshal(audRaw, &audArray); err == nil && len(audArray) > 0 {
					claims.Audience = audArray[0]
				}
			}
		}
	}

	// Find matching provider.
	var provider *ProviderConfig
	for i, p := range v.providers {
		if p.Issuer == claims.Issuer && p.Audience == claims.Audience {
			provider = &v.providers[i]
			break
		}
	}
	if provider == nil {
		return nil, fmt.Errorf("no matching provider for issuer=%q audience=%q", claims.Issuer, claims.Audience)
	}

	// Validate time claims.
	now := time.Now().Unix()
	if claims.Exp != 0 && now > claims.Exp {
		return nil, fmt.Errorf("token expired at %d, now %d", claims.Exp, now)
	}
	if claims.Nbf != 0 && now < claims.Nbf {
		return nil, fmt.Errorf("token not yet valid: nbf=%d, now=%d", claims.Nbf, now)
	}

	// Get the signing key.
	key, err := v.getSigningKey(claims.Issuer, header.Kid)
	if err != nil {
		return nil, fmt.Errorf("failed to get signing key: %w", err)
	}

	// Verify signature.
	sigInput := parts[0] + "." + parts[1]
	sigBytes, err := base64URLDecode(parts[2])
	if err != nil {
		return nil, fmt.Errorf("invalid JWT signature encoding: %w", err)
	}

	if err := verifySignature(header.Alg, key, []byte(sigInput), sigBytes); err != nil {
		return nil, fmt.Errorf("signature verification failed: %w", err)
	}

	// Attach upstream credentials from the matched provider config.
	claims.UpstreamCredentials = provider.Upstream

	return &claims, nil
}

// getSigningKey fetches the signing key for the given issuer and kid.
// Uses OIDC discovery and JWKS caching with automatic refresh on unknown kid.
func (v *OIDCValidator) getSigningKey(issuer, kid string) (*jwkKey, error) {
	// Try cached JWKS first.
	v.mu.RLock()
	if cached, ok := v.jwksCache[issuer]; ok {
		if key, ok := cached.Keys[kid]; ok {
			v.mu.RUnlock()
			return key, nil
		}
	}
	v.mu.RUnlock()

	// Cache miss or unknown kid — refresh.
	return v.refreshAndGetKey(issuer, kid)
}

// refreshAndGetKey does OIDC discovery (if needed) and JWKS fetch.
func (v *OIDCValidator) refreshAndGetKey(issuer, kid string) (*jwkKey, error) {
	v.mu.Lock()
	defer v.mu.Unlock()

	// Double-check after acquiring write lock.
	if cached, ok := v.jwksCache[issuer]; ok {
		if key, ok := cached.Keys[kid]; ok {
			return key, nil
		}
	}

	// Discover JWKS URI.
	jwksURI, err := v.discover(issuer)
	if err != nil {
		return nil, err
	}

	// Fetch JWKS.
	keys, err := v.fetchJWKS(jwksURI)
	if err != nil {
		return nil, err
	}

	v.jwksCache[issuer] = &jwksResult{
		Keys:      keys,
		FetchedAt: time.Now(),
	}

	key, ok := keys[kid]
	if !ok {
		return nil, fmt.Errorf("key %q not found in JWKS for issuer %q", kid, issuer)
	}
	return key, nil
}

// discover fetches the OpenID Connect discovery document.
func (v *OIDCValidator) discover(issuer string) (string, error) {
	// Check cache.
	if cached, ok := v.discoveryCache[issuer]; ok && time.Since(cached.FetchedAt) < 1*time.Hour {
		return cached.JwksURI, nil
	}

	url := strings.TrimSuffix(issuer, "/") + "/.well-known/openid-configuration"
	resp, err := v.httpClient.Get(url)
	if err != nil {
		return "", fmt.Errorf("OIDC discovery failed for %q: %w", issuer, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("OIDC discovery returned status %d for %q", resp.StatusCode, issuer)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return "", fmt.Errorf("failed to read OIDC discovery response: %w", err)
	}

	var doc struct {
		JwksURI string `json:"jwks_uri"`
	}
	if err := json.Unmarshal(body, &doc); err != nil {
		return "", fmt.Errorf("failed to parse OIDC discovery document: %w", err)
	}
	if doc.JwksURI == "" {
		return "", fmt.Errorf("OIDC discovery document missing jwks_uri")
	}

	v.discoveryCache[issuer] = &discoveryResult{
		JwksURI:   doc.JwksURI,
		FetchedAt: time.Now(),
	}

	return doc.JwksURI, nil
}

// fetchJWKS fetches and parses a JSON Web Key Set.
func (v *OIDCValidator) fetchJWKS(jwksURL string) (map[string]*jwkKey, error) {
	resp, err := v.httpClient.Get(jwksURL)
	if err != nil {
		return nil, fmt.Errorf("JWKS fetch failed: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("JWKS fetch returned status %d", resp.StatusCode)
	}

	body, err := io.ReadAll(io.LimitReader(resp.Body, 1024*1024))
	if err != nil {
		return nil, fmt.Errorf("failed to read JWKS: %w", err)
	}

	var jwks struct {
		Keys []json.RawMessage `json:"keys"`
	}
	if err := json.Unmarshal(body, &jwks); err != nil {
		return nil, fmt.Errorf("failed to parse JWKS: %w", err)
	}

	keys := make(map[string]*jwkKey)
	for _, raw := range jwks.Keys {
		key, err := parseJWK(raw)
		if err != nil {
			continue // skip unsupported keys
		}
		keys[key.Kid] = key
	}
	return keys, nil
}

// parseJWK parses a single JWK from JSON.
func parseJWK(raw json.RawMessage) (*jwkKey, error) {
	var common struct {
		Kty string `json:"kty"`
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Use string `json:"use"`
	}
	if err := json.Unmarshal(raw, &common); err != nil {
		return nil, err
	}

	// Only accept signing keys.
	if common.Use != "" && common.Use != "sig" {
		return nil, fmt.Errorf("key use %q is not sig", common.Use)
	}

	key := &jwkKey{
		Kty: common.Kty,
		Alg: common.Alg,
		Kid: common.Kid,
	}

	switch common.Kty {
	case "RSA":
		var rsaKey struct {
			N string `json:"n"`
			E string `json:"e"`
		}
		if err := json.Unmarshal(raw, &rsaKey); err != nil {
			return nil, err
		}
		nBytes, err := base64URLDecode(rsaKey.N)
		if err != nil {
			return nil, fmt.Errorf("invalid RSA n: %w", err)
		}
		eBytes, err := base64URLDecode(rsaKey.E)
		if err != nil {
			return nil, fmt.Errorf("invalid RSA e: %w", err)
		}
		key.N = new(big.Int).SetBytes(nBytes)
		key.E = int(new(big.Int).SetBytes(eBytes).Int64())

	case "EC":
		var ecKey struct {
			Crv string `json:"crv"`
			X   string `json:"x"`
			Y   string `json:"y"`
		}
		if err := json.Unmarshal(raw, &ecKey); err != nil {
			return nil, err
		}
		xBytes, err := base64URLDecode(ecKey.X)
		if err != nil {
			return nil, fmt.Errorf("invalid EC x: %w", err)
		}
		yBytes, err := base64URLDecode(ecKey.Y)
		if err != nil {
			return nil, fmt.Errorf("invalid EC y: %w", err)
		}
		key.Crv = ecKey.Crv
		key.X = new(big.Int).SetBytes(xBytes)
		key.Y = new(big.Int).SetBytes(yBytes)

	default:
		return nil, fmt.Errorf("unsupported key type: %s", common.Kty)
	}

	return key, nil
}

// verifySignature verifies a JWT signature using the given algorithm and key.
func verifySignature(alg string, key *jwkKey, sigInput, signature []byte) error {
	hash := sha256.Sum256(sigInput)

	switch alg {
	case "RS256":
		if key.Kty != "RSA" {
			return fmt.Errorf("RS256 requires RSA key, got %s", key.Kty)
		}
		pubKey := &rsa.PublicKey{N: key.N, E: key.E}
		return rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, hash[:], signature)

	case "ES256":
		if key.Kty != "EC" {
			return fmt.Errorf("ES256 requires EC key, got %s", key.Kty)
		}
		pubKey := &ecdsa.PublicKey{
			Curve: elliptic.P256(),
			X:     key.X,
			Y:     key.Y,
		}
		// ES256 signature is r || s, each 32 bytes.
		if len(signature) != 64 {
			return fmt.Errorf("invalid ES256 signature length: %d", len(signature))
		}
		r := new(big.Int).SetBytes(signature[:32])
		s := new(big.Int).SetBytes(signature[32:])
		if !ecdsa.Verify(pubKey, hash[:], r, s) {
			return fmt.Errorf("ES256 signature verification failed")
		}
		return nil

	default:
		return fmt.Errorf("unsupported algorithm: %s", alg)
	}
}

// base64URLDecode decodes base64url-encoded data (with or without padding).
func base64URLDecode(s string) ([]byte, error) {
	// Add padding if necessary.
	switch len(s) % 4 {
	case 2:
		s += "=="
	case 3:
		s += "="
	}
	return base64.URLEncoding.DecodeString(s)
}
