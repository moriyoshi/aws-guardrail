package mocksts

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/moriyoshi/aws-guardrail/internal/authn"
)

// Handler implements the mock STS AssumeRoleWithWebIdentity endpoint.
type Handler struct {
	validator     *OIDCValidator
	store         *authn.CredentialStore
	defaultExpiry time.Duration
}

// NewHandler creates a new mock STS handler.
func NewHandler(providers []ProviderConfig, store *authn.CredentialStore, defaultExpiry time.Duration) *Handler {
	if defaultExpiry == 0 {
		defaultExpiry = 1 * time.Hour
	}
	return &Handler{
		validator:     NewOIDCValidator(providers, nil),
		store:         store,
		defaultExpiry: defaultExpiry,
	}
}

// NewHandlerWithValidator creates a handler with a custom OIDC validator (for testing).
func NewHandlerWithValidator(validator *OIDCValidator, store *authn.CredentialStore, defaultExpiry time.Duration) *Handler {
	if defaultExpiry == 0 {
		defaultExpiry = 1 * time.Hour
	}
	return &Handler{
		validator:     validator,
		store:         store,
		defaultExpiry: defaultExpiry,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeSTSError(w, http.StatusBadRequest, "InvalidAction", "Only POST method is supported")
		return
	}

	// Parse form body.
	if err := r.ParseForm(); err != nil {
		writeSTSError(w, http.StatusBadRequest, "MalformedInput", "Failed to parse request body")
		return
	}

	action := r.FormValue("Action")
	if action != "AssumeRoleWithWebIdentity" {
		writeSTSError(w, http.StatusBadRequest, "InvalidAction", fmt.Sprintf("Unsupported action: %s", action))
		return
	}

	webIdentityToken := r.FormValue("WebIdentityToken")
	if webIdentityToken == "" {
		writeSTSError(w, http.StatusBadRequest, "MissingParameter", "WebIdentityToken is required")
		return
	}

	roleArn := r.FormValue("RoleArn")
	roleSessionName := r.FormValue("RoleSessionName")
	if roleSessionName == "" {
		roleSessionName = "session"
	}

	// Validate the JWT.
	claims, err := h.validator.ValidateToken(webIdentityToken)
	if err != nil {
		writeSTSError(w, http.StatusForbidden, "InvalidIdentityToken", err.Error())
		return
	}

	// Generate temporary credentials.
	accessKeyID := generateAccessKeyID()
	secretAccessKey := generateRandomHex(40)
	sessionToken := generateRandomHex(64)
	expiration := time.Now().Add(h.defaultExpiry)

	// Store in credential store so SigV4 verification works for subsequent requests.
	// Carry upstream credentials from the matched provider config.
	h.store.AddTemporary(accessKeyID, secretAccessKey, sessionToken, expiration, claims.UpstreamCredentials)

	// Determine assumed role ARN and ID.
	assumedRoleArn := roleArn
	if assumedRoleArn == "" {
		assumedRoleArn = fmt.Sprintf("arn:aws:sts::000000000000:assumed-role/mock-role/%s", roleSessionName)
	} else {
		// Convert role ARN to assumed-role ARN.
		assumedRoleArn = strings.Replace(assumedRoleArn, ":role/", ":assumed-role/", 1)
		assumedRoleArn = assumedRoleArn + "/" + roleSessionName
	}
	assumedRoleID := "AROA" + generateRandomHex(8) + ":" + roleSessionName

	// Return STS-format XML response.
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(http.StatusOK)
	fmt.Fprintf(w, `<AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <AssumeRoleWithWebIdentityResult>
    <SubjectFromWebIdentityToken>%s</SubjectFromWebIdentityToken>
    <Audience>%s</Audience>
    <AssumedRoleUser>
      <Arn>%s</Arn>
      <AssumedRoleId>%s</AssumedRoleId>
    </AssumedRoleUser>
    <Credentials>
      <AccessKeyId>%s</AccessKeyId>
      <SecretAccessKey>%s</SecretAccessKey>
      <SessionToken>%s</SessionToken>
      <Expiration>%s</Expiration>
    </Credentials>
    <Provider>%s</Provider>
  </AssumeRoleWithWebIdentityResult>
  <ResponseMetadata>
    <RequestId>00000000-0000-0000-0000-000000000000</RequestId>
  </ResponseMetadata>
</AssumeRoleWithWebIdentityResponse>`,
		xmlEscape(claims.Subject),
		xmlEscape(claims.Audience),
		xmlEscape(assumedRoleArn),
		xmlEscape(assumedRoleID),
		xmlEscape(accessKeyID),
		xmlEscape(secretAccessKey),
		xmlEscape(sessionToken),
		expiration.UTC().Format(time.RFC3339),
		xmlEscape(claims.Issuer),
	)
}

// writeSTSError writes an STS error response in XML format.
func writeSTSError(w http.ResponseWriter, statusCode int, code, message string) {
	w.Header().Set("Content-Type", "text/xml")
	w.WriteHeader(statusCode)
	fmt.Fprintf(w, `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
  <Error>
    <Type>Sender</Type>
    <Code>%s</Code>
    <Message>%s</Message>
  </Error>
  <RequestId>00000000-0000-0000-0000-000000000000</RequestId>
</ErrorResponse>`, xmlEscape(code), xmlEscape(message))
}

// generateAccessKeyID generates a temporary access key ID with ASIA prefix.
func generateAccessKeyID() string {
	b := make([]byte, 8)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	// ASIA prefix + 16 uppercase alphanumeric characters.
	chars := "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567"
	result := "ASIA"
	for _, by := range b {
		result += string(chars[int(by)%len(chars)])
		result += string(chars[int(by>>4)%len(chars)])
	}
	return result[:20]
}

// generateRandomHex generates a random hex string of the given length.
func generateRandomHex(length int) string {
	b := make([]byte, length)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)[:length]
}

// xmlEscape escapes special XML characters.
func xmlEscape(s string) string {
	s = strings.ReplaceAll(s, "&", "&amp;")
	s = strings.ReplaceAll(s, "<", "&lt;")
	s = strings.ReplaceAll(s, ">", "&gt;")
	s = strings.ReplaceAll(s, "\"", "&quot;")
	s = strings.ReplaceAll(s, "'", "&apos;")
	return s
}

// ParseFormAction extracts the Action parameter from a POST form body.
// Exported for use by the handler routing logic.
func ParseFormAction(body []byte) string {
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return ""
	}
	return vals.Get("Action")
}
