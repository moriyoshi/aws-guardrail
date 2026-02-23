package authn

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
)

// maxClockSkew is the maximum allowed difference between the request timestamp
// and the server's current time.
const maxClockSkew = 5 * time.Minute

// VerifySigV4 verifies an AWS SigV4 signature on an HTTP request.
// info must be the parsed SigV4 Authorization header (including Signature).
// secretKey is the secret access key corresponding to info.AccessKeyID.
func VerifySigV4(r *http.Request, body []byte, info *awsparse.SigV4Info, secretKey string) error {
	if info.Signature == "" {
		return fmt.Errorf("no signature in Authorization header")
	}

	// Validate timestamp.
	amzDate := r.Header.Get("X-Amz-Date")
	if amzDate == "" {
		return fmt.Errorf("missing X-Amz-Date header")
	}
	reqTime, err := time.Parse("20060102T150405Z", amzDate)
	if err != nil {
		return fmt.Errorf("invalid X-Amz-Date: %w", err)
	}
	skew := time.Since(reqTime)
	if skew < 0 {
		skew = -skew
	}
	if skew > maxClockSkew {
		return fmt.Errorf("request timestamp skew %v exceeds maximum %v", skew, maxClockSkew)
	}

	// Build credential scope.
	credentialScope := info.Date + "/" + info.Region + "/" + info.Service + "/aws4_request"

	// Determine if S3 (single-encoding for URI path).
	isS3 := info.Service == "s3"

	// Build canonical request.
	canonicalRequest := buildCanonicalRequest(r, body, info.SignedHeaders, isS3)

	// Build string to sign.
	stringToSign := "AWS4-HMAC-SHA256\n" +
		amzDate + "\n" +
		credentialScope + "\n" +
		hashSHA256([]byte(canonicalRequest))

	// Derive signing key.
	signingKey := deriveSigningKey(secretKey, info.Date, info.Region, info.Service)

	// Compute expected signature.
	expected := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))

	// Constant-time comparison.
	if subtle.ConstantTimeCompare([]byte(expected), []byte(info.Signature)) != 1 {
		return fmt.Errorf("signature mismatch")
	}

	return nil
}

// buildCanonicalRequest constructs the canonical request string per AWS SigV4 spec.
func buildCanonicalRequest(r *http.Request, body []byte, signedHeaders []string, isS3 bool) string {
	// 1. HTTP method
	method := r.Method

	// 2. Canonical URI
	canonicalURI := canonicalizeURI(r.URL.Path, isS3)

	// 3. Canonical query string
	canonicalQueryString := canonicalizeQueryString(r.URL.RawQuery)

	// 4. Canonical headers (only signed headers)
	canonicalHeaders, signedHeadersList := canonicalizeHeaders(r, signedHeaders)

	// 5. Payload hash
	payloadHash := r.Header.Get("X-Amz-Content-Sha256")
	if payloadHash == "" {
		payloadHash = hashSHA256(body)
	}

	return method + "\n" +
		canonicalURI + "\n" +
		canonicalQueryString + "\n" +
		canonicalHeaders + "\n" +
		signedHeadersList + "\n" +
		payloadHash
}

// canonicalizeURI normalizes the URI path per SigV4 rules.
// S3 uses single encoding; other services use double encoding.
func canonicalizeURI(path string, isS3 bool) string {
	if path == "" || path == "/" {
		return "/"
	}

	segments := strings.Split(path, "/")
	var encoded []string
	for _, seg := range segments {
		if isS3 {
			encoded = append(encoded, uriEncode(seg, true))
		} else {
			encoded = append(encoded, uriEncode(uriEncode(seg, true), true))
		}
	}
	return strings.Join(encoded, "/")
}

// canonicalizeQueryString sorts and encodes query parameters.
func canonicalizeQueryString(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}

	params, _ := url.ParseQuery(rawQuery)
	var pairs []string
	for key, vals := range params {
		for _, val := range vals {
			pairs = append(pairs, uriEncode(key, false)+"="+uriEncode(val, false))
		}
	}
	sort.Strings(pairs)
	return strings.Join(pairs, "&")
}

// canonicalizeHeaders builds the canonical headers string and the signed headers list.
func canonicalizeHeaders(r *http.Request, signedHeaders []string) (string, string) {
	// Lowercase and sort signed header names.
	sorted := make([]string, len(signedHeaders))
	copy(sorted, signedHeaders)
	for i, h := range sorted {
		sorted[i] = strings.ToLower(h)
	}
	sort.Strings(sorted)

	var headerLines []string
	for _, name := range sorted {
		var value string
		if name == "host" {
			value = r.Host
			if value == "" {
				value = r.URL.Host
			}
		} else {
			value = strings.Join(r.Header.Values(http.CanonicalHeaderKey(name)), ",")
		}
		// Trim and collapse whitespace.
		value = strings.TrimSpace(value)
		for strings.Contains(value, "  ") {
			value = strings.ReplaceAll(value, "  ", " ")
		}
		headerLines = append(headerLines, name+":"+value+"\n")
	}

	return strings.Join(headerLines, ""), strings.Join(sorted, ";")
}

// uriEncode encodes a string per AWS URI encoding rules.
// If encodeSlash is true, '/' is encoded as %2F; otherwise it's kept literal.
func uriEncode(s string, encodeSlash bool) string {
	var buf strings.Builder
	for _, b := range []byte(s) {
		if isUnreserved(b) || (!encodeSlash && b == '/') {
			buf.WriteByte(b)
		} else {
			fmt.Fprintf(&buf, "%%%02X", b)
		}
	}
	return buf.String()
}

// isUnreserved returns true if the byte is an unreserved character per RFC 3986.
func isUnreserved(b byte) bool {
	return (b >= 'A' && b <= 'Z') ||
		(b >= 'a' && b <= 'z') ||
		(b >= '0' && b <= '9') ||
		b == '-' || b == '_' || b == '.' || b == '~'
}

// deriveSigningKey derives the SigV4 signing key using the HMAC chain.
func deriveSigningKey(secret, date, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secret), []byte(date))
	kRegion := hmacSHA256(kDate, []byte(region))
	kService := hmacSHA256(kRegion, []byte(service))
	kSigning := hmacSHA256(kService, []byte("aws4_request"))
	return kSigning
}

// hmacSHA256 computes HMAC-SHA256.
func hmacSHA256(key, data []byte) []byte {
	h := hmac.New(sha256.New, key)
	h.Write(data)
	return h.Sum(nil)
}

// hashSHA256 computes the hex-encoded SHA256 hash.
func hashSHA256(data []byte) string {
	h := sha256.Sum256(data)
	return hex.EncodeToString(h[:])
}
