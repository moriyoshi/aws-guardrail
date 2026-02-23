package authn

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/stretchr/testify/assert"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
)

// signRequest is a test helper that produces a valid SigV4 signature for a request.
func signRequest(r *http.Request, body []byte, accessKeyID, secretKey, region, service, date string, signedHeaders []string) string {
	isS3 := service == "s3"
	canonicalRequest := buildCanonicalRequest(r, body, signedHeaders, isS3)

	credentialScope := date + "/" + region + "/" + service + "/aws4_request"
	amzDate := r.Header.Get("X-Amz-Date")
	stringToSign := "AWS4-HMAC-SHA256\n" + amzDate + "\n" + credentialScope + "\n" + hashSHA256([]byte(canonicalRequest))

	signingKey := deriveSigningKey(secretKey, date, region, service)
	sig := hex.EncodeToString(hmacSHA256(signingKey, []byte(stringToSign)))
	return sig
}

func TestVerifySigV4_ValidSignature(t *testing.T) {
	body := []byte("Action=DescribeInstances&Version=2016-11-15")
	req := httptest.NewRequest("POST", "http://ec2.us-east-1.amazonaws.com/", strings.NewReader(string(body)))
	req.Host = "ec2.us-east-1.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Amz-Date", time.Now().UTC().Format("20060102T150405Z"))
	req.Header.Set("X-Amz-Content-Sha256", hashSHA256(body))

	date := time.Now().UTC().Format("20060102")
	signedHeaders := []string{"content-type", "host", "x-amz-content-sha256", "x-amz-date"}

	sig := signRequest(req, body, "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
		"us-east-1", "ec2", date, signedHeaders)

	info := &awsparse.SigV4Info{
		AccessKeyID:   "AKIAIOSFODNN7EXAMPLE",
		Region:        "us-east-1",
		Service:       "ec2",
		Date:          date,
		SignedHeaders: signedHeaders,
		Signature:     sig,
	}

	err := VerifySigV4(req, body, info, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY")
	assert.NoError(t, err)
}

func TestVerifySigV4_WrongSecretKey(t *testing.T) {
	body := []byte("Action=DescribeInstances&Version=2016-11-15")
	req := httptest.NewRequest("POST", "http://ec2.us-east-1.amazonaws.com/", strings.NewReader(string(body)))
	req.Host = "ec2.us-east-1.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("X-Amz-Date", time.Now().UTC().Format("20060102T150405Z"))
	req.Header.Set("X-Amz-Content-Sha256", hashSHA256(body))

	date := time.Now().UTC().Format("20060102")
	signedHeaders := []string{"content-type", "host", "x-amz-content-sha256", "x-amz-date"}

	// Sign with one key, verify with another.
	sig := signRequest(req, body, "AKIAIOSFODNN7EXAMPLE", "correctSecretKey",
		"us-east-1", "ec2", date, signedHeaders)

	info := &awsparse.SigV4Info{
		AccessKeyID:   "AKIAIOSFODNN7EXAMPLE",
		Region:        "us-east-1",
		Service:       "ec2",
		Date:          date,
		SignedHeaders: signedHeaders,
		Signature:     sig,
	}

	err := VerifySigV4(req, body, info, "wrongSecretKey")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "signature mismatch")
}

func TestVerifySigV4_MissingAmzDate(t *testing.T) {
	body := []byte("test")
	req := httptest.NewRequest("GET", "http://example.com/", nil)
	// No X-Amz-Date header.

	info := &awsparse.SigV4Info{
		AccessKeyID:   "AKIAIOSFODNN7EXAMPLE",
		Region:        "us-east-1",
		Service:       "ec2",
		Date:          "20260101",
		SignedHeaders: []string{"host"},
		Signature:     "abcdef",
	}

	err := VerifySigV4(req, body, info, "secret")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "missing X-Amz-Date")
}

func TestVerifySigV4_ClockSkew(t *testing.T) {
	body := []byte("test")
	req := httptest.NewRequest("GET", "http://example.com/", nil)
	// Set time 10 minutes in the past.
	oldTime := time.Now().UTC().Add(-10 * time.Minute).Format("20060102T150405Z")
	req.Header.Set("X-Amz-Date", oldTime)

	info := &awsparse.SigV4Info{
		AccessKeyID:   "AKIAIOSFODNN7EXAMPLE",
		Region:        "us-east-1",
		Service:       "ec2",
		Date:          "20260101",
		SignedHeaders: []string{"host"},
		Signature:     "abcdef",
	}

	err := VerifySigV4(req, body, info, "secret")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "timestamp skew")
}

func TestVerifySigV4_EmptySignature(t *testing.T) {
	req := httptest.NewRequest("GET", "http://example.com/", nil)
	info := &awsparse.SigV4Info{
		AccessKeyID:   "AKIAIOSFODNN7EXAMPLE",
		Region:        "us-east-1",
		Service:       "ec2",
		Date:          "20260101",
		SignedHeaders: []string{"host"},
		Signature:     "",
	}

	err := VerifySigV4(req, nil, info, "secret")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "no signature")
}

func TestVerifySigV4_UnsignedPayload(t *testing.T) {
	body := []byte("some-data")
	req := httptest.NewRequest("PUT", "http://s3.us-east-1.amazonaws.com/bucket/key", strings.NewReader(string(body)))
	req.Host = "s3.us-east-1.amazonaws.com"
	req.Header.Set("X-Amz-Date", time.Now().UTC().Format("20060102T150405Z"))
	req.Header.Set("X-Amz-Content-Sha256", "UNSIGNED-PAYLOAD")

	date := time.Now().UTC().Format("20060102")
	signedHeaders := []string{"host", "x-amz-content-sha256", "x-amz-date"}

	sig := signRequest(req, body, "AKIAIOSFODNN7EXAMPLE", "secret",
		"us-east-1", "s3", date, signedHeaders)

	info := &awsparse.SigV4Info{
		AccessKeyID:   "AKIAIOSFODNN7EXAMPLE",
		Region:        "us-east-1",
		Service:       "s3",
		Date:          date,
		SignedHeaders: signedHeaders,
		Signature:     sig,
	}

	err := VerifySigV4(req, body, info, "secret")
	assert.NoError(t, err)
}

func TestVerifySigV4_S3SingleEncoding(t *testing.T) {
	// S3 uses single URI encoding. Paths with special chars should be encoded once.
	body := []byte{}
	req := httptest.NewRequest("GET", "http://s3.us-east-1.amazonaws.com/mybucket/my%20key", nil)
	req.Host = "s3.us-east-1.amazonaws.com"
	req.Header.Set("X-Amz-Date", time.Now().UTC().Format("20060102T150405Z"))
	req.Header.Set("X-Amz-Content-Sha256", hashSHA256(body))

	date := time.Now().UTC().Format("20060102")
	signedHeaders := []string{"host", "x-amz-content-sha256", "x-amz-date"}

	sig := signRequest(req, body, "AKIAIOSFODNN7EXAMPLE", "secret",
		"us-east-1", "s3", date, signedHeaders)

	info := &awsparse.SigV4Info{
		AccessKeyID:   "AKIAIOSFODNN7EXAMPLE",
		Region:        "us-east-1",
		Service:       "s3",
		Date:          date,
		SignedHeaders: signedHeaders,
		Signature:     sig,
	}

	err := VerifySigV4(req, body, info, "secret")
	assert.NoError(t, err)
}

func TestVerifySigV4_QueryStringSorting(t *testing.T) {
	body := []byte{}
	req := httptest.NewRequest("GET", "http://ec2.us-east-1.amazonaws.com/?Zebra=1&Action=DescribeInstances&Alpha=2", nil)
	req.Host = "ec2.us-east-1.amazonaws.com"
	req.Header.Set("X-Amz-Date", time.Now().UTC().Format("20060102T150405Z"))
	req.Header.Set("X-Amz-Content-Sha256", hashSHA256(body))

	date := time.Now().UTC().Format("20060102")
	signedHeaders := []string{"host", "x-amz-content-sha256", "x-amz-date"}

	sig := signRequest(req, body, "AKIAIOSFODNN7EXAMPLE", "secret",
		"us-east-1", "ec2", date, signedHeaders)

	info := &awsparse.SigV4Info{
		AccessKeyID:   "AKIAIOSFODNN7EXAMPLE",
		Region:        "us-east-1",
		Service:       "ec2",
		Date:          date,
		SignedHeaders: signedHeaders,
		Signature:     sig,
	}

	err := VerifySigV4(req, body, info, "secret")
	assert.NoError(t, err)
}

func TestDeriveSigningKey(t *testing.T) {
	// AWS test vector from documentation.
	// Key: "wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY"
	// Date: 20120215, Region: us-east-1, Service: iam
	key := deriveSigningKey("wJalrXUtnFEMI/K7MDENG+bPxRfiCYEXAMPLEKEY", "20120215", "us-east-1", "iam")

	expected := "f4780e2d9f65fa895f9c67b32ce1baf0b0d8a43505a000a1a9e090d414db404d"
	actual := hex.EncodeToString(key)
	assert.Equal(t, expected, actual)
}

func TestCanonicalizeQueryString(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		expected string
	}{
		{"empty", "", ""},
		{"single param", "Action=DescribeInstances", "Action=DescribeInstances"},
		{"sorted", "Zebra=1&Alpha=2", "Alpha=2&Zebra=1"},
		{"encoded values", "key=hello world", "key=hello%20world"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := canonicalizeQueryString(tt.input)
			assert.Equal(t, tt.expected, result)
		})
	}
}

func TestHashSHA256(t *testing.T) {
	// SHA256("") = e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
	assert.Equal(t, "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855", hashSHA256([]byte{}))
}

func TestHmacSHA256(t *testing.T) {
	key := []byte("key")
	data := []byte("data")
	result := hmacSHA256(key, data)

	// Verify using standard library directly.
	h := hmac.New(sha256.New, key)
	h.Write(data)
	expected := h.Sum(nil)
	assert.Equal(t, expected, result)
}
