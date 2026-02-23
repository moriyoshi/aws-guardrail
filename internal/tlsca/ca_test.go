package tlsca

import (
	"crypto/tls"
	"crypto/x509"
	"path/filepath"
	"testing"
)

func TestGenerate(t *testing.T) {
	ca, err := Generate()
	if err != nil {
		t.Fatal(err)
	}
	if ca.Cert == nil {
		t.Fatal("expected non-nil cert")
	}
	if ca.Key == nil {
		t.Fatal("expected non-nil key")
	}
	if !ca.Cert.IsCA {
		t.Error("expected CA certificate")
	}
	if ca.Cert.Subject.CommonName != "aws-guardrail CA" {
		t.Errorf("CN = %q, want aws-guardrail CA", ca.Cert.Subject.CommonName)
	}
}

func TestCertCache_GetCertificate(t *testing.T) {
	ca, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	cache := NewCertCache(ca)

	hello := &tls.ClientHelloInfo{
		ServerName: "ec2.us-east-1.amazonaws.com",
	}

	cert1, err := cache.GetCertificate(hello)
	if err != nil {
		t.Fatal(err)
	}
	if cert1 == nil {
		t.Fatal("expected non-nil certificate")
	}

	// Parse the leaf cert.
	leaf, err := x509.ParseCertificate(cert1.Certificate[0])
	if err != nil {
		t.Fatal(err)
	}
	if leaf.Subject.CommonName != "ec2.us-east-1.amazonaws.com" {
		t.Errorf("CN = %q, want ec2.us-east-1.amazonaws.com", leaf.Subject.CommonName)
	}

	// Verify the cert is signed by our CA.
	pool := x509.NewCertPool()
	pool.AddCert(ca.Cert)
	_, err = leaf.Verify(x509.VerifyOptions{
		Roots:     pool,
		DNSName:   "ec2.us-east-1.amazonaws.com",
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	if err != nil {
		t.Errorf("certificate verification failed: %v", err)
	}

	// Check caching — second call should return same cert.
	cert2, err := cache.GetCertificate(hello)
	if err != nil {
		t.Fatal(err)
	}
	if cert1 != cert2 {
		t.Error("expected cached certificate to be returned")
	}
}

func TestSaveAndLoad(t *testing.T) {
	ca, err := Generate()
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	certFile := filepath.Join(tmpDir, "ca.pem")
	keyFile := filepath.Join(tmpDir, "ca-key.pem")

	if err := ca.Save(certFile, keyFile); err != nil {
		t.Fatal(err)
	}

	loaded, err := Load(certFile, keyFile)
	if err != nil {
		t.Fatal(err)
	}

	if loaded.Cert.Subject.CommonName != ca.Cert.Subject.CommonName {
		t.Errorf("loaded CN = %q, want %q", loaded.Cert.Subject.CommonName, ca.Cert.Subject.CommonName)
	}
}
