package tlsca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"path/filepath"
	"time"
)

// CA holds the certificate authority used for MITM cert generation.
type CA struct {
	Cert    *x509.Certificate
	Key     *ecdsa.PrivateKey
	TLSCert tls.Certificate
}

// LoadOrGenerate loads a CA from files or generates a new one.
func LoadOrGenerate(certFile, keyFile string, autoGenerate bool) (*CA, error) {
	if certFile != "" && keyFile != "" {
		ca, err := Load(certFile, keyFile)
		if err == nil {
			return ca, nil
		}
		if !autoGenerate {
			return nil, fmt.Errorf("loading CA: %w", err)
		}
	}

	if !autoGenerate {
		return nil, fmt.Errorf("CA files not specified and autoGenerate is false")
	}

	ca, err := Generate()
	if err != nil {
		return nil, err
	}

	// Save if paths are specified.
	if certFile != "" && keyFile != "" {
		if err := ca.Save(certFile, keyFile); err != nil {
			return nil, fmt.Errorf("saving CA: %w", err)
		}
	}

	return ca, nil
}

// Load reads a CA from PEM files.
func Load(certFile, keyFile string) (*CA, error) {
	tlsCert, err := tls.LoadX509KeyPair(certFile, keyFile)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(tlsCert.Certificate[0])
	if err != nil {
		return nil, err
	}
	key, ok := tlsCert.PrivateKey.(*ecdsa.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("CA key must be ECDSA")
	}
	return &CA{Cert: cert, Key: key, TLSCert: tlsCert}, nil
}

// Generate creates a new self-signed CA.
func Generate() (*CA, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			Organization: []string{"aws-guardrail"},
			CommonName:   "aws-guardrail CA",
		},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            0,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}

	cert, err := x509.ParseCertificate(certDER)
	if err != nil {
		return nil, err
	}

	tlsCert := tls.Certificate{
		Certificate: [][]byte{certDER},
		PrivateKey:  key,
		Leaf:        cert,
	}

	return &CA{Cert: cert, Key: key, TLSCert: tlsCert}, nil
}

// Save writes the CA cert and key to PEM files.
func (ca *CA) Save(certFile, keyFile string) error {
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ca.Cert.Raw})
	if err := os.WriteFile(certFile, certPEM, 0644); err != nil {
		return err
	}

	keyBytes, err := x509.MarshalECPrivateKey(ca.Key)
	if err != nil {
		return err
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyBytes})
	return os.WriteFile(keyFile, keyPEM, 0600)
}

// SaveAsCAROOT writes the CA to <dir>/rootCA.pem and <dir>/rootCA-key.pem
// (the file names mkcert expects).
func (ca *CA) SaveAsCAROOT(dir string) error {
	const certName = "rootCA.pem"
	const keyName = "rootCA-key.pem"
	return ca.Save(filepath.Join(dir, certName), filepath.Join(dir, keyName))
}
