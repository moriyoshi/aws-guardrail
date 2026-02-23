package tlsca

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"sync"
	"time"
)

// CertCache generates and caches per-host leaf certificates signed by the CA.
type CertCache struct {
	ca    *CA
	mu    sync.Mutex
	cache map[string]*tls.Certificate
}

func NewCertCache(ca *CA) *CertCache {
	return &CertCache{
		ca:    ca,
		cache: make(map[string]*tls.Certificate),
	}
}

// GetCertificate returns a TLS certificate for the given hostname,
// generating and caching it on first request.
func (cc *CertCache) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	host := hello.ServerName

	cc.mu.Lock()
	if cert, ok := cc.cache[host]; ok {
		cc.mu.Unlock()
		return cert, nil
	}
	cc.mu.Unlock()

	cert, err := cc.generate(host)
	if err != nil {
		return nil, err
	}

	cc.mu.Lock()
	cc.cache[host] = cert
	cc.mu.Unlock()

	return cert, nil
}

func (cc *CertCache) generate(host string) (*tls.Certificate, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}

	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	template := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName: host,
		},
		DNSNames:  []string{host},
		NotBefore: time.Now().Add(-time.Hour),
		NotAfter:  time.Now().Add(24 * time.Hour),
		KeyUsage:  x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{
			x509.ExtKeyUsageServerAuth,
		},
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, cc.ca.Cert, &key.PublicKey, cc.ca.Key)
	if err != nil {
		return nil, err
	}

	return &tls.Certificate{
		Certificate: [][]byte{certDER, cc.ca.Cert.Raw},
		PrivateKey:  key,
	}, nil
}
