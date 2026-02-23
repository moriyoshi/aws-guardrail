package credential

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/http"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	signerv4 "github.com/aws/aws-sdk-go-v2/aws/signer/v4"
	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
)

// Injector strips the existing Authorization header and re-signs the request
// using the proxy's own credentials via SigV4.
type Injector struct {
	creds  aws.CredentialsProvider
	signer *signerv4.Signer
}

func NewInjector(creds aws.CredentialsProvider) *Injector {
	return &Injector{
		creds:  creds,
		signer: signerv4.NewSigner(),
	}
}

func (inj *Injector) Handle(r *http.Request, body []byte, service, region string) error {
	// Use the passed service/region if available; fall back to parsing the host.
	if service == "" || region == "" {
		service, region = awsparse.ParseEndpoint(r.Host)
		if service == "" || region == "" {
			return fmt.Errorf("cannot determine service/region for signing from host %q", r.Host)
		}
	}

	// Look up the signing name (may differ from endpoint prefix).
	signingName := service
	if svcInfo, ok := awsparse.LookupService(service); ok {
		signingName = svcInfo.SigningName
	}

	// Compute payload hash.
	hash := sha256.Sum256(body)
	payloadHash := hex.EncodeToString(hash[:])

	// Remove existing auth headers.
	r.Header.Del("Authorization")
	r.Header.Del("X-Amz-Security-Token")
	r.Header.Del("X-Amz-Date")

	// Check context for per-client upstream credential override.
	var creds aws.Credentials
	if upstream := GetUpstreamCredentials(r.Context()); upstream != nil {
		if upstream.Provider != nil {
			var err error
			creds, err = upstream.Provider.Retrieve(context.Background())
			if err != nil {
				return fmt.Errorf("retrieving upstream credentials: %w", err)
			}
		} else {
			creds = aws.Credentials{
				AccessKeyID:     upstream.AccessKeyID,
				SecretAccessKey: upstream.SecretAccessKey,
				SessionToken:    upstream.SessionToken,
			}
		}
	} else {
		var err error
		creds, err = inj.creds.Retrieve(context.Background())
		if err != nil {
			return fmt.Errorf("retrieving credentials: %w", err)
		}
	}

	// Sign the request.
	if err := inj.signer.SignHTTP(context.Background(), creds, r, payloadHash, signingName, region, time.Now()); err != nil {
		return fmt.Errorf("signing request: %w", err)
	}

	return nil
}
