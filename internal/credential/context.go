package credential

import (
	"context"

	"github.com/aws/aws-sdk-go-v2/aws"
)

// UpstreamCredentials holds AWS credentials to use for signing upstream requests.
// When attached to a request context, the Injector uses these instead of the default provider.
//
// Two modes:
//   - Static: AccessKeyID + SecretAccessKey (+ optional SessionToken) used directly.
//   - Provider: an aws.CredentialsProvider (e.g. AssumeRoleProvider) that dynamically retrieves credentials.
//
// If Provider is set, it takes precedence over the static fields.
type UpstreamCredentials struct {
	AccessKeyID     string
	SecretAccessKey string
	SessionToken    string // optional

	// Provider, if set, is used instead of the static fields above.
	// Typically set when AssumeRole is configured.
	Provider aws.CredentialsProvider
}

type upstreamContextKey struct{}

// WithUpstreamCredentials returns a new context with the given upstream credentials attached.
func WithUpstreamCredentials(ctx context.Context, creds *UpstreamCredentials) context.Context {
	return context.WithValue(ctx, upstreamContextKey{}, creds)
}

// GetUpstreamCredentials returns the upstream credentials from the context, or nil if none.
func GetUpstreamCredentials(ctx context.Context) *UpstreamCredentials {
	creds, _ := ctx.Value(upstreamContextKey{}).(*UpstreamCredentials)
	return creds
}
