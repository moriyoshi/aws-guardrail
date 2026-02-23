package credential

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestWithUpstreamCredentials_RoundTrip(t *testing.T) {
	ctx := context.Background()
	creds := &UpstreamCredentials{
		AccessKeyID:     "AKIATEST",
		SecretAccessKey: "testsecret",
		SessionToken:    "testtoken",
	}

	ctx = WithUpstreamCredentials(ctx, creds)
	got := GetUpstreamCredentials(ctx)

	assert.NotNil(t, got)
	assert.Equal(t, "AKIATEST", got.AccessKeyID)
	assert.Equal(t, "testsecret", got.SecretAccessKey)
	assert.Equal(t, "testtoken", got.SessionToken)
}

func TestGetUpstreamCredentials_EmptyContext(t *testing.T) {
	ctx := context.Background()
	got := GetUpstreamCredentials(ctx)
	assert.Nil(t, got)
}

func TestWithUpstreamCredentials_Nil(t *testing.T) {
	ctx := context.Background()
	ctx = WithUpstreamCredentials(ctx, nil)
	got := GetUpstreamCredentials(ctx)
	assert.Nil(t, got)
}
