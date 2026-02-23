package awsparse

import (
	"context"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/sts"
)

// STSAccountResolver resolves the AWS account ID by calling sts:GetCallerIdentity
// using the proxy's own credentials. Results are cached per access key ID.
type STSAccountResolver struct {
	client *sts.Client
	ttl    time.Duration

	mu    sync.Mutex
	cache map[string]cacheEntry
}

type cacheEntry struct {
	accountID string
	expiresAt time.Time
}

// NewSTSAccountResolver creates a resolver that uses STS to determine the account ID.
// The ttl controls how long cached results are kept (default 5 minutes if zero).
func NewSTSAccountResolver(cfg aws.Config, ttl time.Duration) *STSAccountResolver {
	if ttl == 0 {
		ttl = 5 * time.Minute
	}
	return &STSAccountResolver{
		client: sts.NewFromConfig(cfg),
		ttl:    ttl,
		cache:  map[string]cacheEntry{},
	}
}

func (r *STSAccountResolver) ResolveAccountID(ctx context.Context, accessKeyID string) (string, error) {
	r.mu.Lock()
	if e, ok := r.cache[accessKeyID]; ok && time.Now().Before(e.expiresAt) {
		r.mu.Unlock()
		return e.accountID, nil
	}
	r.mu.Unlock()

	out, err := r.client.GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", err
	}

	accountID := ""
	if out.Account != nil {
		accountID = *out.Account
	}

	r.mu.Lock()
	r.cache[accessKeyID] = cacheEntry{
		accountID: accountID,
		expiresAt: time.Now().Add(r.ttl),
	}
	r.mu.Unlock()

	return accountID, nil
}
