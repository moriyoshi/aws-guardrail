package awsparse

import "context"

// CallerAccountResolver resolves the AWS account ID for a given access key.
type CallerAccountResolver interface {
	ResolveAccountID(ctx context.Context, accessKeyID string) (string, error)
}

// StaticAccountResolver always returns a fixed account ID.
type StaticAccountResolver struct {
	AccountID string
}

func (r *StaticAccountResolver) ResolveAccountID(_ context.Context, _ string) (string, error) {
	return r.AccountID, nil
}
