package approval

import (
	"context"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
)

// Approver decides whether a request should be approved.
type Approver interface {
	// Approve asks for human approval. Returns true if approved, false if denied.
	Approve(ctx context.Context, req *awsparse.AWSRequest) (bool, error)
}
