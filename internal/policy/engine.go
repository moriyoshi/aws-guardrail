package policy

import (
	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
	"github.com/moriyoshi/aws-guardrail/internal/config"
)

// Decision is the result of policy evaluation.
type Decision string

const (
	DecisionAllow           Decision = "Allow"
	DecisionDeny            Decision = "Deny"
	DecisionRequireApproval Decision = "RequireApproval"
	DecisionImplicitDeny    Decision = "ImplicitDeny"
)

// Engine evaluates AWS requests against a set of policy statements.
type Engine struct {
	statements []config.Statement
}

// NewEngine creates a policy engine from the given statements.
func NewEngine(statements []config.Statement) *Engine {
	return &Engine{statements: statements}
}

// Evaluate evaluates the request against all policy statements.
// Deny-overrides semantics:
//  1. Any matching Deny → Deny (immediate)
//  2. Any matching RequireApproval → RequireApproval
//  3. Any matching Allow → Allow
//  4. No match → ImplicitDeny
func (e *Engine) Evaluate(req *awsparse.AWSRequest) (Decision, *config.Statement) {
	if req.Action == "" {
		return DecisionImplicitDeny, nil
	}

	action := req.Service + ":" + req.Action

	var (
		hasAllow           bool
		hasRequireApproval bool
		matchedAllow       *config.Statement
		matchedApproval    *config.Statement
	)

	for i := range e.statements {
		stmt := &e.statements[i]

		if !matchesAction(stmt.Actions, action) {
			continue
		}

		if !matchesResource(stmt.Resources, req.Resources) {
			continue
		}

		if !matchesConditions(stmt.Conditions, req) {
			continue
		}

		switch stmt.Effect {
		case config.EffectDeny:
			return DecisionDeny, stmt
		case config.EffectRequireApproval:
			hasRequireApproval = true
			if matchedApproval == nil {
				matchedApproval = stmt
			}
		case config.EffectAllow:
			hasAllow = true
			if matchedAllow == nil {
				matchedAllow = stmt
			}
		}
	}

	if hasRequireApproval {
		return DecisionRequireApproval, matchedApproval
	}
	if hasAllow {
		return DecisionAllow, matchedAllow
	}
	return DecisionImplicitDeny, nil
}
