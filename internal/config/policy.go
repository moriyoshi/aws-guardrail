package config

import "fmt"

// Effect is the effect of a policy statement.
type Effect string

const (
	EffectAllow           Effect = "Allow"
	EffectDeny            Effect = "Deny"
	EffectRequireApproval Effect = "RequireApproval"
)

func (e *Effect) validate() error {
	switch *e {
	case EffectAllow, EffectDeny, EffectRequireApproval:
		return nil
	default:
		return fmt.Errorf("invalid effect: %q", *e)
	}
}

// Statement is a single policy statement, similar to an IAM policy statement.
type Statement struct {
	SID        string                         `yaml:"sid"`
	Effect     Effect                         `yaml:"effect"`
	Actions    []string                       `yaml:"actions"`
	Resources  []string                       `yaml:"resources"`
	Conditions map[string]map[string][]string `yaml:"conditions"`
}

// PolicyDef defines a named policy in the configuration. It contains inline
// statements and can include other policies by name. All included statements
// are flattened together and evaluated with deny-override semantics.
type PolicyDef struct {
	DenyMode   string      `yaml:"denyMode"`   // "forbid" (default) or "warn"; only effective on the active policy
	Include    []string    `yaml:"include"`    // names of other policies to include
	Statements []Statement `yaml:"statements"` // inline statements
}

// ResolvedPolicy is the result of flattening a PolicyDef and all its includes.
type ResolvedPolicy struct {
	DenyMode   string
	Statements []Statement
}
