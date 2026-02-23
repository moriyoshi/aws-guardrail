package config

import "fmt"

// ResolvePolicy resolves the active policy by flattening all includes recursively.
// It returns the resolved policy with all statements collected and the effective denyMode.
// If usePolicy is empty, returns an empty policy (implicit deny all) with denyMode "forbid".
func (cfg *Config) ResolvePolicy() (*ResolvedPolicy, error) {
	if cfg.UsePolicy == "" {
		return &ResolvedPolicy{
			DenyMode: "forbid",
		}, nil
	}

	root, ok := cfg.Policies[cfg.UsePolicy]
	if !ok {
		return nil, fmt.Errorf("usePolicy %q not found in policies", cfg.UsePolicy)
	}

	denyMode := root.DenyMode
	if denyMode == "" {
		denyMode = "forbid"
	}

	visited := map[string]bool{}
	stmts, err := collectStatements(cfg.Policies, cfg.UsePolicy, visited)
	if err != nil {
		return nil, err
	}

	return &ResolvedPolicy{
		DenyMode:   denyMode,
		Statements: stmts,
	}, nil
}

// collectStatements recursively collects statements from a policy and all its includes.
// Cycle detection is performed via the visited set.
func collectStatements(policies map[string]PolicyDef, name string, visited map[string]bool) ([]Statement, error) {
	if visited[name] {
		return nil, fmt.Errorf("circular include detected: policy %q", name)
	}
	visited[name] = true
	defer func() { visited[name] = false }()

	def, ok := policies[name]
	if !ok {
		return nil, fmt.Errorf("policy %q not found in policies", name)
	}

	var stmts []Statement

	// Collect included policies first.
	for _, inc := range def.Include {
		included, err := collectStatements(policies, inc, visited)
		if err != nil {
			return nil, fmt.Errorf("in policy %q: %w", name, err)
		}
		stmts = append(stmts, included...)
	}

	// Then add own inline statements.
	stmts = append(stmts, def.Statements...)

	return stmts, nil
}
