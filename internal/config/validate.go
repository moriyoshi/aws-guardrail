package config

import (
	"fmt"
)

// validConditionOperators is the set of condition operators supported by the policy engine.
var validConditionOperators = map[string]bool{
	"StringEquals":              true,
	"StringNotEquals":           true,
	"StringLike":                true,
	"StringNotLike":             true,
	"StringEqualsIgnoreCase":    true,
	"StringNotEqualsIgnoreCase": true,
	"ArnEquals":                 true,
	"ArnNotEquals":              true,
	"ArnLike":                   true,
	"ArnNotLike":                true,
}

// Validate checks that the configuration is well-formed.
func Validate(cfg *Config) error {
	switch cfg.Mode {
	case "forward", "reverse":
	default:
		return fmt.Errorf("invalid mode: %q (must be forward or reverse)", cfg.Mode)
	}

	switch cfg.Credentials.Mode {
	case "passthrough", "inject":
	default:
		return fmt.Errorf("invalid credential mode: %q", cfg.Credentials.Mode)
	}

	if cfg.Mode == "reverse" && cfg.Credentials.Mode == "passthrough" {
		return fmt.Errorf("credentials.mode \"passthrough\" is not compatible with reverse proxy mode: " +
			"the client signs requests for the proxy's hostname, but AWS requires signatures for its own endpoint; " +
			"use credentials.mode \"inject\" instead")
	}

	if cfg.Mode == "forward" {
		// Validate TLS mode.
		tlsMode := cfg.TLS.Mode
		if tlsMode == "" {
			tlsMode = "manual" // default
		}
		switch tlsMode {
		case "manual", "mkcert", "mkcert-setup":
		default:
			return fmt.Errorf("invalid tls.mode: %q (must be manual, mkcert, or mkcert-setup)", tlsMode)
		}

		// For manual and mkcert-setup, require cert/key paths or autoGenerate.
		if tlsMode == "manual" || tlsMode == "mkcert-setup" {
			if !cfg.TLS.AutoGenerate && (cfg.TLS.CACertFile == "" || cfg.TLS.CAKeyFile == "") {
				return fmt.Errorf("tls.mode %q requires TLS CA cert/key or autoGenerate: true", tlsMode)
			}
		}
		// For mkcert mode, mkcert must be installed.
	}

	if cfg.Approval.Enabled {
		switch cfg.Approval.Method {
		case "terminal", "webhook":
		default:
			return fmt.Errorf("invalid approval method: %q", cfg.Approval.Method)
		}
		if cfg.Approval.Method == "webhook" && cfg.Approval.WebhookURL == "" {
			return fmt.Errorf("approval.webhookUrl is required when method is \"webhook\"")
		}
	}

	// Validate authentication config.
	if err := validateAuthentication(cfg); err != nil {
		return err
	}

	// Validate policies map.
	for name, pol := range cfg.Policies {
		// Validate denyMode if set.
		if pol.DenyMode != "" {
			switch pol.DenyMode {
			case "forbid", "warn":
			default:
				return fmt.Errorf("policy %q: invalid denyMode %q (must be \"forbid\" or \"warn\")", name, pol.DenyMode)
			}
		}

		// Validate include references exist.
		for _, inc := range pol.Include {
			if _, ok := cfg.Policies[inc]; !ok {
				return fmt.Errorf("policy %q: include references unknown policy %q", name, inc)
			}
		}

		// Validate statements.
		for j, stmt := range pol.Statements {
			if err := stmt.Effect.validate(); err != nil {
				return fmt.Errorf("policy %q statement[%d]: %w", name, j, err)
			}
			if len(stmt.Actions) == 0 {
				return fmt.Errorf("policy %q statement[%d]: actions must not be empty", name, j)
			}
			if len(stmt.Resources) == 0 {
				return fmt.Errorf("policy %q statement[%d]: resources must not be empty", name, j)
			}
			for operator := range stmt.Conditions {
				if !validConditionOperators[operator] {
					return fmt.Errorf("policy %q statement[%d]: unknown condition operator %q", name, j, operator)
				}
			}
		}
	}

	// Validate usePolicy references a defined policy.
	if cfg.UsePolicy != "" {
		if _, ok := cfg.Policies[cfg.UsePolicy]; !ok {
			return fmt.Errorf("usePolicy %q not found in policies", cfg.UsePolicy)
		}
	}

	// Validate no circular includes.
	if cfg.UsePolicy != "" {
		if _, err := cfg.ResolvePolicy(); err != nil {
			return err
		}
	}

	return nil
}

// validateUpstreamCredential checks that an upstream credential config is valid.
//
// Valid combinations:
//   - roleArn only: AssumeRole using default credentials
//   - roleArn + accessKeyId + secretAccessKey: AssumeRole using explicit base credentials
//   - accessKeyId + secretAccessKey (+ optional sessionToken): static credentials
//   - accessKeyId/secretAccessKey must appear together
func validateUpstreamCredential(upstream *UpstreamCredentialConfig, prefix string) error {
	if upstream == nil {
		return nil
	}
	hasAK := upstream.AccessKeyID != ""
	hasSK := upstream.SecretAccessKey != ""

	// accessKeyId and secretAccessKey must appear together.
	if hasAK != hasSK {
		if !hasAK {
			return fmt.Errorf("%s: accessKeyId is required when secretAccessKey is set", prefix)
		}
		return fmt.Errorf("%s: secretAccessKey is required when accessKeyId is set", prefix)
	}

	// Must have at least roleArn or static credentials.
	if upstream.RoleArn == "" && !hasAK {
		return fmt.Errorf("%s: either roleArn or accessKeyId/secretAccessKey is required", prefix)
	}

	return nil
}

// validateAuthentication checks the authentication config for consistency.
func validateAuthentication(cfg *Config) error {
	auth := cfg.Credentials.Authentication
	hasClients := len(auth.Clients) > 0 || auth.ClientsFile != ""
	hasSTSEnabled := auth.STS.Enabled

	if !hasClients && !hasSTSEnabled {
		return nil // no authentication configured — fine
	}

	// Authentication is only valid with inject mode.
	if cfg.Credentials.Mode != "inject" {
		return fmt.Errorf("credentials.authentication is only valid with credentials.mode \"inject\"")
	}

	// Validate client credentials.
	for i, c := range auth.Clients {
		if c.AccessKeyID == "" {
			return fmt.Errorf("credentials.authentication.clients[%d]: accessKeyId is required", i)
		}
		if c.SecretAccessKey == "" {
			return fmt.Errorf("credentials.authentication.clients[%d]: secretAccessKey is required", i)
		}
		if err := validateUpstreamCredential(c.Upstream, fmt.Sprintf("credentials.authentication.clients[%d].upstream", i)); err != nil {
			return err
		}
	}

	// Validate STS config.
	if hasSTSEnabled {
		if len(auth.STS.Providers) == 0 {
			return fmt.Errorf("credentials.authentication.sts: at least one provider is required when enabled")
		}
		for i, p := range auth.STS.Providers {
			if p.Issuer == "" {
				return fmt.Errorf("credentials.authentication.sts.providers[%d]: issuer is required", i)
			}
			if p.Audience == "" {
				return fmt.Errorf("credentials.authentication.sts.providers[%d]: audience is required", i)
			}
			if err := validateUpstreamCredential(p.Upstream, fmt.Sprintf("credentials.authentication.sts.providers[%d].upstream", i)); err != nil {
				return err
			}
		}
	}

	return nil
}
