package config

import (
	"os"
	"time"

	"gopkg.in/yaml.v3"
)

// Config is the top-level configuration for the guardrail proxy.
type Config struct {
	Listen      ListenConfig         `yaml:"listen"`
	Mode        string               `yaml:"mode"`
	Upstream    string               `yaml:"upstream,omitempty"`
	TLS         TLSConfig            `yaml:"tls"`
	Credentials CredentialConfig     `yaml:"credentials"`
	AccountID   string               `yaml:"accountId,omitempty"`
	Policies    map[string]PolicyDef `yaml:"policies"`
	UsePolicy   string               `yaml:"usePolicy"`
	Approval    ApprovalConfig       `yaml:"approval"`
	Audit       AuditConfig          `yaml:"audit"`
}

// ListenConfig configures the listener.
type ListenConfig struct {
	Address string `yaml:"address"`
}

// TLSConfig configures the TLS CA for forward proxy mode (MITM interception).
type TLSConfig struct {
	Mode         string `yaml:"mode"` // "manual" | "mkcert" | "mkcert-setup"
	CACertFile   string `yaml:"caCertFile"`
	CAKeyFile    string `yaml:"caKeyFile"`
	AutoGenerate bool   `yaml:"autoGenerate"`
}

// CredentialConfig configures the credential mode.
type CredentialConfig struct {
	Mode           string               `yaml:"mode"`
	Authentication AuthenticationConfig `yaml:"authentication"`
}

// AuthenticationConfig configures client authentication for inject mode.
type AuthenticationConfig struct {
	Clients     []ClientCredential `yaml:"clients"`
	ClientsFile string             `yaml:"clientsFile"`
	STS         STSConfig          `yaml:"sts"`
}

// UpstreamCredentialConfig configures upstream AWS credentials for a client.
// When set, these credentials are used for signing requests to AWS instead of the default provider.
//
// Modes:
//   - Static: accessKeyId + secretAccessKey (+ optional sessionToken) used directly.
//   - AssumeRole: roleArn set. Uses accessKeyId/secretAccessKey as base credentials
//     to call STS AssumeRole, or the default credentials if they are omitted.
type UpstreamCredentialConfig struct {
	AccessKeyID     string `yaml:"accessKeyId"`
	SecretAccessKey string `yaml:"secretAccessKey"`
	SessionToken    string `yaml:"sessionToken,omitempty"`
	RoleArn         string `yaml:"roleArn,omitempty"`
}

// ClientCredential represents a static client credential pair.
type ClientCredential struct {
	AccessKeyID     string                    `yaml:"accessKeyId"`
	SecretAccessKey string                    `yaml:"secretAccessKey"`
	Upstream        *UpstreamCredentialConfig `yaml:"upstream,omitempty"`
}

// STSConfig configures the mock STS endpoint.
type STSConfig struct {
	Enabled       bool           `yaml:"enabled"`
	DefaultExpiry int            `yaml:"defaultExpiry"` // seconds, default 3600
	Providers     []OIDCProvider `yaml:"providers"`
}

// OIDCProvider configures an OIDC identity provider for the mock STS.
type OIDCProvider struct {
	Issuer   string                    `yaml:"issuer"`
	Audience string                    `yaml:"audience"`
	Upstream *UpstreamCredentialConfig `yaml:"upstream,omitempty"`
}

// ApprovalConfig configures the approval mechanism.
type ApprovalConfig struct {
	Enabled    bool          `yaml:"enabled"`
	Method     string        `yaml:"method"`
	Timeout    time.Duration `yaml:"timeout"`
	WebhookURL string        `yaml:"webhookUrl"`
}

// AuditConfig configures the audit log.
type AuditConfig struct {
	Enabled bool   `yaml:"enabled"`
	Output  string `yaml:"output"`
}

// Load reads and parses a YAML config file.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

// Parse parses YAML config bytes.
func Parse(data []byte) (*Config, error) {
	cfg := &Config{
		Listen: ListenConfig{Address: "127.0.0.1:8080"},
		Mode:   "reverse",
		Credentials: CredentialConfig{
			Mode: "inject",
		},
		Approval: ApprovalConfig{
			Enabled: true,
			Method:  "terminal",
			Timeout: 30 * time.Second,
		},
		Audit: AuditConfig{
			Enabled: true,
			Output:  "stderr",
		},
	}
	if err := yaml.Unmarshal(data, cfg); err != nil {
		return nil, err
	}
	if err := Validate(cfg); err != nil {
		return nil, err
	}
	return cfg, nil
}
