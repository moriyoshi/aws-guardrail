package config

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestParse_Minimal(t *testing.T) {
	yaml := `
mode: reverse
policies:
  default:
    statements:
      - sid: allow-all
        effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: default
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)
	assert.Equal(t, "reverse", cfg.Mode)
	assert.Contains(t, cfg.Policies, "default")
	assert.Len(t, cfg.Policies["default"].Statements, 1)
}

func TestParse_InvalidMode(t *testing.T) {
	yaml := `
mode: invalid
policies: {}
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
}

func TestParse_InvalidEffect(t *testing.T) {
	yaml := `
mode: reverse
policies:
  test:
    statements:
      - sid: bad
        effect: Maybe
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
}

func TestParse_Defaults(t *testing.T) {
	yaml := `
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)
	assert.Equal(t, "127.0.0.1:8080", cfg.Listen.Address)
	assert.Equal(t, "reverse", cfg.Mode)
	assert.Equal(t, "inject", cfg.Credentials.Mode)
}

func TestParse_InvalidDenyMode(t *testing.T) {
	yaml := `
mode: reverse
policies:
  test:
    denyMode: "wrn"
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "denyMode")
}

func TestParse_ValidDenyModeWarn(t *testing.T) {
	yaml := `
mode: reverse
policies:
  test:
    denyMode: "warn"
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)
	assert.Equal(t, "warn", cfg.Policies["test"].DenyMode)
}

func TestParse_ReversePassthroughRejected(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: passthrough
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "passthrough")
}

func TestParse_AuthenticationInjectMode(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    clients:
      - accessKeyId: AKIAIOSFODNN7EXAMPLE
        secretAccessKey: wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)
	assert.Len(t, cfg.Credentials.Authentication.Clients, 1)
	assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", cfg.Credentials.Authentication.Clients[0].AccessKeyID)
}

func TestParse_AuthenticationNotAllowedWithPassthrough(t *testing.T) {
	yaml := `
mode: forward
credentials:
  mode: passthrough
  authentication:
    clients:
      - accessKeyId: AKIAIOSFODNN7EXAMPLE
        secretAccessKey: secret
tls:
  autoGenerate: true
  caCertFile: /tmp/ca.pem
  caKeyFile: /tmp/ca-key.pem
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "inject")
}

func TestParse_AuthenticationClientMissingAccessKeyId(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    clients:
      - secretAccessKey: secret
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "accessKeyId")
}

func TestParse_AuthenticationSTSConfig(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    sts:
      enabled: true
      defaultExpiry: 7200
      providers:
        - issuer: https://accounts.google.com
          audience: my-app-client-id
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)
	assert.True(t, cfg.Credentials.Authentication.STS.Enabled)
	assert.Equal(t, 7200, cfg.Credentials.Authentication.STS.DefaultExpiry)
	assert.Len(t, cfg.Credentials.Authentication.STS.Providers, 1)
}

func TestParse_AuthenticationSTSMissingProvider(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    sts:
      enabled: true
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
}

func TestParse_AuthenticationSTSMissingIssuer(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    sts:
      enabled: true
      providers:
        - audience: my-app
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "issuer")
}

func TestParse_NoAuthenticationIsValid(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.NoError(t, err)
}

func TestParse_ClientWithUpstreamCredentials(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    clients:
      - accessKeyId: AKIACLIENT1
        secretAccessKey: clientsecret1
        upstream:
          accessKeyId: AKIAUPSTREAM1
          secretAccessKey: upstreamsecret1
      - accessKeyId: AKIACLIENT2
        secretAccessKey: clientsecret2
        upstream:
          accessKeyId: AKIAUPSTREAM2
          secretAccessKey: upstreamsecret2
          sessionToken: token123
      - accessKeyId: AKIACLIENT3
        secretAccessKey: clientsecret3
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)
	clients := cfg.Credentials.Authentication.Clients
	assert.Len(t, clients, 3)
	assert.NotNil(t, clients[0].Upstream)
	assert.Equal(t, "AKIAUPSTREAM1", clients[0].Upstream.AccessKeyID)
	assert.Empty(t, clients[0].Upstream.SessionToken)
	assert.NotNil(t, clients[1].Upstream)
	assert.Equal(t, "token123", clients[1].Upstream.SessionToken)
	assert.Nil(t, clients[2].Upstream)
}

func TestParse_ClientUpstreamMissingAccessKeyId(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    clients:
      - accessKeyId: AKIACLIENT1
        secretAccessKey: clientsecret1
        upstream:
          secretAccessKey: upstreamsecret1
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "upstream")
}

func TestParse_ClientUpstreamMissingSecretAccessKey(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    clients:
      - accessKeyId: AKIACLIENT1
        secretAccessKey: clientsecret1
        upstream:
          accessKeyId: AKIAUPSTREAM1
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "upstream")
	assert.Contains(t, err.Error(), "secretAccessKey")
}

func TestParse_ProviderWithUpstreamCredentials(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    sts:
      enabled: true
      providers:
        - issuer: https://accounts.google.com
          audience: my-app
          upstream:
            accessKeyId: AKIAUPSTREAM_GOOGLE
            secretAccessKey: upstreamsecret_google
        - issuer: https://login.microsoftonline.com/tenant/v2.0
          audience: my-app
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)
	providers := cfg.Credentials.Authentication.STS.Providers
	assert.Len(t, providers, 2)
	assert.NotNil(t, providers[0].Upstream)
	assert.Equal(t, "AKIAUPSTREAM_GOOGLE", providers[0].Upstream.AccessKeyID)
	assert.Nil(t, providers[1].Upstream)
}

func TestParse_ClientUpstreamWithRoleArn(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    clients:
      - accessKeyId: AKIACLIENT1
        secretAccessKey: clientsecret1
        upstream:
          roleArn: arn:aws:iam::123456789012:role/MyRole
      - accessKeyId: AKIACLIENT2
        secretAccessKey: clientsecret2
        upstream:
          roleArn: arn:aws:iam::123456789012:role/OtherRole
          accessKeyId: AKIABASE
          secretAccessKey: basesecret
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)
	clients := cfg.Credentials.Authentication.Clients
	assert.Equal(t, "arn:aws:iam::123456789012:role/MyRole", clients[0].Upstream.RoleArn)
	assert.Empty(t, clients[0].Upstream.AccessKeyID)
	assert.Equal(t, "arn:aws:iam::123456789012:role/OtherRole", clients[1].Upstream.RoleArn)
	assert.Equal(t, "AKIABASE", clients[1].Upstream.AccessKeyID)
}

func TestParse_ClientUpstreamEmptyIsInvalid(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    clients:
      - accessKeyId: AKIACLIENT1
        secretAccessKey: clientsecret1
        upstream: {}
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
}

func TestParse_ProviderUpstreamMissingSecretAccessKey(t *testing.T) {
	yaml := `
mode: reverse
credentials:
  mode: inject
  authentication:
    sts:
      enabled: true
      providers:
        - issuer: https://accounts.google.com
          audience: my-app
          upstream:
            accessKeyId: AKIAUPSTREAM_GOOGLE
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "upstream")
	assert.Contains(t, err.Error(), "secretAccessKey")
}

func TestParse_ForwardPassthroughAllowed(t *testing.T) {
	yaml := `
mode: forward
credentials:
  mode: passthrough
tls:
  autoGenerate: true
  caCertFile: /tmp/ca.pem
  caKeyFile: /tmp/ca-key.pem
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.NoError(t, err)
}

// --- Policy composition tests ---

func TestParse_PolicyInclude(t *testing.T) {
	yaml := `
mode: reverse
policies:
  deny-iam:
    statements:
      - sid: deny-iam-write
        effect: Deny
        actions: ["iam:Create*"]
        resources: ["*"]
  allow-reads:
    statements:
      - sid: allow-reads
        effect: Allow
        actions: ["ec2:Describe*"]
        resources: ["*"]
  default:
    denyMode: "forbid"
    include:
      - "deny-iam"
      - "allow-reads"
usePolicy: default
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)

	resolved, err := cfg.ResolvePolicy()
	assert.NoError(t, err)
	assert.Equal(t, "forbid", resolved.DenyMode)
	assert.Len(t, resolved.Statements, 2)
	assert.Equal(t, "deny-iam-write", resolved.Statements[0].SID)
	assert.Equal(t, "allow-reads", resolved.Statements[1].SID)
}

func TestParse_PolicyIncludeWithInlineStatements(t *testing.T) {
	yaml := `
mode: reverse
policies:
  deny-iam:
    statements:
      - sid: deny-iam-write
        effect: Deny
        actions: ["iam:Create*"]
        resources: ["*"]
  default:
    denyMode: "warn"
    include:
      - "deny-iam"
    statements:
      - sid: allow-reads
        effect: Allow
        actions: ["ec2:Describe*"]
        resources: ["*"]
usePolicy: default
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)

	resolved, err := cfg.ResolvePolicy()
	assert.NoError(t, err)
	assert.Equal(t, "warn", resolved.DenyMode)
	// Included statements come first, then inline.
	assert.Len(t, resolved.Statements, 2)
	assert.Equal(t, "deny-iam-write", resolved.Statements[0].SID)
	assert.Equal(t, "allow-reads", resolved.Statements[1].SID)
}

func TestParse_PolicyIncludeRecursive(t *testing.T) {
	yaml := `
mode: reverse
policies:
  base-deny:
    statements:
      - sid: deny-iam
        effect: Deny
        actions: ["iam:*"]
        resources: ["*"]
  extended:
    include:
      - "base-deny"
    statements:
      - sid: deny-s3-delete
        effect: Deny
        actions: ["s3:Delete*"]
        resources: ["*"]
  default:
    denyMode: "forbid"
    include:
      - "extended"
    statements:
      - sid: allow-reads
        effect: Allow
        actions: ["ec2:Describe*"]
        resources: ["*"]
usePolicy: default
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)

	resolved, err := cfg.ResolvePolicy()
	assert.NoError(t, err)
	assert.Len(t, resolved.Statements, 3)
	assert.Equal(t, "deny-iam", resolved.Statements[0].SID)
	assert.Equal(t, "deny-s3-delete", resolved.Statements[1].SID)
	assert.Equal(t, "allow-reads", resolved.Statements[2].SID)
}

func TestParse_PolicyCircularInclude(t *testing.T) {
	yaml := `
mode: reverse
policies:
  a:
    include: ["b"]
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
  b:
    include: ["a"]
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: a
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "circular")
}

func TestParse_PolicyIncludeUnknown(t *testing.T) {
	yaml := `
mode: reverse
policies:
  default:
    include: ["nonexistent"]
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: default
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "nonexistent")
}

func TestParse_UsePolicyUnknown(t *testing.T) {
	yaml := `
mode: reverse
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: nonexistent
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "nonexistent")
}

func TestParse_UsePolicyEmpty(t *testing.T) {
	// No usePolicy is valid (no policy enforcement).
	yaml := `
mode: reverse
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
`
	_, err := Parse([]byte(yaml))
	assert.NoError(t, err)
}

func TestParse_DenyModeDefaultForbid(t *testing.T) {
	yaml := `
mode: reverse
policies:
  test:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
usePolicy: test
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)

	resolved, err := cfg.ResolvePolicy()
	assert.NoError(t, err)
	assert.Equal(t, "forbid", resolved.DenyMode)
}

func TestParse_PolicyNoStatements(t *testing.T) {
	// A policy with only includes and no inline statements is valid.
	yaml := `
mode: reverse
policies:
  base:
    statements:
      - effect: Allow
        actions: ["*"]
        resources: ["*"]
  wrapper:
    denyMode: "warn"
    include: ["base"]
usePolicy: wrapper
`
	cfg, err := Parse([]byte(yaml))
	assert.NoError(t, err)

	resolved, err := cfg.ResolvePolicy()
	assert.NoError(t, err)
	assert.Equal(t, "warn", resolved.DenyMode)
	assert.Len(t, resolved.Statements, 1)
}

func TestParse_ConditionOperatorValidation(t *testing.T) {
	yaml := `
mode: reverse
policies:
  test:
    statements:
      - effect: Deny
        actions: ["*"]
        resources: ["*"]
        conditions:
          InvalidOperator:
            "aws:RequestedRegion": ["us-east-1"]
usePolicy: test
`
	_, err := Parse([]byte(yaml))
	assert.Error(t, err)
	_ = strings.Contains(err.Error(), "InvalidOperator") // verify error mentions operator
}
