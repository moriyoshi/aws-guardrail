# aws-guardrail

A policy-enforcing proxy for AWS API requests. It intercepts AWS traffic, evaluates IAM-style Allow/Deny/RequireApproval policies, and optionally requires human approval before forwarding sensitive operations.

## Features

- **Policy-based access control** -- IAM-style statements with Allow, Deny, and RequireApproval effects
- **Condition operators** -- StringEquals, StringLike, ArnLike, and more, with keys like `aws:RequestedRegion` and `aws:SourceIP`
- **Approval workflows** -- Interactive terminal prompts or webhook-based approval for sensitive actions
- **Two proxy modes** -- Reverse proxy and forward proxy (with MITM TLS interception)
- **Credential handling** -- Passthrough original credentials or re-sign requests with the proxy's own credentials
- **Audit logging** -- JSONL-formatted logs to stderr, stdout, or a file
- **Broad AWS protocol support** -- Query, EC2, JSON 1.0/1.1, REST-JSON, REST-XML

## How it works

```
Client --> aws-guardrail --> AWS
             |
             +-- Parse request (service, action, region)
             +-- Evaluate policy (deny-override semantics)
             +-- Approval gate (if RequireApproval)
             +-- Credential handling (passthrough / inject)
             +-- Audit log
```

The proxy parses each request's SigV4 Authorization header and body to determine the AWS service and action, then evaluates configured policies using deny-override semantics:

1. Any matching **Deny** statement -> denied immediately
2. Any matching **RequireApproval** statement -> routed to approval
3. Any matching **Allow** statement -> forwarded
4. No match -> implicitly denied

## Prerequisites

- Go 1.24+
- Git (with submodules, for code generation)

## Building

```bash
git submodule update --init
make build
```

This generates the AWS service database from Smithy model files and compiles the binary.

## Configuration

Copy the example config and edit it:

```bash
cp config.example.yaml config.yaml
```

Example configuration:

```yaml
listen:
  address: "127.0.0.1:8080"
mode: "reverse"  # "forward" or "reverse"

tls:  # required for forward mode (MITM interception)
  mode: manual              # "manual", "mkcert", or "mkcert-setup"
  caCertFile: "./ca.pem"
  caKeyFile: "./ca-key.pem"
  autoGenerate: false

credentials:
  mode: "inject"  # "inject" (required for reverse mode) or "passthrough" (forward mode only)

policies:
  deny-iam-write:
    statements:
      - sid: "deny-iam-write"
        effect: "Deny"
        actions: ["iam:Create*", "iam:Delete*", "iam:Put*"]
        resources: ["*"]
  region-restrict:
    statements:
      - sid: "region-restrict"
        effect: "Deny"
        actions: ["*"]
        resources: ["*"]
        conditions:
          StringNotEquals:
            "aws:RequestedRegion": ["ap-northeast-1"]
  allow-reads:
    statements:
      - sid: "allow-reads"
        effect: "Allow"
        actions: ["ec2:Describe*", "s3:Get*", "s3:List*"]
        resources: ["*"]
      - sid: "approve-terminate"
        effect: "RequireApproval"
        actions: ["ec2:TerminateInstances", "ec2:StopInstances"]
        resources: ["*"]
  default:
    denyMode: "forbid"  # "forbid" (default) or "warn"
    include:
      - "deny-iam-write"
      - "region-restrict"
      - "allow-reads"

usePolicy: "default"

approval:
  enabled: true
  method: "terminal"  # or "webhook"
  timeout: "30s"

audit:
  enabled: true
  output: "stderr"  # "stdout", "stderr", or a file path
```

### Proxy modes

| Mode | Description |
|------|-------------|
| `reverse` | Clients send requests to the proxy, which rewrites and forwards them to AWS endpoints. |
| `forward` | Forward proxy with MITM TLS interception. Intercepts HTTPS CONNECT tunnels using on-the-fly certificate generation to inspect and enforce policies. Requires a CA cert/key. Configure your AWS CLI/SDK to use `HTTP_PROXY` and trust the CA certificate. |

### TLS modes

The forward proxy supports three TLS certificate modes:

| Mode | Description | When to use |
|------|-------------|-------------|
| `manual` (default) | User-supplied CA cert/key, or auto-generated. Clients must manually trust the CA. No mkcert dependency. | Existing setups with custom CAs, or environments without mkcert |
| `mkcert` | Loads CA from mkcert's CAROOT directory. User must have pre-run `mkcert -install`. Simplest setup for users with mkcert already installed. | Development machines with mkcert already set up |
| `mkcert-setup` | Auto-generates CA and automatically installs it into system trust via `mkcert -install`. Best first-time setup experience. | First-time setup on clean machines, or CI/CD automation |

#### Manual mode

```yaml
tls:
  mode: manual
  caCertFile: ca.pem
  caKeyFile: ca-key.pem
  autoGenerate: true  # or provide pre-existing cert/key files
```

Clients connect with:
```bash
curl --proxy http://localhost:8080 --cacert ca.pem https://api.example.com
```

#### mkcert mode

Requires mkcert to be installed with `mkcert -install` already run. Configuration is minimal:

```yaml
tls:
  mode: mkcert
```

Clients connect without additional CA setup:
```bash
curl --proxy http://localhost:8080 https://api.example.com
# CA is already in system trust store
```

#### mkcert-setup mode

Auto-configures everything. Useful for first-time setup or CI/CD:

```yaml
tls:
  mode: mkcert-setup
  caCertFile: proxy-ca.pem
  caKeyFile: proxy-ca-key.pem
```

The proxy will:
1. Auto-generate a CA if needed
2. Run `mkcert -install` to add it to system trust
3. Save the CA to the specified cert/key files for future reference

### Credential modes

| Mode | Description |
|------|-------------|
| `passthrough` | Forwards the client's original AWS credentials as-is. Only compatible with `forward` mode. |
| `inject` | Strips the client's credentials and re-signs requests using the proxy's own AWS credentials. Required for `reverse` mode. |

### Policy configuration

Policies are defined as a named map under `policies`, and the active policy is selected by `usePolicy`:

```yaml
policies:
  base-rules:
    statements:
      - sid: "deny-dangerous"
        effect: "Deny"
        actions: ["iam:Delete*"]
        resources: ["*"]
  my-policy:
    denyMode: "forbid"
    include:
      - "base-rules"
    statements:
      - sid: "allow-ec2"
        effect: "Allow"
        actions: ["ec2:*"]
        resources: ["*"]

usePolicy: "my-policy"
```

Each named policy (`PolicyDef`) supports:

| Field | Description |
|-------|-------------|
| `denyMode` | `"forbid"` (default) or `"warn"`. Only effective on the active policy (the one selected by `usePolicy`); ignored when included by another policy. |
| `include` | List of other policy names to compose into this policy. Recursive, with cycle detection. |
| `statements` | Inline policy statements (see below). |

All statements from `include` references and inline `statements` are flattened together and evaluated with **deny-override semantics** (same as AWS IAM): any Deny wins regardless of order.

#### Deny modes

- **`forbid`** (default): Requests matching Deny statements or implicit denies return HTTP 403 (Forbidden) with an appropriate error message.
- **`warn`**: Requests matching Deny statements are logged as warnings and allowed through. This is useful during testing and rollout phases to ensure policies don't block legitimate traffic before enforcing them.

### Policy statements

Each policy statement has the following fields:

| Field | Description |
|-------|-------------|
| `sid` | Statement ID. An arbitrary identifier for audit/logging purposes. |
| `effect` | `Allow`, `Deny`, or `RequireApproval`. |
| `actions` | List of `service:Action` patterns. Supports `*` and `?` wildcards. Case-insensitive. |
| `resources` | List of resource patterns (see below). |
| `conditions` | Optional condition block (see below). |

#### `resources`

The `resources` field takes a list of strings that are matched against the resources associated with the request. Each string supports glob-style wildcards (`*` and `?`). Matching is **case-sensitive**.

> **Note:** Resource extraction from requests is not yet implemented. Currently, requests always carry an empty resource list. When resources are empty, a statement matches **only if** its resource list contains the literal `"*"`. Any other resource pattern (e.g., an ARN pattern) will not match.
>
> In practice, you should set `resources: ["*"]` on all statements for now. More specific resource patterns like `"arn:aws:s3:::my-bucket/*"` will take effect once resource extraction is implemented.

#### `conditions`

Conditions add further constraints beyond action and resource matching. The structure mirrors IAM policy conditions:

```yaml
conditions:
  OperatorName:
    "conditionKey": ["value1", "value2"]
```

Supported operators:

| Operator | Description |
|----------|-------------|
| `StringEquals` / `StringNotEquals` | Exact string match (case-sensitive) |
| `StringEqualsIgnoreCase` / `StringNotEqualsIgnoreCase` | Exact string match (case-insensitive) |
| `StringLike` / `StringNotLike` | Glob pattern match (`*`, `?`) |
| `ArnEquals` / `ArnNotEquals` | Exact ARN match |
| `ArnLike` / `ArnNotLike` | ARN match with wildcards |

Available condition keys:

| Key | Value |
|-----|-------|
| `aws:RequestedRegion` | The AWS region extracted from the request |
| `aws:SourceIP` | The client's IP address |
| `aws:CurrentTime` | Current time in RFC 3339 format |
| `aws:EpochTime` | Current time as a Unix timestamp |
| `aws:AccessKeyID` | The access key ID from the SigV4 Authorization header |

## Running

```bash
./aws-guardrail --config config.yaml
```

### Reverse proxy example

```bash
# Start the proxy
./aws-guardrail --config config.yaml

# Point the AWS CLI at the proxy
aws --endpoint-url http://127.0.0.1:8080 ec2 describe-instances
```

### Forward proxy example

```bash
# config.yaml: mode: "forward" with tls.autoGenerate: true
./aws-guardrail --config config.yaml

# Trust the CA and use HTTPS_PROXY
AWS_CA_BUNDLE=./ca.pem HTTPS_PROXY=http://127.0.0.1:8080 aws ec2 describe-instances
```

## TLS Certificate Setup Details

### Implementation

The mkcert integration provides helper functions in `internal/tlsca/`:

- **`CAROOTDir()`**: Returns mkcert's root CA directory (shells out to `mkcert -CAROOT`)
- **`LoadFromCAROOT(dir)`**: Loads rootCA.pem and rootCA-key.pem from a directory
- **`SaveAsCAROOT(ca, dir)`**: Saves CA files in mkcert naming convention
- **`InstallCA(ca, certPath, keyPath)`**: Auto-generates CA, runs `mkcert -install`, and optionally saves files

The `setupCA()` function in `cmd/aws-guardrail/main.go` routes CA initialization based on the configured TLS mode.

### Configuration validation

Valid TLS modes in forward proxy mode: `manual`, `mkcert`, `mkcert-setup`

For `manual` and `mkcert-setup` modes, you must provide either:
- CA cert/key file paths, or
- `autoGenerate: true`

The `mkcert` mode validates mkcert availability at runtime.

### Backward compatibility

- Default `tls.mode` is empty string, treated as `manual` (preserves existing behavior)
- Existing configurations without a `mode` field continue to work unchanged
- All CA loading/generation logic is preserved

### Error handling

**mkcert not found:**
```
Failed to setup CA: mkcert -CAROOT: exec: "mkcert": executable file not found in $PATH
```
Solution: Install mkcert or switch to manual mode.

**CA directory not accessible:**
```
Failed to setup CA: mkcert -CAROOT: exit status 1
```
Solution: Verify mkcert is properly installed.

**File write errors:**
```
Failed to setup CA: failed to copy cert file: permission denied
```
Solution: Verify write permissions to `caCertFile`/`caKeyFile` directories.

## Testing

```bash
make test
```

### TLS/mkcert tests

Unit tests for mkcert integration are in `internal/tlsca/mkcert_test.go`:

- **TestCAROOTDir**: Verifies `mkcert -CAROOT` command
- **TestLoadFromCAROOT**: Tests loading CA from directory with mkcert naming
- **TestSaveAsCAROOT**: Verifies correct file naming (rootCA.pem / rootCA-key.pem)
- **TestInstallCAFiles**: Tests file I/O and copying

Tests use temporary directories for isolation and skip mkcert-specific operations if mkcert is unavailable.

To skip mkcert tests:
```bash
SKIP_MKCERT_TESTS=1 go test ./internal/tlsca -v
```

## License

This project is licensed under the [Apache License 2.0](LICENSE).

## Project structure

```
cmd/
  aws-guardrail/       Main entry point
  gen-servicedb/       Code generator for AWS service database
internal/
  approval/            Terminal and webhook approval handlers
  audit/               JSONL audit logger
  awsparse/            AWS request parsing and service database
  config/              YAML configuration loading and validation
  credential/          Passthrough and injection credential handlers
  policy/              Policy evaluation engine
  proxy/               Reverse and forward (MITM) proxy handlers
  server/              HTTP server with graceful shutdown
  tlsca/               TLS certificate authority and per-host cert generation
pkg/
  wildcard/            Glob-style pattern matching
vendor/
  api-models-aws/      AWS Smithy model files (git submodule)
```
