package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/moriyoshi/aws-guardrail/internal/approval"
	"github.com/moriyoshi/aws-guardrail/internal/audit"
	"github.com/moriyoshi/aws-guardrail/internal/authn"
	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
	"github.com/moriyoshi/aws-guardrail/internal/config"
	"github.com/moriyoshi/aws-guardrail/internal/credential"
	"github.com/moriyoshi/aws-guardrail/internal/policy"
)

func testHandler(t *testing.T, stmts []config.Statement, upstream http.Handler) *Handler {
	t.Helper()
	return testHandlerWithDenyMode(t, stmts, upstream, "forbid")
}

func testHandlerWithDenyMode(t *testing.T, stmts []config.Statement, upstream http.Handler, denyMode string) *Handler {
	t.Helper()

	auditLogger := &audit.Logger{}
	// Use a no-op logger for tests (audit logging is tested separately).
	al, err := audit.NewLogger(true, "stderr")
	if err != nil {
		t.Fatal(err)
	}
	auditLogger = al

	engine := policy.NewEngine(stmts)

	var transport http.RoundTripper
	if upstream != nil {
		srv := httptest.NewServer(upstream)
		t.Cleanup(srv.Close)
		transport = &testTransport{baseURL: srv.URL}
	} else {
		transport = &testTransport{}
	}

	h := NewHandler(HandlerConfig{
		Engine:          engine,
		AuditLogger:     auditLogger,
		Transport:       transport,
		ApprovalEnabled: false,
		ApprovalTimeout: 5 * time.Second,
		DenyMode:        denyMode,
	})
	return h
}

// testTransport rewrites the request to point at a local test server.
type testTransport struct {
	baseURL string
}

func (t *testTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	if t.baseURL != "" {
		r.URL.Scheme = "http"
		r.URL.Host = strings.TrimPrefix(t.baseURL, "http://")
		r.Host = r.URL.Host
		r.RequestURI = ""
	}
	return http.DefaultTransport.RoundTrip(r)
}

func TestHandler_AllowEC2Describe(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-reads",
		Effect:    config.EffectAllow,
		Actions:   []string{"ec2:Describe*"},
		Resources: []string{"*"},
	}}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "<DescribeInstancesResponse/>")
	})

	h := testHandler(t, stmts, upstream)

	body := "Action=DescribeInstances&Version=2016-11-15"
	req := httptest.NewRequest("POST", "http://ec2.us-east-1.amazonaws.com/", strings.NewReader(body))
	req.Host = "ec2.us-east-1.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", rr.Code, rr.Body.String())
	}
}

func TestHandler_DenyIAMWrite(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-iam-write",
		Effect:    config.EffectDeny,
		Actions:   []string{"iam:Create*"},
		Resources: []string{"*"},
	}}

	h := testHandler(t, stmts, nil)

	body := "Action=CreateUser&Version=2010-05-08&UserName=test"
	req := httptest.NewRequest("POST", "http://iam.amazonaws.com/", strings.NewReader(body))
	req.Host = "iam.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rr.Code)
	}

	respBody := rr.Body.String()
	if !strings.Contains(respBody, "denied") && !strings.Contains(respBody, "AccessDenied") {
		t.Errorf("expected denial message, got: %s", respBody)
	}
}

func TestHandler_DenyDynamoDB(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-dynamo-delete",
		Effect:    config.EffectDeny,
		Actions:   []string{"dynamodb:DeleteTable"},
		Resources: []string{"*"},
	}}

	h := testHandler(t, stmts, nil)

	req := httptest.NewRequest("POST", "http://dynamodb.us-east-1.amazonaws.com/", strings.NewReader("{}"))
	req.Host = "dynamodb.us-east-1.amazonaws.com"
	req.Header.Set("X-Amz-Target", "DynamoDB_20120810.DeleteTable")
	req.Header.Set("Content-Type", "application/x-amz-json-1.0")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rr.Code)
	}
}

func TestHandler_AllowLambdaInvoke(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-lambda",
		Effect:    config.EffectAllow,
		Actions:   []string{"lambda:Invoke"},
		Resources: []string{"*"},
	}}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, `{"StatusCode":200}`)
	})

	h := testHandler(t, stmts, upstream)

	req := httptest.NewRequest("POST", "http://lambda.us-east-1.amazonaws.com/2015-03-31/functions/my-func/invocations", strings.NewReader(`{"key":"value"}`))
	req.Host = "lambda.us-east-1.amazonaws.com"
	req.Header.Set("Content-Type", "application/json")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", rr.Code, rr.Body.String())
	}
}

func TestHandler_ImplicitDeny(t *testing.T) {
	// Empty statements = no matches = implicit deny.
	h := testHandler(t, nil, nil)

	body := "Action=DescribeInstances&Version=2016-11-15"
	req := httptest.NewRequest("POST", "http://ec2.us-east-1.amazonaws.com/", strings.NewReader(body))
	req.Host = "ec2.us-east-1.amazonaws.com"

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 (implicit deny)", rr.Code)
	}
}

func TestHandler_ReverseProxyWithSigV4(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-ec2-describe",
		Effect:    config.EffectAllow,
		Actions:   []string{"ec2:Describe*"},
		Resources: []string{"*"},
	}}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "ok")
	})

	h := testHandler(t, stmts, upstream)

	body := "Action=DescribeInstances&Version=2016-11-15"
	req := httptest.NewRequest("POST", "http://localhost:8080/", strings.NewReader(body))
	req.Host = "localhost:8080"
	req.Header.Set("Authorization", "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20260101/us-east-1/ec2/aws4_request, SignedHeaders=host;x-amz-date, Signature=abc123")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", rr.Code, rr.Body.String())
	}
}

func TestHandler_S3GetObject(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-s3-get",
		Effect:    config.EffectAllow,
		Actions:   []string{"s3:GetObject"},
		Resources: []string{"*"},
	}}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "file-contents")
	})

	h := testHandler(t, stmts, upstream)

	req := httptest.NewRequest("GET", "http://s3.us-east-1.amazonaws.com/mybucket/mykey?x-id=GetObject", nil)
	req.Host = "s3.us-east-1.amazonaws.com"

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", rr.Code, rr.Body.String())
	}
}

func TestHandler_S3GetObjectAcl(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-acl",
		Effect:    config.EffectDeny,
		Actions:   []string{"s3:GetObjectAcl"},
		Resources: []string{"*"},
	}}

	h := testHandler(t, stmts, nil)

	req := httptest.NewRequest("GET", "http://s3.us-east-1.amazonaws.com/mybucket/mykey?acl", nil)
	req.Host = "s3.us-east-1.amazonaws.com"

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403", rr.Code)
	}
}

// --- Approval workflow tests ---

// mockApprover implements approval.Approver for testing.
type mockApprover struct {
	approved bool
	err      error
}

func (m *mockApprover) Approve(ctx context.Context, req *awsparse.AWSRequest) (bool, error) {
	return m.approved, m.err
}

// Compile-time check that mockApprover satisfies the interface.
var _ approval.Approver = (*mockApprover)(nil)

func testHandlerWithApproval(t *testing.T, stmts []config.Statement, upstream http.Handler, approver approval.Approver) *Handler {
	t.Helper()

	al, err := audit.NewLogger(true, "stderr")
	if err != nil {
		t.Fatal(err)
	}

	engine := policy.NewEngine(stmts)

	var transport http.RoundTripper
	if upstream != nil {
		srv := httptest.NewServer(upstream)
		t.Cleanup(srv.Close)
		transport = &testTransport{baseURL: srv.URL}
	} else {
		transport = &testTransport{}
	}

	h := NewHandler(HandlerConfig{
		Engine:          engine,
		AuditLogger:     al,
		Transport:       transport,
		ApprovalEnabled: true,
		ApprovalTimeout: 5 * time.Second,
		Approver:        approver,
	})
	return h
}

// requireApprovalStatements returns statements with a RequireApproval effect for ec2:DescribeInstances.
func requireApprovalStatements() []config.Statement {
	return []config.Statement{{
		SID:       "require-approval",
		Effect:    config.EffectRequireApproval,
		Actions:   []string{"ec2:Describe*"},
		Resources: []string{"*"},
	}}
}

// ec2DescribeRequest creates a standard EC2 DescribeInstances request for testing.
func ec2DescribeRequest() *http.Request {
	body := "Action=DescribeInstances&Version=2016-11-15"
	req := httptest.NewRequest("POST", "http://ec2.us-east-1.amazonaws.com/", strings.NewReader(body))
	req.Host = "ec2.us-east-1.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	return req
}

func TestHandler_ApprovalEnabled_Approved(t *testing.T) {
	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "<DescribeInstancesResponse/>")
	})

	approver := &mockApprover{approved: true}
	h := testHandlerWithApproval(t, requireApprovalStatements(), upstream, approver)

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, ec2DescribeRequest())

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", rr.Code, rr.Body.String())
	}
}

func TestHandler_ApprovalEnabled_Denied(t *testing.T) {
	approver := &mockApprover{approved: false}
	h := testHandlerWithApproval(t, requireApprovalStatements(), nil, approver)

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, ec2DescribeRequest())

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403; body: %s", rr.Code, rr.Body.String())
	}
}

func TestHandler_ApprovalEnabled_NoApprover(t *testing.T) {
	h := testHandlerWithApproval(t, requireApprovalStatements(), nil, nil)

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, ec2DescribeRequest())

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403; body: %s", rr.Code, rr.Body.String())
	}

	respBody := rr.Body.String()
	if !strings.Contains(respBody, "approver") && !strings.Contains(respBody, "approval") {
		t.Errorf("expected message about missing approver, got: %s", respBody)
	}
}

func TestHandler_ApprovalTimeout(t *testing.T) {
	approver := &mockApprover{approved: false, err: errors.New("approval timed out")}
	h := testHandlerWithApproval(t, requireApprovalStatements(), nil, approver)

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, ec2DescribeRequest())

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403; body: %s", rr.Code, rr.Body.String())
	}
}

// --- Error response format tests ---

func TestHandler_ErrorFormat_Query(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-all-iam",
		Effect:    config.EffectDeny,
		Actions:   []string{"iam:*"},
		Resources: []string{"*"},
	}}

	h := testHandler(t, stmts, nil)

	body := "Action=CreateUser&Version=2010-05-08&UserName=test"
	req := httptest.NewRequest("POST", "http://iam.amazonaws.com/", strings.NewReader(body))
	req.Host = "iam.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rr.Code)
	}

	ct := rr.Header().Get("Content-Type")
	if ct != "text/xml" {
		t.Errorf("Content-Type = %q, want %q", ct, "text/xml")
	}

	respBody := rr.Body.String()
	if !strings.Contains(respBody, "<ErrorResponse>") {
		t.Errorf("expected <ErrorResponse> XML, got: %s", respBody)
	}
	if !strings.Contains(respBody, "<Code>AccessDenied</Code>") {
		t.Errorf("expected <Code>AccessDenied</Code>, got: %s", respBody)
	}
}

func TestHandler_ErrorFormat_JSON(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-all-dynamo",
		Effect:    config.EffectDeny,
		Actions:   []string{"dynamodb:*"},
		Resources: []string{"*"},
	}}

	h := testHandler(t, stmts, nil)

	req := httptest.NewRequest("POST", "http://dynamodb.us-east-1.amazonaws.com/", strings.NewReader("{}"))
	req.Host = "dynamodb.us-east-1.amazonaws.com"
	req.Header.Set("X-Amz-Target", "DynamoDB_20120810.DeleteTable")
	req.Header.Set("Content-Type", "application/x-amz-json-1.0")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rr.Code)
	}

	ct := rr.Header().Get("Content-Type")
	if ct != "application/x-amz-json-1.0" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/x-amz-json-1.0")
	}

	respBody := rr.Body.String()
	if !strings.Contains(respBody, `"__type":"AccessDeniedException"`) {
		var parsed map[string]string
		if err := json.Unmarshal([]byte(respBody), &parsed); err != nil {
			t.Fatalf("failed to parse JSON body: %v; body: %s", err, respBody)
		}
		if parsed["__type"] != "AccessDeniedException" {
			t.Errorf("expected __type=AccessDeniedException, got: %s", respBody)
		}
	}
}

func TestHandler_ErrorFormat_RestXML(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-all-s3",
		Effect:    config.EffectDeny,
		Actions:   []string{"s3:*"},
		Resources: []string{"*"},
	}}

	h := testHandler(t, stmts, nil)

	req := httptest.NewRequest("GET", "http://s3.us-east-1.amazonaws.com/mybucket/mykey?x-id=GetObject", nil)
	req.Host = "s3.us-east-1.amazonaws.com"

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rr.Code)
	}

	ct := rr.Header().Get("Content-Type")
	if ct != "application/xml" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/xml")
	}

	respBody := rr.Body.String()
	if !strings.Contains(respBody, "<?xml") {
		t.Errorf("expected <?xml declaration, got: %s", respBody)
	}
	if !strings.Contains(respBody, "<Error>") {
		t.Errorf("expected <Error> element, got: %s", respBody)
	}
	if !strings.Contains(respBody, "<Code>AccessDenied</Code>") {
		t.Errorf("expected <Code>AccessDenied</Code>, got: %s", respBody)
	}
}

func TestHandler_ErrorFormat_RestJSON(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-all-lambda",
		Effect:    config.EffectDeny,
		Actions:   []string{"lambda:*"},
		Resources: []string{"*"},
	}}

	h := testHandler(t, stmts, nil)

	req := httptest.NewRequest("POST", "http://lambda.us-east-1.amazonaws.com/2015-03-31/functions/my-func/invocations", strings.NewReader(`{"key":"value"}`))
	req.Host = "lambda.us-east-1.amazonaws.com"
	req.Header.Set("Content-Type", "application/json")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Fatalf("status = %d, want 403", rr.Code)
	}

	ct := rr.Header().Get("Content-Type")
	if ct != "application/json" {
		t.Errorf("Content-Type = %q, want %q", ct, "application/json")
	}

	respBody := rr.Body.String()
	var parsed map[string]string
	if err := json.Unmarshal([]byte(respBody), &parsed); err != nil {
		t.Fatalf("failed to parse JSON body: %v; body: %s", err, respBody)
	}
	if parsed["__type"] != "AccessDeniedException" {
		t.Errorf("expected __type=AccessDeniedException, got __type=%s", parsed["__type"])
	}
}

// --- Warn mode tests ---

func TestHandler_WarnMode_DenyAllowsRequest(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-iam-write",
		Effect:    config.EffectDeny,
		Actions:   []string{"iam:Create*"},
		Resources: []string{"*"},
	}}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "<CreateUserResponse/>")
	})

	h := testHandlerWithDenyMode(t, stmts, upstream, "warn")

	body := "Action=CreateUser&Version=2010-05-08&UserName=test"
	req := httptest.NewRequest("POST", "http://iam.amazonaws.com/", strings.NewReader(body))
	req.Host = "iam.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (request allowed in warn mode); body: %s", rr.Code, rr.Body.String())
	}
}

func TestHandler_WarnMode_ImplicitDenyAllowsRequest(t *testing.T) {
	h := testHandlerWithDenyMode(t, nil, nil, "warn")

	h.transport = &testTransport{
		baseURL: "http://localhost:9999",
	}

	body := "Action=DescribeInstances&Version=2016-11-15"
	req := httptest.NewRequest("POST", "http://ec2.us-east-1.amazonaws.com/", strings.NewReader(body))
	req.Host = "ec2.us-east-1.amazonaws.com"

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code == http.StatusForbidden {
		t.Errorf("status = %d, want != 403 (request should be allowed in warn mode)", rr.Code)
	}
}

func TestHandler_WarnMode_SingleAuditEntry(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-iam-write",
		Effect:    config.EffectDeny,
		Actions:   []string{"iam:Create*"},
		Resources: []string{"*"},
	}}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "<CreateUserResponse/>")
	})

	var auditBuf bytes.Buffer
	al := audit.NewLoggerWithWriter(&auditBuf)

	engine := policy.NewEngine(stmts)
	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)

	h := NewHandler(HandlerConfig{
		Engine:      engine,
		AuditLogger: al,
		Transport:   &testTransport{baseURL: srv.URL},
		DenyMode:    "warn",
	})

	body := "Action=CreateUser&Version=2010-05-08&UserName=test"
	req := httptest.NewRequest("POST", "http://iam.amazonaws.com/", strings.NewReader(body))
	req.Host = "iam.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Fatalf("status = %d, want 200 (warn mode)", rr.Code)
	}

	lines := strings.Split(strings.TrimSpace(auditBuf.String()), "\n")
	if len(lines) != 1 {
		t.Fatalf("expected exactly 1 audit entry, got %d: %s", len(lines), auditBuf.String())
	}

	var entry audit.Entry
	if err := json.Unmarshal([]byte(lines[0]), &entry); err != nil {
		t.Fatalf("failed to parse audit entry: %v", err)
	}
	if entry.Decision != "Warn-Deny" {
		t.Errorf("audit decision = %q, want %q", entry.Decision, "Warn-Deny")
	}
	if entry.StatusCode != http.StatusOK {
		t.Errorf("audit statusCode = %d, want %d (actual upstream status)", entry.StatusCode, http.StatusOK)
	}
}

func TestHandler_ForbidMode_DenyReturnsForbidden(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "deny-iam-write",
		Effect:    config.EffectDeny,
		Actions:   []string{"iam:Create*"},
		Resources: []string{"*"},
	}}

	h := testHandlerWithDenyMode(t, stmts, nil, "forbid")

	body := "Action=CreateUser&Version=2010-05-08&UserName=test"
	req := httptest.NewRequest("POST", "http://iam.amazonaws.com/", strings.NewReader(body))
	req.Host = "iam.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 (default forbid mode)", rr.Code)
	}
}

// --- Authentication tests ---

// mockAuthenticator implements authn.Authenticator for testing.
type mockAuthenticator struct {
	result *authn.AuthResult
	err    error
}

func (m *mockAuthenticator) Authenticate(r *http.Request, body []byte) (*authn.AuthResult, error) {
	return m.result, m.err
}

func testHandlerWithAuth(t *testing.T, stmts []config.Statement, upstream http.Handler, auth authn.Authenticator) *Handler {
	t.Helper()

	al, err := audit.NewLogger(true, "stderr")
	if err != nil {
		t.Fatal(err)
	}

	engine := policy.NewEngine(stmts)

	var transport http.RoundTripper
	if upstream != nil {
		srv := httptest.NewServer(upstream)
		t.Cleanup(srv.Close)
		transport = &testTransport{baseURL: srv.URL}
	} else {
		transport = &testTransport{}
	}

	return NewHandler(HandlerConfig{
		Engine:        engine,
		AuditLogger:   al,
		Transport:     transport,
		DenyMode:      "forbid",
		Authenticator: auth,
	})
}

func TestHandler_AuthEnabled_Success(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-all",
		Effect:    config.EffectAllow,
		Actions:   []string{"ec2:*"},
		Resources: []string{"*"},
	}}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "<DescribeInstancesResponse/>")
	})

	auth := &mockAuthenticator{
		result: &authn.AuthResult{AccessKeyID: "AKIACLIENT123"},
	}
	h := testHandlerWithAuth(t, stmts, upstream, auth)

	req := ec2DescribeRequest()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", rr.Code, rr.Body.String())
	}
}

func TestHandler_AuthEnabled_Failure(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-all",
		Effect:    config.EffectAllow,
		Actions:   []string{"ec2:*"},
		Resources: []string{"*"},
	}}

	auth := &mockAuthenticator{
		err: errors.New("invalid credentials"),
	}
	h := testHandlerWithAuth(t, stmts, nil, auth)

	req := ec2DescribeRequest()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403; body: %s", rr.Code, rr.Body.String())
	}

	respBody := rr.Body.String()
	if !strings.Contains(respBody, "authentication") && !strings.Contains(respBody, "AccessDenied") {
		t.Errorf("expected authentication failure message, got: %s", respBody)
	}
}

func TestHandler_AuthDisabled_NoChange(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-all",
		Effect:    config.EffectAllow,
		Actions:   []string{"ec2:*"},
		Resources: []string{"*"},
	}}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "<DescribeInstancesResponse/>")
	})

	h := testHandlerWithAuth(t, stmts, upstream, nil)

	req := ec2DescribeRequest()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (no auth = pass through); body: %s", rr.Code, rr.Body.String())
	}
}

// --- STS routing tests ---

func TestHandler_STSRouting(t *testing.T) {
	stsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(http.StatusOK)
		io.WriteString(w, "<AssumeRoleWithWebIdentityResponse/>")
	})

	stmts := []config.Statement{{
		SID:       "allow-all",
		Effect:    config.EffectAllow,
		Actions:   []string{"*"},
		Resources: []string{"*"},
	}}

	var auditBuf bytes.Buffer
	al := audit.NewLoggerWithWriter(&auditBuf)

	h := NewHandler(HandlerConfig{
		Engine:      policy.NewEngine(stmts),
		AuditLogger: al,
		Transport:   &testTransport{},
		STSHandler:  stsHandler,
	})

	body := "Action=AssumeRoleWithWebIdentity&WebIdentityToken=eyJ..."
	req := httptest.NewRequest("POST", "http://sts.amazonaws.com/", strings.NewReader(body))
	req.Host = "sts.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200 (STS routed); body: %s", rr.Code, rr.Body.String())
	}

	respBody := rr.Body.String()
	if !strings.Contains(respBody, "AssumeRoleWithWebIdentityResponse") {
		t.Errorf("expected STS response, got: %s", respBody)
	}

	auditOutput := auditBuf.String()
	if !strings.Contains(auditOutput, `"decision":"MockSTS"`) {
		t.Errorf("expected MockSTS audit entry, got: %s", auditOutput)
	}
}

func TestHandler_STSRouting_NonSTSRequest(t *testing.T) {
	stsHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		t.Error("STS handler should not be called for non-STS requests")
	})

	stmts := []config.Statement{{
		SID:       "allow-all",
		Effect:    config.EffectAllow,
		Actions:   []string{"ec2:*"},
		Resources: []string{"*"},
	}}

	upstream := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	})

	al, err := audit.NewLogger(true, "stderr")
	if err != nil {
		t.Fatal(err)
	}

	srv := httptest.NewServer(upstream)
	t.Cleanup(srv.Close)

	h := NewHandler(HandlerConfig{
		Engine:      policy.NewEngine(stmts),
		AuditLogger: al,
		Transport:   &testTransport{baseURL: srv.URL},
		STSHandler:  stsHandler,
	})

	req := ec2DescribeRequest()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusOK {
		t.Errorf("status = %d, want 200; body: %s", rr.Code, rr.Body.String())
	}
}

func TestHandler_UpstreamCredentialsPropagated(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-all",
		Effect:    config.EffectAllow,
		Actions:   []string{"ec2:*"},
		Resources: []string{"*"},
	}}

	expectedUpstream := &credential.UpstreamCredentials{
		AccessKeyID:     "AKIAUPSTREAM123",
		SecretAccessKey: "upstreamsecret123",
		SessionToken:    "upstreamtoken123",
	}

	auth := &mockAuthenticator{
		result: &authn.AuthResult{
			AccessKeyID:         "AKIACLIENT123",
			UpstreamCredentials: expectedUpstream,
		},
	}

	al, err := audit.NewLogger(true, "stderr")
	if err != nil {
		t.Fatal(err)
	}

	ct := &capturingTransport{}

	h := NewHandler(HandlerConfig{
		Engine:        policy.NewEngine(stmts),
		AuditLogger:   al,
		Transport:     ct,
		DenyMode:      "forbid",
		Authenticator: auth,
	})

	req := ec2DescribeRequest()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if ct.capturedUpstream == nil {
		t.Fatal("expected upstream credentials in context, got nil")
	}
	if ct.capturedUpstream.AccessKeyID != "AKIAUPSTREAM123" {
		t.Errorf("upstream AccessKeyID = %q, want AKIAUPSTREAM123", ct.capturedUpstream.AccessKeyID)
	}
	if ct.capturedUpstream.SecretAccessKey != "upstreamsecret123" {
		t.Errorf("upstream SecretAccessKey = %q, want upstreamsecret123", ct.capturedUpstream.SecretAccessKey)
	}
	if ct.capturedUpstream.SessionToken != "upstreamtoken123" {
		t.Errorf("upstream SessionToken = %q, want upstreamtoken123", ct.capturedUpstream.SessionToken)
	}
}

func TestHandler_NoUpstreamCredentials_ContextEmpty(t *testing.T) {
	stmts := []config.Statement{{
		SID:       "allow-all",
		Effect:    config.EffectAllow,
		Actions:   []string{"ec2:*"},
		Resources: []string{"*"},
	}}

	auth := &mockAuthenticator{
		result: &authn.AuthResult{
			AccessKeyID: "AKIACLIENT123",
		},
	}

	al, err := audit.NewLogger(true, "stderr")
	if err != nil {
		t.Fatal(err)
	}

	ct := &capturingTransport{}

	h := NewHandler(HandlerConfig{
		Engine:        policy.NewEngine(stmts),
		AuditLogger:   al,
		Transport:     ct,
		DenyMode:      "forbid",
		Authenticator: auth,
	})

	req := ec2DescribeRequest()
	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if ct.capturedUpstream != nil {
		t.Errorf("expected no upstream credentials in context, got %+v", ct.capturedUpstream)
	}
}

// capturingTransport captures upstream credentials from the request context
// and returns a dummy response.
type capturingTransport struct {
	capturedUpstream *credential.UpstreamCredentials
}

func (ct *capturingTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	ct.capturedUpstream = credential.GetUpstreamCredentials(r.Context())
	return &http.Response{
		StatusCode: http.StatusOK,
		Header:     http.Header{"Content-Type": []string{"text/plain"}},
		Body:       io.NopCloser(strings.NewReader("ok")),
	}, nil
}

func TestHandler_STSRouting_NilHandler(t *testing.T) {
	h := testHandler(t, nil, nil)

	body := "Action=AssumeRoleWithWebIdentity&WebIdentityToken=eyJ..."
	req := httptest.NewRequest("POST", "http://sts.amazonaws.com/", strings.NewReader(body))
	req.Host = "sts.amazonaws.com"
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")

	rr := httptest.NewRecorder()
	h.ServeHTTP(rr, req)

	if rr.Code != http.StatusForbidden {
		t.Errorf("status = %d, want 403 (no STS handler, implicit deny)", rr.Code)
	}
}
