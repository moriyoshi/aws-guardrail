package proxy

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"log"
	"net/http"
	"net/url"
	"time"

	"github.com/moriyoshi/aws-guardrail/internal/approval"
	"github.com/moriyoshi/aws-guardrail/internal/audit"
	"github.com/moriyoshi/aws-guardrail/internal/authn"
	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
	"github.com/moriyoshi/aws-guardrail/internal/credential"
	"github.com/moriyoshi/aws-guardrail/internal/policy"
)

// Handler is the central HTTP handler that orchestrates the proxy pipeline:
// parse → evaluate policy → approve (if needed) → forward.
//
// Credential handling (SigV4 signing) is NOT done here — it is handled by
// CredentialTransport in the transport chain, which ensures signing happens
// after any Host header rewriting (critical for reverse proxy mode).
type Handler struct {
	engine          *policy.Engine
	approver        approval.Approver
	auditLogger     *audit.Logger
	transport       http.RoundTripper
	approvalEnabled bool
	approvalTimeout time.Duration
	accountResolver awsparse.CallerAccountResolver
	denyMode        string // "forbid" (default) or "warn"
	authenticator   authn.Authenticator
	stsHandler      http.Handler
}

// HandlerConfig holds dependencies for the handler.
type HandlerConfig struct {
	Engine          *policy.Engine
	Approver        approval.Approver
	AuditLogger     *audit.Logger
	Transport       http.RoundTripper
	ApprovalEnabled bool
	ApprovalTimeout time.Duration
	AccountResolver awsparse.CallerAccountResolver
	DenyMode        string              // "forbid" (default) or "warn"
	Authenticator   authn.Authenticator // nil = no auth
	STSHandler      http.Handler        // nil = no mock STS
}

func NewHandler(cfg HandlerConfig) *Handler {
	transport := cfg.Transport
	if transport == nil {
		transport = http.DefaultTransport
	}
	denyMode := cfg.DenyMode
	if denyMode == "" {
		denyMode = "forbid" // default
	}
	return &Handler{
		engine:          cfg.Engine,
		approver:        cfg.Approver,
		auditLogger:     cfg.AuditLogger,
		transport:       transport,
		approvalEnabled: cfg.ApprovalEnabled,
		approvalTimeout: cfg.ApprovalTimeout,
		accountResolver: cfg.AccountResolver,
		denyMode:        denyMode,
		authenticator:   cfg.Authenticator,
		stsHandler:      cfg.STSHandler,
	}
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Read body for parsing.
	body, err := awsparse.ReadBody(r)
	if err != nil {
		h.sendError(w, http.StatusBadRequest, "failed to read request body", "")
		return
	}

	// Parse the AWS request.
	awsReq, err := awsparse.ParseRequest(r, body)
	if err != nil {
		h.sendError(w, http.StatusBadRequest, "failed to parse AWS request", "")
		return
	}

	// Route mock STS requests if configured.
	// Mock STS (AssumeRoleWithWebIdentity) is an unauthenticated endpoint by design
	// (clients exchange OIDC tokens for AWS credentials), so it runs before SigV4 auth.
	// We still log an audit entry so the request is visible.
	if h.stsHandler != nil && isAssumeRoleWithWebIdentity(r, awsReq, body) {
		h.auditLogger.Log(audit.Entry{
			Timestamp: time.Now(),
			Service:   awsReq.Service,
			Region:    awsReq.Region,
			Action:    awsReq.Service + ":" + awsReq.Action,
			Decision:  "MockSTS",
			Host:      awsReq.Host,
			Method:    awsReq.Method,
			Path:      awsReq.Path,
		})
		r.Body = io.NopCloser(bytes.NewReader(body))
		r.ContentLength = int64(len(body))
		h.stsHandler.ServeHTTP(w, r)
		return
	}

	// Authenticate client if configured.
	if h.authenticator != nil {
		result, authErr := h.authenticator.Authenticate(r, body)
		if authErr != nil {
			h.auditLogger.Log(audit.Entry{
				Timestamp:  time.Now(),
				Service:    awsReq.Service,
				Region:     awsReq.Region,
				Action:     awsReq.Service + ":" + awsReq.Action,
				Decision:   "AuthFailure",
				Host:       awsReq.Host,
				Method:     awsReq.Method,
				Path:       awsReq.Path,
				StatusCode: http.StatusForbidden,
				Error:      authErr.Error(),
			})
			h.sendError(w, http.StatusForbidden, "authentication failed", awsReq.Service)
			return
		}
		awsReq.AccessKeyID = result.AccessKeyID
		if result.UpstreamCredentials != nil {
			ctx := credential.WithUpstreamCredentials(r.Context(), result.UpstreamCredentials)
			r = r.WithContext(ctx)
		}
	}

	// Resolve resource ARNs (best-effort).
	if err := awsparse.ResolveResources(r.Context(), awsReq, r, body, h.accountResolver); err != nil {
		log.Printf("warning: resource resolution failed: %v", err)
	}

	// Evaluate policy.
	decision, stmt := h.engine.Evaluate(awsReq)

	stmtID := ""
	if stmt != nil {
		stmtID = stmt.SID
	}

	// auditDecision is the decision string recorded in the audit log.
	// In warn mode, denied requests are allowed through with a "Warn-" prefix.
	auditDecision := string(decision)

	switch decision {
	case policy.DecisionDeny, policy.DecisionImplicitDeny:
		if h.denyMode == "warn" {
			// Log as warning but allow the request through.
			// The audit entry is deferred to the forwarding path so it captures the real status code.
			log.Printf("WARN: request would be denied by policy (decision=%s, sid=%s, service=%s, action=%s)", decision, stmtID, awsReq.Service, awsReq.Action)
			auditDecision = "Warn-" + string(decision)
			// Fall through to allow the request
		} else {
			// Default forbid mode: return 403
			h.auditLogger.Log(audit.Entry{
				Timestamp:         time.Now(),
				Service:           awsReq.Service,
				Region:            awsReq.Region,
				Action:            awsReq.Service + ":" + awsReq.Action,
				Decision:          string(decision),
				StatementID:       stmtID,
				Host:              awsReq.Host,
				Method:            awsReq.Method,
				Path:              awsReq.Path,
				StatusCode:        http.StatusForbidden,
				ClientAccessKeyID: awsReq.AccessKeyID,
			})
			h.sendError(w, http.StatusForbidden, fmt.Sprintf("request denied by policy (decision=%s, sid=%s)", decision, stmtID), awsReq.Service)
			return
		}

	case policy.DecisionRequireApproval:
		if !h.approvalEnabled || h.approver == nil {
			h.auditLogger.Log(audit.Entry{
				Timestamp:         time.Now(),
				Service:           awsReq.Service,
				Region:            awsReq.Region,
				Action:            awsReq.Service + ":" + awsReq.Action,
				Decision:          "Deny",
				StatementID:       stmtID,
				Host:              awsReq.Host,
				Method:            awsReq.Method,
				Path:              awsReq.Path,
				StatusCode:        http.StatusForbidden,
				ClientAccessKeyID: awsReq.AccessKeyID,
				Error:             "approval required but not configured",
			})
			h.sendError(w, http.StatusForbidden, "approval required but no approver configured", awsReq.Service)
			return
		}

		ctx := r.Context()
		if h.approvalTimeout > 0 {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, h.approvalTimeout)
			defer cancel()
		}

		approved, err := h.approver.Approve(ctx, awsReq)
		if err != nil || !approved {
			errMsg := ""
			if err != nil {
				errMsg = err.Error()
			}
			h.auditLogger.Log(audit.Entry{
				Timestamp:         time.Now(),
				Service:           awsReq.Service,
				Region:            awsReq.Region,
				Action:            awsReq.Service + ":" + awsReq.Action,
				Decision:          "Deny",
				StatementID:       stmtID,
				Host:              awsReq.Host,
				Method:            awsReq.Method,
				Path:              awsReq.Path,
				StatusCode:        http.StatusForbidden,
				ClientAccessKeyID: awsReq.AccessKeyID,
				Error:             errMsg,
			})
			h.sendError(w, http.StatusForbidden, "request not approved", awsReq.Service)
			return
		}
		// Fall through to forward.

	case policy.DecisionAllow:
		// Fall through to forward.
	}

	// Restore body for forwarding (credential handling is done in the transport chain).
	r.Body = io.NopCloser(bytes.NewReader(body))
	r.ContentLength = int64(len(body))

	// Forward the request.
	resp, err := h.transport.RoundTrip(r)
	if err != nil {
		h.auditLogger.Log(audit.Entry{
			Timestamp:         time.Now(),
			Service:           awsReq.Service,
			Region:            awsReq.Region,
			Action:            awsReq.Service + ":" + awsReq.Action,
			Decision:          auditDecision,
			StatementID:       stmtID,
			Host:              awsReq.Host,
			Method:            awsReq.Method,
			Path:              awsReq.Path,
			ClientAccessKeyID: awsReq.AccessKeyID,
			Error:             err.Error(),
		})
		h.sendError(w, http.StatusBadGateway, fmt.Sprintf("upstream error: %v", err), awsReq.Service)
		return
	}
	defer resp.Body.Close()

	// Log the forward result with actual upstream status code.
	h.auditLogger.Log(audit.Entry{
		Timestamp:         time.Now(),
		Service:           awsReq.Service,
		Region:            awsReq.Region,
		Action:            awsReq.Service + ":" + awsReq.Action,
		Decision:          auditDecision,
		StatementID:       stmtID,
		Host:              awsReq.Host,
		Method:            awsReq.Method,
		Path:              awsReq.Path,
		StatusCode:        resp.StatusCode,
		ClientAccessKeyID: awsReq.AccessKeyID,
	})

	// Copy response back to client.
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	io.Copy(w, resp.Body)
}

// awsErrorCode maps an HTTP status code to appropriate AWS error codes for XML and JSON protocols.
func awsErrorCode(httpCode int) (xmlCode, jsonCode string) {
	switch {
	case httpCode == 403:
		return "AccessDenied", "AccessDeniedException"
	case httpCode == 400:
		return "BadRequest", "ValidationException"
	default:
		return "InternalFailure", "InternalServiceException"
	}
}

// sendError writes a protocol-appropriate error response.
// If service is known, the response matches the AWS protocol format.
func (h *Handler) sendError(w http.ResponseWriter, code int, msg string, service string) {
	protocol := ""
	if service != "" {
		if info, ok := awsparse.LookupService(service); ok {
			protocol = info.Protocol
		}
	}

	xmlCode, jsonCode := awsErrorCode(code)
	escapedMsg := html.EscapeString(msg)

	switch protocol {
	case "ec2", "query":
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(code)
		fmt.Fprintf(w, `<ErrorResponse><Error><Code>%s</Code><Message>%s</Message></Error><RequestId>00000000-0000-0000-0000-000000000000</RequestId></ErrorResponse>`, xmlCode, escapedMsg)
	case "rest-xml":
		w.Header().Set("Content-Type", "application/xml")
		w.WriteHeader(code)
		fmt.Fprintf(w, `<?xml version="1.0" encoding="UTF-8"?><Error><Code>%s</Code><Message>%s</Message><RequestId>00000000-0000-0000-0000-000000000000</RequestId></Error>`, xmlCode, escapedMsg)
	case "json1.0", "json1.1":
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		w.WriteHeader(code)
		body, _ := json.Marshal(map[string]string{"__type": jsonCode, "message": msg})
		w.Write(body)
	case "rest-json":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		body, _ := json.Marshal(map[string]string{"__type": jsonCode, "message": msg})
		w.Write(body)
	default:
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		fmt.Fprintf(w, `{"error":%q}`, msg)
	}
}

// isAssumeRoleWithWebIdentity detects if the request is an STS
// AssumeRoleWithWebIdentity call. This is detected from the parsed action
// or from an unsigned request with Action=AssumeRoleWithWebIdentity in
// the body or query string.
func isAssumeRoleWithWebIdentity(r *http.Request, awsReq *awsparse.AWSRequest, body []byte) bool {
	if awsReq.Action == "AssumeRoleWithWebIdentity" {
		return true
	}

	// Check query params.
	if r.URL.Query().Get("Action") == "AssumeRoleWithWebIdentity" {
		return true
	}

	// Check form body for unsigned requests (no Authorization header).
	if r.Header.Get("Authorization") == "" && r.Method == http.MethodPost && len(body) > 0 {
		vals, err := url.ParseQuery(string(body))
		if err == nil && vals.Get("Action") == "AssumeRoleWithWebIdentity" {
			return true
		}
	}

	return false
}
