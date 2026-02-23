package approval

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"

	"github.com/moriyoshi/aws-guardrail/internal/awsparse"
)

// WebhookApprover sends an approval request to a webhook URL and waits for a callback.
type WebhookApprover struct {
	URL    string
	client *http.Client
}

func NewWebhookApprover(url string) *WebhookApprover {
	return &WebhookApprover{
		URL:    url,
		client: &http.Client{},
	}
}

type webhookRequest struct {
	Service string `json:"service"`
	Action  string `json:"action"`
	Region  string `json:"region"`
	Method  string `json:"method"`
	Path    string `json:"path"`
}

type webhookResponse struct {
	Approved bool `json:"approved"`
}

func (a *WebhookApprover) Approve(ctx context.Context, req *awsparse.AWSRequest) (bool, error) {
	payload := webhookRequest{
		Service: req.Service,
		Action:  req.Service + ":" + req.Action,
		Region:  req.Region,
		Method:  req.Method,
		Path:    req.Path,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return false, fmt.Errorf("marshaling webhook request: %w", err)
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, a.URL, bytes.NewReader(body))
	if err != nil {
		return false, fmt.Errorf("creating webhook request: %w", err)
	}
	httpReq.Header.Set("Content-Type", "application/json")

	resp, err := a.client.Do(httpReq)
	if err != nil {
		return false, fmt.Errorf("sending webhook request: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("webhook returned status %d", resp.StatusCode)
	}

	var result webhookResponse
	if err := json.NewDecoder(resp.Body).Decode(&result); err != nil {
		return false, fmt.Errorf("decoding webhook response: %w", err)
	}

	return result.Approved, nil
}
