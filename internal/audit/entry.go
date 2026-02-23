package audit

import "time"

// Entry is a single audit log entry.
type Entry struct {
	Timestamp         time.Time `json:"timestamp"`
	Service           string    `json:"service"`
	Region            string    `json:"region"`
	Action            string    `json:"action"`
	Decision          string    `json:"decision"`
	StatementID       string    `json:"statementId,omitempty"`
	StatusCode        int       `json:"statusCode,omitempty"`
	Host              string    `json:"host"`
	Method            string    `json:"method"`
	Path              string    `json:"path"`
	ClientAccessKeyID string    `json:"clientAccessKeyId,omitempty"`
	Error             string    `json:"error,omitempty"`
}
