package credential

import "net/http"

// Passthrough forwards the original Authorization header as-is.
type Passthrough struct{}

func NewPassthrough() *Passthrough {
	return &Passthrough{}
}

func (p *Passthrough) Handle(r *http.Request, body []byte, service, region string) error {
	// No-op: the request already has SigV4 credentials from the client.
	return nil
}
