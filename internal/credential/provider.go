package credential

import "net/http"

// Handler modifies an outgoing request's credentials before it is sent to AWS.
type Handler interface {
	// Handle prepares the request's credentials. It may sign, strip, or pass through auth headers.
	// The service and region parameters come from the parsed AWS request and should be preferred
	// over parsing the Host header (which may be localhost in reverse proxy mode).
	Handle(r *http.Request, body []byte, service, region string) error
}
