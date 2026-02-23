package proxy

import (
	"net/http"
)

// ForwardProxy handles HTTP forward proxy requests with MITM TLS interception
// for CONNECT tunnels. All AWS endpoints require TLS, so MITM is always used
// to inspect and enforce policies on HTTPS traffic.
type ForwardProxy struct {
	handler *Handler
	mitm    *MITMProxy
}

func NewForwardProxy(handler *Handler, mitm *MITMProxy) *ForwardProxy {
	return &ForwardProxy{handler: handler, mitm: mitm}
}

func (fp *ForwardProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		fp.mitm.HandleConnect(w, r)
		return
	}

	// Plain HTTP forward proxy — the request URL is absolute.
	if r.URL.Host != "" {
		fp.handler.ServeHTTP(w, r)
		return
	}

	// Not a proxy request.
	http.Error(w, "not a proxy request", http.StatusBadRequest)
}
