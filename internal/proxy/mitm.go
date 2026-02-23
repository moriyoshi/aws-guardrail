package proxy

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"net/http"

	"github.com/moriyoshi/aws-guardrail/internal/tlsca"
)

// MITMProxy handles CONNECT requests by performing TLS interception
// using per-host certificates signed by a local CA.
type MITMProxy struct {
	certCache *tlsca.CertCache
	handler   *Handler
}

func NewMITMProxy(ca *tlsca.CA, handler *Handler) *MITMProxy {
	return &MITMProxy{
		certCache: tlsca.NewCertCache(ca),
		handler:   handler,
	}
}

// HandleConnect hijacks the client connection, establishes a TLS server
// using a generated certificate, and serves HTTP requests from the tunneled connection.
func (m *MITMProxy) HandleConnect(w http.ResponseWriter, r *http.Request) {
	hijacker, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}

	// Send 200 Connection Established before hijacking.
	// We must write the raw response since WriteHeader + Hijack ordering is tricky.
	clientConn, buf, err := hijacker.Hijack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	defer clientConn.Close()

	// Write the CONNECT success response on the raw connection.
	fmt.Fprintf(buf, "HTTP/1.1 200 Connection Established\r\n\r\n")
	buf.Flush()

	// Extract hostname for certificate generation.
	host := r.Host
	if h, _, splitErr := net.SplitHostPort(host); splitErr == nil {
		host = h
	}

	// Create TLS server on the hijacked connection.
	tlsConfig := &tls.Config{
		GetCertificate: m.certCache.GetCertificate,
		ServerName:     host,
	}
	tlsConn := tls.Server(clientConn, tlsConfig)
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()

	// Serve HTTP requests from the TLS tunnel using a standard http.Server-style loop.
	reader := bufio.NewReader(tlsConn)
	writer := bufio.NewWriter(tlsConn)
	for {
		req, err := http.ReadRequest(reader)
		if err != nil {
			return
		}

		// Reconstruct the full URL (tunneled requests only have path).
		req.URL.Scheme = "https"
		req.URL.Host = r.Host
		req.RemoteAddr = clientConn.RemoteAddr().String()

		// Use a buffered response writer that produces proper HTTP/1.1 responses.
		rw := newBufferedResponseWriter(writer)
		m.handler.ServeHTTP(rw, req)
		rw.flush()
		writer.Flush()

		// Close the request body to free resources.
		req.Body.Close()
	}
}

// bufferedResponseWriter implements http.ResponseWriter by writing a proper
// HTTP/1.1 response to a buffered writer.
type bufferedResponseWriter struct {
	w           *bufio.Writer
	header      http.Header
	statusCode  int
	wroteHeader bool
}

func newBufferedResponseWriter(w *bufio.Writer) *bufferedResponseWriter {
	return &bufferedResponseWriter{
		w:      w,
		header: make(http.Header),
	}
}

func (rw *bufferedResponseWriter) Header() http.Header {
	return rw.header
}

func (rw *bufferedResponseWriter) WriteHeader(code int) {
	if rw.wroteHeader {
		return
	}
	rw.statusCode = code
	rw.wroteHeader = true
}

func (rw *bufferedResponseWriter) Write(b []byte) (int, error) {
	if !rw.wroteHeader {
		rw.writeHeaderBytes()
	}
	return rw.w.Write(b)
}

func (rw *bufferedResponseWriter) writeHeaderBytes() {
	rw.wroteHeader = true
	code := rw.statusCode
	if code == 0 {
		code = http.StatusOK
	}
	// Force Connection: close so the client does not rely on Content-Length
	// or Transfer-Encoding to determine response boundaries. Without this,
	// keep-alive connections hang because no framing header is set and the
	// body length is unknown at the time headers are written.
	rw.header.Set("Connection", "close")
	fmt.Fprintf(rw.w, "HTTP/1.1 %d %s\r\n", code, http.StatusText(code))
	rw.header.Write(rw.w)
	fmt.Fprintf(rw.w, "\r\n")
}

func (rw *bufferedResponseWriter) flush() {
	if !rw.wroteHeader {
		rw.writeHeaderBytes()
	}
}
