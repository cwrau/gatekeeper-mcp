package hostlink

import (
	"bytes"
	"crypto/ed25519"
	"errors"
	"io"
	"net/http"
	"strconv"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
)

const maxSignedBody = 8<<20 + 64<<10

var errResponseTooLarge = errors.New("hostlink: response too large")

func signResponseHeader(w http.ResponseWriter, r *http.Request, key ed25519.PrivateKey, status int, bodyHashHex string) {
	w.Header().Set(hostauth.HeaderRespSig, hostauth.SignResponse(key, r, status, bodyHashHex))
}

type respWriter struct {
	w      http.ResponseWriter
	r      *http.Request
	key    ed25519.PrivateKey
	status int
	buf    bytes.Buffer
	over   bool
	done   bool
}

func newRespWriter(w http.ResponseWriter, r *http.Request, key ed25519.PrivateKey) *respWriter {
	return &respWriter{w: w, r: r, key: key}
}

func (rw *respWriter) Header() http.Header { return rw.w.Header() }

func (rw *respWriter) Unwrap() http.ResponseWriter { return rw.w }

func (rw *respWriter) WriteHeader(status int) {
	if rw.status == 0 && status >= 200 {
		rw.status = status
	}
}

func (rw *respWriter) Write(p []byte) (int, error) {
	if rw.status == 0 {
		rw.status = http.StatusOK
	}
	if rw.over || rw.buf.Len()+len(p) > maxSignedBody {
		rw.over = true
		return 0, errResponseTooLarge
	}
	return rw.buf.Write(p)
}

func (rw *respWriter) discard() { rw.done = true }

func (rw *respWriter) finish() {
	if rw.done {
		return
	}
	rw.done = true
	status, body := rw.status, rw.buf.Bytes()
	if status == 0 {
		status = http.StatusOK
	}
	if rw.over {
		status, body = http.StatusInternalServerError, []byte("{\"error\":\"internal error\"}\n")
		rw.Header().Set("Content-Type", "application/json")
	}
	h := rw.Header()
	if status == http.StatusNoContent || status == http.StatusNotModified {
		body = nil
	} else {
		h.Set("Content-Length", strconv.Itoa(len(body)))
	}
	signResponseHeader(rw.w, rw.r, rw.key, status, hostauth.BodyHash(body))
	rw.w.WriteHeader(status)
	if len(body) > 0 {
		_, _ = rw.w.Write(body) //nolint:gosec // replays the inner handler's buffered response verbatim for signing; it adds no content of its own
	}
}

func (rw *respWriter) stream(status int, contentType string, size int64, bodyHashHex string, body io.Reader) error {
	if rw.done {
		return errors.New("hostlink: response already sent")
	}
	rw.done = true
	h := rw.Header()
	h.Set("Content-Type", contentType)
	h.Set("Content-Length", strconv.FormatInt(size, 10))
	h.Set(hostauth.HeaderBodySHA256, bodyHashHex)
	signResponseHeader(rw.w, rw.r, rw.key, status, bodyHashHex)
	rw.w.WriteHeader(status)
	_, err := io.Copy(rw.w, body)
	return err
}
