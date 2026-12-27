package upstream

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"os/exec"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const (
	failingAfter = 3
	failingFor   = time.Minute
	maxOutages   = 256
	reportRetry  = 5 * time.Minute
)

const (
	rpcConnClosing = -32004
	rpcRejected    = -32005
)

var errCommandNotFound = errors.New("command not found")

func answered(err error) (int64, bool) {
	rpc, ok := errors.AsType[*jsonrpc.Error](err)
	if !ok || rpc.Code == rpcRejected || rpc.Code == rpcConnClosing {
		return 0, false
	}
	return rpc.Code, true
}

type fault struct{ class atomic.Pointer[string] }

func (f *fault) set(class string) { f.class.Store(&class) }

func (f *fault) reset() { f.class.Store(nil) }

func (f *fault) observe(r *http.Request, resp *http.Response, err error, sse bool) {
	switch {
	case err != nil:
		if r.Context().Err() == nil {
			f.set(errorClass(err))
		}
	case resp.StatusCode < 300:
	case r.Method == http.MethodPost, sse && r.Method == http.MethodGet:
		f.set(fmt.Sprintf("HTTP status %d", resp.StatusCode))
	}
}

func (f *fault) classify(err error) string {
	if code, ok := answered(err); ok {
		return fmt.Sprintf("JSON-RPC code %d", code)
	}
	if c := f.class.Load(); c != nil {
		return *c
	}
	return errorClass(err)
}

func errorClass(err error) string {
	if _, ok := errors.AsType[*net.DNSError](err); ok {
		return "DNS lookup failed"
	}
	if _, ok := errors.AsType[*tls.CertificateVerificationError](err); ok {
		return "TLS certificate rejected"
	}
	if ne, ok := errors.AsType[net.Error](err); errors.Is(err, context.DeadlineExceeded) || ok && ne.Timeout() {
		return "timeout"
	}
	switch {
	case errors.Is(err, errCommandNotFound):
		return "command not found"
	case errors.Is(err, syscall.ECONNREFUSED):
		return "connection refused"
	case errors.Is(err, syscall.ECONNRESET):
		return "connection reset"
	case errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF), errors.Is(err, mcp.ErrConnectionClosed):
		return "connection closed"
	}
	_, path := errors.AsType[*fs.PathError](err)
	_, start := errors.AsType[*exec.Error](err)
	if path || start {
		return "command could not be started"
	}
	return "other"
}

type outageKey struct {
	name, target string
	listing      bool
}

type outage struct {
	since, last, tried time.Time
	fails              int
	sending, reported  bool
}

func (o *outage) claimed(now time.Time) bool {
	return o != nil && (o.sending || o.reported || !o.tried.IsZero() && now.Sub(o.tried) < reportRetry)
}

type health struct {
	mu sync.Mutex
	m  map[outageKey]*outage
}

func (e *entry) outageKey(listing bool) outageKey {
	target := e.def.URL
	if e.def.Kind() == KindStdio {
		target = e.def.Command
	}
	return outageKey{e.k.name, target, listing}
}

func (e *entry) retired() bool {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.dead
}

func (e *entry) failed(what, class string, listing bool) {
	slog.Warn(what, "session_id", e.k.session, "upstream", e.k.name, "error", class)
	h, k, now := &e.p.health, e.outageKey(listing), e.p.o.Now()
	h.mu.Lock()
	o := h.m[k]
	if o == nil {
		h.makeRoomLocked()
		o = &outage{since: now}
		h.m[k] = o
	}
	o.fails++
	o.last = now
	other := h.m[e.outageKey(!listing)]
	report := e.p.o.OnFailing != nil && !o.claimed(now) && !other.claimed(now) && o.fails >= failingAfter && now.Sub(o.since) >= failingFor
	if report {
		o.sending, o.tried = true, now
	}
	h.mu.Unlock()
	if !report {
		return
	}
	e.p.o.OnFailing(e.k.name, class, func(delivered bool) {
		h.mu.Lock()
		defer h.mu.Unlock()
		o.sending, o.reported = false, delivered
	})
}

func (h *health) makeRoomLocked() {
	if h.m == nil {
		h.m = map[outageKey]*outage{}
	}
	if len(h.m) < maxOutages {
		return
	}
	var oldest outageKey
	var last time.Time
	for k, o := range h.m {
		if last.IsZero() || o.last.Before(last) {
			oldest, last = k, o.last
		}
	}
	delete(h.m, oldest)
}

func (e *entry) worked(listing bool) {
	h := &e.p.health
	h.mu.Lock()
	defer h.mu.Unlock()
	delete(h.m, e.outageKey(false))
	if listing {
		delete(h.m, e.outageKey(true))
	}
}
