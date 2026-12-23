package devices

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"testing"
)

type syncLog struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (l *syncLog) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.Write(p)
}

func (l *syncLog) String() string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.b.String()
}

type failingPush struct{ err error }

func (f failingPush) Send(context.Context, PushTarget, []byte) error { return f.err }

func captureLog(t *testing.T) *syncLog {
	t.Helper()
	l := &syncLog{}
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(l, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return l
}

func TestEverySentPushIsLoggedWithoutTheEndpoint(t *testing.T) {
	h := newHarness(t)
	h.enrollWithPush(t)
	l := captureLog(t)
	if !h.svc.Push(context.Background()) {
		t.Fatal("not sent")
	}
	got := l.String()
	if !strings.Contains(got, `msg="device push sent" device=phone`) || strings.Contains(got, "push.example.com") {
		t.Fatalf("log %q", got)
	}
}

func TestAFailedPushIsLoggedWithoutTheEndpoint(t *testing.T) {
	fail := failingPush{err: &url.Error{Op: "Post", URL: "https://push.example.com/secret-topic", Err: errors.New("connection refused")}}
	h := newHarnessWith(t, func(o *Options) { o.Push = fail })
	h.enrollWithPush(t)
	l := captureLog(t)
	if h.svc.Push(context.Background()) {
		t.Fatal("sent")
	}
	got := l.String()
	if !strings.Contains(got, "connection refused") || strings.Contains(got, "secret-topic") || strings.Contains(got, "push.example.com") {
		t.Fatalf("log %q", got)
	}
}

func (h *harness) enrollWithPush(t *testing.T) {
	t.Helper()
	e, err := h.svc.CreateEnrollment("phone")
	if err != nil {
		t.Fatal(err)
	}
	k := newKey(t)
	_, target := newUA(t)
	push := &PushRequest{Endpoint: target.Endpoint, P256DH: base64.RawURLEncoding.EncodeToString(target.P256DH), Auth: base64.RawURLEncoding.EncodeToString(target.Auth)}
	res := h.send("phone", k, nil, http.MethodPost, "/device/v1/enroll", mustJSON(t, EnrollRequest{Name: "phone", Token: e.Token, PublicKey: spki(t, k), Push: push}))
	if res.status != http.StatusOK {
		t.Fatalf("%d %s", res.status, res.body)
	}
}
