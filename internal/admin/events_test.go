package admin

import (
	"bufio"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

type sseEvent struct {
	ID, Kind, Data string
	Comment        string
}

type sseStream struct {
	resp *http.Response
	ch   chan sseEvent
}

func openStream(t *testing.T, url string, hdr map[string]string) *sseStream {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	req, _ := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = resp.Body.Close() })
	s := &sseStream{resp: resp, ch: make(chan sseEvent, 1024)}
	if resp.StatusCode == http.StatusOK {
		go func() {
			defer close(s.ch)
			sc := bufio.NewScanner(resp.Body)
			var cur sseEvent
			for sc.Scan() {
				line := sc.Text()
				switch {
				case line == "":
					if cur != (sseEvent{}) {
						s.ch <- cur
					}
					cur = sseEvent{}
				case strings.HasPrefix(line, ":"):
					cur.Comment = strings.TrimSpace(line[1:])
				case strings.HasPrefix(line, "id: "):
					cur.ID = line[4:]
				case strings.HasPrefix(line, "event: "):
					cur.Kind = line[7:]
				case strings.HasPrefix(line, "data: "):
					cur.Data += line[6:]
				}
			}
		}()
	}
	return s
}

func (s *sseStream) next(t *testing.T) sseEvent {
	t.Helper()
	select {
	case e, ok := <-s.ch:
		if !ok {
			t.Fatal("stream ended")
		}
		return e
	case <-time.After(3 * time.Second):
		t.Fatal("no event within 3s")
		return sseEvent{}
	}
}

func eventsServer(t *testing.T) (*httptest.Server, *approval.Manager) {
	t.Helper()
	h, _, mgr := newHandler(t)
	srv := httptest.NewServer(h)
	t.Cleanup(srv.Close)
	return srv, mgr
}

func decode(t *testing.T, e sseEvent) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(e.Data), &m); err != nil {
		t.Fatalf("data %q: %v", e.Data, err)
	}
	return m
}

func TestEventsSnapshotThenLive(t *testing.T) {
	srv, mgr := eventsServer(t)
	h0 := mgr.ReserveMeta("s0", 2, approval.Desc{Tool: "git_push"}, approval.Meta{Rule: "r", SessionLabel: "aoe:0"})

	s := openStream(t, srv.URL+"/pending/events", nil)
	if ct := s.resp.Header.Get("Content-Type"); ct != "text/event-stream" {
		t.Fatalf("content type %q", ct)
	}
	if cc := s.resp.Header.Get("Cache-Control"); cc != "no-store" {
		t.Fatalf("cache control %q", cc)
	}
	snap := s.next(t)
	d := decode(t, snap)
	pend, _ := d["pending"].([]any)
	if snap.Kind != "snapshot" || d["reset"] != false || len(pend) != 1 || pend[0].(map[string]any)["id"] != h0.ID ||
		pend[0].(map[string]any)["session_label"] != "aoe:0" {
		t.Fatalf("snapshot %+v", snap)
	}
	snapID, _ := strconv.ParseUint(snap.ID, 10, 64)

	h1 := mgr.Reserve("s1", 2, approval.Desc{Tool: "git_push"})
	pe := s.next(t)
	pd := decode(t, pe)
	if _, err := time.Parse(time.RFC3339Nano, pd["at"].(string)); err != nil || pe.Kind != "pending" || pd["id"] != h1.ID ||
		pe.ID != strconv.FormatUint(snapID+1, 10) || pd["expires_at"] == nil {
		t.Fatalf("pending event %+v", pe)
	}
	if err := mgr.DecideIDWith(h1.ID, false, "ext:ui", "no way"); err != nil {
		t.Fatal(err)
	}
	de := s.next(t)
	dd := decode(t, de)
	if de.Kind != "decided" || de.ID != strconv.FormatUint(snapID+2, 10) || dd["id"] != h1.ID || dd["outcome"] != "denied" ||
		dd["channel"] != "ext:ui" || dd["reason"] != "no way" || dd["session_id"] != "s1" || dd["at"] == nil {
		t.Fatalf("decided event %+v", de)
	}
}

func TestEventsEmptySnapshotIsEmptyList(t *testing.T) {
	srv, _ := eventsServer(t)
	s := openStream(t, srv.URL+"/pending/events", nil)
	if e := s.next(t); e.Kind != "snapshot" || e.Data != `{"reset":false,"pending":[],"actions":[]}` {
		t.Fatalf("%+v", e)
	}
}

func TestEventsResume(t *testing.T) {
	srv, mgr := eventsServer(t)
	first := openStream(t, srv.URL+"/pending/events", nil)
	snap := first.next(t)
	mgr.Reserve("a", 2, approval.Desc{Tool: "t"})
	seen := first.next(t)
	mgr.Reserve("b", 2, approval.Desc{Tool: "t"})
	missed := first.next(t)

	for name, s := range map[string]*sseStream{
		"header":                 openStream(t, srv.URL+"/pending/events", map[string]string{"Last-Event-ID": seen.ID}),
		"query":                  openStream(t, srv.URL+"/pending/events?since="+seen.ID, nil),
		"header wins over query": openStream(t, srv.URL+"/pending/events?since=1", map[string]string{"Last-Event-ID": seen.ID}),
	} {
		e := s.next(t)
		if e.Kind != "pending" || e.ID != missed.ID || e.Data != missed.Data {
			t.Errorf("%s: first event after resume = %+v, want %+v", name, e, missed)
		}
	}
	_ = snap

	old := openStream(t, srv.URL+"/pending/events", map[string]string{"Last-Event-ID": "5"})
	e := old.next(t)
	d := decode(t, e)
	if e.Kind != "snapshot" || d["reset"] != true || len(d["pending"].([]any)) != 2 || e.ID != missed.ID {
		t.Fatalf("stale resume point: %+v", e)
	}
}

func TestEventsBadSince(t *testing.T) {
	srv, _ := eventsServer(t)
	for _, q := range []string{"?since=x", "?since=-1", "?since=99999999999999999999999"} {
		resp, err := http.Get(srv.URL + "/pending/events" + q)
		if err != nil {
			t.Fatal(err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %d", q, resp.StatusCode)
		}
	}
}

func TestEventsKeepalive(t *testing.T) {
	old := keepaliveEvery
	keepaliveEvery = 20 * time.Millisecond
	t.Cleanup(func() { keepaliveEvery = old })
	srv, _ := eventsServer(t)
	s := openStream(t, srv.URL+"/pending/events", nil)
	s.next(t)
	if e := s.next(t); e.Comment != "keepalive" || e.Kind != "" {
		t.Fatalf("%+v", e)
	}
}

func TestEventsWrongMethodAndLimit(t *testing.T) {
	srv, mgr := eventsServer(t)
	resp, err := http.Post(srv.URL+"/pending/events", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusMethodNotAllowed || resp.Header.Get("Allow") != "GET" {
		t.Fatalf("%d %q", resp.StatusCode, resp.Header.Get("Allow"))
	}
	var streams []*sseStream
	for range approval.MaxStreams {
		s := openStream(t, srv.URL+"/pending/events", nil)
		s.next(t)
		streams = append(streams, s)
	}
	over, err := http.Get(srv.URL + "/pending/events")
	if err != nil {
		t.Fatal(err)
	}
	_ = over.Body.Close()
	if over.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("%d", over.StatusCode)
	}
	_ = streams[0].resp.Body.Close()
	deadline := time.Now().Add(3 * time.Second)
	for {
		s := openStream(t, srv.URL+"/pending/events", nil)
		if s.resp.StatusCode == http.StatusOK {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("slot of a closed stream was never freed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	_ = mgr
}

// A stream outlives the server's write timeout: the handler manages its own deadlines.
func TestEventsOutliveServerWriteTimeout(t *testing.T) {
	old := keepaliveEvery
	keepaliveEvery = 50 * time.Millisecond
	t.Cleanup(func() { keepaliveEvery = old })
	h, _, _ := newHandler(t)
	srv := httptest.NewUnstartedServer(h)
	srv.Config.WriteTimeout = 150 * time.Millisecond
	srv.Start()
	t.Cleanup(srv.Close)
	s := openStream(t, srv.URL+"/pending/events", nil)
	s.next(t)
	deadline := time.Now().Add(600 * time.Millisecond)
	for time.Now().Before(deadline) {
		if e := s.next(t); e.Comment != "keepalive" {
			t.Fatalf("%+v", e)
		}
	}
}

func TestEventsCarryHumanActions(t *testing.T) {
	store, _ := openStore(t)
	mgr := approval.NewManager(time.Second, "https://g", nil)
	t.Cleanup(func() { _ = mgr.Close() })
	api := &API{Sessions: store, Approvals: mgr, ActionURL: func(id string) string { return "https://gate.example.com/act/" + id }}
	srv := httptest.NewServer(api.Handler())
	t.Cleanup(srv.Close)
	now := time.Now()
	mgr.PutAction(approval.ActionView{ID: "a00000000000", Kind: "card_missing", Summary: "the OpenPGP card is not connected", CreatedAt: now, ExpiresAt: now.Add(time.Minute)})

	s := openStream(t, srv.URL+"/pending/events", nil)
	snap := decode(t, s.next(t))
	acts, _ := snap["actions"].([]any)
	if len(acts) != 1 {
		t.Fatalf("snapshot %+v", snap)
	}
	a0 := acts[0].(map[string]any)
	if a0["id"] != "a00000000000" || a0["kind"] != "card_missing" || a0["summary"] != "the OpenPGP card is not connected" ||
		a0["url"] != "https://gate.example.com/act/a00000000000" || a0["created_at"] == nil || a0["expires_at"] == nil {
		t.Fatalf("snapshot action %+v", a0)
	}

	mgr.PutAction(approval.ActionView{ID: "a11111111111", Kind: "oauth_login", Summary: "upstream docs needs a login", CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	ae := s.next(t)
	ad := decode(t, ae)
	if ae.Kind != "action" || ad["id"] != "a11111111111" || ad["kind"] != "oauth_login" || ad["url"] != "https://gate.example.com/act/a11111111111" || ad["at"] == nil {
		t.Fatalf("action event %+v", ae)
	}
	mgr.DoneAction("a11111111111", "done")
	de := s.next(t)
	dd := decode(t, de)
	if de.Kind != "action_done" || dd["id"] != "a11111111111" || dd["kind"] != "oauth_login" || dd["outcome"] != "done" || dd["at"] == nil || len(dd) != 4 {
		t.Fatalf("action_done event %+v", de)
	}

	rec := do(api.Handler(), http.MethodGet, "/actions", "", "")
	var list []map[string]any
	if err := json.Unmarshal(rec.Body.Bytes(), &list); err != nil || rec.Code != 200 || len(list) != 1 || list[0]["id"] != "a00000000000" ||
		list[0]["url"] != "https://gate.example.com/act/a00000000000" {
		t.Fatalf("GET /actions: %d %s", rec.Code, rec.Body.String())
	}
	if rec := do(api.Handler(), http.MethodPost, "/actions", "application/json", "{}"); rec.Code != http.StatusMethodNotAllowed {
		t.Fatalf("POST /actions: %d", rec.Code)
	}
}

func TestActionsWithoutWebOriginHaveNoURL(t *testing.T) {
	h, _, mgr := newHandler(t)
	now := time.Now()
	mgr.PutAction(approval.ActionView{ID: "a00000000000", Kind: "pin_needed", Summary: "s", CreatedAt: now, ExpiresAt: now.Add(time.Minute)})
	rec := do(h, http.MethodGet, "/actions", "", "")
	if rec.Code != 200 || strings.Contains(rec.Body.String(), `"url"`) {
		t.Fatalf("%d %s", rec.Code, rec.Body.String())
	}
	empty, _, _ := newHandler(t)
	if rec := do(empty, http.MethodGet, "/actions", "", ""); rec.Code != 200 || strings.TrimSpace(rec.Body.String()) != "[]" {
		t.Fatalf("empty list: %d %q", rec.Code, rec.Body.String())
	}
}
