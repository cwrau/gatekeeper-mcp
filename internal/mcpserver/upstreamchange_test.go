package mcpserver

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

func defWith(token string) session.StoredUpstream {
	d := upstream.Def{Command: "unused", Env: map[string]string{"TOKEN": token}}
	return session.StoredUpstream{Name: "fake", Definition: d.Canonical(), Hash: d.Hash()}
}

func approveAfter(t *testing.T, p *proxyEnv, sess session.Session, kept map[string]string, change func()) (int32, error) {
	t.Helper()
	errc := make(chan error, 1)
	go func() {
		_, err := p.upstreams().Call(context.Background(), sess, "fake", "echo", json.RawMessage(`{"text":"hi"}`))
		errc <- err
	}()
	id := recv(t, p.notif.approvals, "an approval request")
	change()
	p.pool.RetireExcept(sess.ID, kept)
	before := p.dials.Load()
	if err := p.mgr.DecideID(id, true, "test"); err != nil {
		t.Fatal(err)
	}
	return before, recv(t, errc, "the call result")
}

func requireRefusedUnstarted(t *testing.T, p *proxyEnv, err error, before int32) {
	t.Helper()
	if err == nil || !strings.Contains(err.Error(), "upstream changed while waiting for approval") {
		t.Fatalf("err = %v, want the changed-upstream refusal", err)
	}
	if p.dials.Load() != before || p.log.count() != 0 {
		t.Fatalf("the old definition ran: dials %d -> %d, calls = %d", before, p.dials.Load(), p.log.count())
	}
}

func TestApprovedCallRefusedWhenTheUpstreamWasReplaced(t *testing.T) {
	p := setupProxy(t, "version: 2\n")
	before, err := approveAfter(t, p, p.sessA, map[string]string{"fake": defWith("changed").Hash}, func() {
		if serr := p.store.SetUpstreams(p.sessA.ID, map[string]session.StoredUpstream{"fake": defWith("changed")}); serr != nil {
			t.Fatal(serr)
		}
	})
	requireRefusedUnstarted(t, p, err, before)
}

func TestApprovedCallRefusedWhenTheUpstreamWasRemoved(t *testing.T) {
	p := setupProxy(t, "version: 2\n")
	before, err := approveAfter(t, p, p.sessA, nil, func() {
		if serr := p.store.SetUpstreams(p.sessA.ID, nil); serr != nil {
			t.Fatal(serr)
		}
	})
	requireRefusedUnstarted(t, p, err, before)
}

func TestApprovedHostCallRefusedWhenTheCatalogChanged(t *testing.T) {
	p := setupProxy(t, "version: 2\n")
	if _, err := p.store.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	old := defWith("old")
	if _, err := p.store.SetHostUpstreams("example-host", map[string]session.StoredUpstream{"fake": old}); err != nil {
		t.Fatal(err)
	}
	hs, err := p.store.RegisterForHostWithUpstreams("example-host", "l", "", 0, []string{"fake"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []map[string]session.StoredUpstream{{"fake": defWith("changed")}, {}} {
		kept := map[string]string{}
		if u, ok := c["fake"]; ok {
			kept["fake"] = u.Hash
		}
		before, err := approveAfter(t, p, hs, kept, func() {
			if _, serr := p.store.SetHostUpstreams("example-host", c); serr != nil {
				t.Fatal(serr)
			}
		})
		requireRefusedUnstarted(t, p, err, before)
		if _, serr := p.store.SetHostUpstreams("example-host", map[string]session.StoredUpstream{"fake": old}); serr != nil {
			t.Fatal(serr)
		}
		hs, err = p.store.RegisterForHostWithUpstreams("example-host", "l", "", 0, []string{"fake"})
		if err != nil {
			t.Fatal(err)
		}
	}
}

func TestApprovedCallRefusedDistinctlyWhenTheStoreFailsAtTheRecheck(t *testing.T) {
	p := setupProxy(t, "version: 2\n")
	before, err := approveAfter(t, p, p.sessA, map[string]string{"fake": defWith("x").Hash}, func() {
		if cerr := p.store.Close(); cerr != nil {
			t.Fatal(cerr)
		}
	})
	if err == nil || !strings.Contains(err.Error(), "upstream definition unavailable") || strings.Contains(err.Error(), "changed while waiting") {
		t.Fatalf("err = %v, want the definition-unavailable refusal", err)
	}
	if p.dials.Load() != before || p.log.count() != 0 {
		t.Fatalf("the call ran: dials %d -> %d, calls = %d", before, p.dials.Load(), p.log.count())
	}
}
