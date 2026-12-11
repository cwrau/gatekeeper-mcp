package session

import (
	"database/sql"
	"errors"
	"fmt"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

func stdioDef(t *testing.T, cmd string) StoredUpstream {
	t.Helper()
	d, err := upstream.ParseDef([]byte(fmt.Sprintf(`{"command":%q,"env":{"TOKEN":"s3cret-%s"}}`, cmd, cmd)))
	if err != nil {
		t.Fatal(err)
	}
	return StoredUpstream{Definition: d.Canonical(), Hash: d.Hash()}
}

func catalog(t *testing.T, names ...string) map[string]StoredUpstream {
	t.Helper()
	out := map[string]StoredUpstream{}
	for _, n := range names {
		u := stdioDef(t, "cmd-"+n)
		u.Name = n
		out[n] = u
	}
	return out
}

func hostStore(t *testing.T, hosts ...string) *Store {
	t.Helper()
	s, _ := newStore(t)
	for _, h := range hosts {
		if _, err := s.AddHost(h); err != nil {
			t.Fatal(err)
		}
	}
	return s
}

func upstreamNames(list []StoredUpstream) []string {
	var out []string
	for _, u := range list {
		out = append(out, u.Name)
	}
	return out
}

func TestSetHostUpstreamsReplacesCatalog(t *testing.T) {
	s := hostStore(t, "example-host", "other-host")
	aff, err := s.SetHostUpstreams("example-host", catalog(t, "alpha", "beta"))
	if err != nil || len(aff) != 0 {
		t.Fatalf("set: %v %v", aff, err)
	}
	got, err := s.HostUpstreams("example-host")
	if err != nil || !slices.Equal(upstreamNames(got), []string{"alpha", "beta"}) {
		t.Fatalf("list: %v %v", got, err)
	}
	want := catalog(t, "alpha")["alpha"]
	if got[0].Hash != want.Hash || string(got[0].Definition) != string(want.Definition) {
		t.Fatalf("stored %+v want %+v", got[0], want)
	}
	if other, _ := s.HostUpstreams("other-host"); len(other) != 0 {
		t.Fatalf("other host: %v", other)
	}
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "gamma")); err != nil {
		t.Fatal(err)
	}
	got, _ = s.HostUpstreams("example-host")
	if !slices.Equal(upstreamNames(got), []string{"gamma"}) {
		t.Fatalf("replace: %v", upstreamNames(got))
	}
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "gamma")); err != nil {
		t.Fatalf("idempotent: %v", err)
	}
	if _, err := s.SetHostUpstreams("example-host", map[string]StoredUpstream{}); err != nil {
		t.Fatal(err)
	}
	if got, _ := s.HostUpstreams("example-host"); len(got) != 0 {
		t.Fatalf("clear: %v", got)
	}
}

func TestSetHostUpstreamsRejections(t *testing.T) {
	s := hostStore(t, "example-host")
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "keep")); err != nil {
		t.Fatal(err)
	}
	tooMany := map[string]StoredUpstream{}
	for i := 0; i < 65; i++ {
		n := fmt.Sprintf("u%d", i)
		u := stdioDef(t, n)
		u.Name = n
		tooMany[n] = u
	}
	badName := catalog(t, "ok")
	bad := badName["ok"]
	bad.Name = "Bad Name"
	badName["Bad Name"] = bad
	badDef := map[string]StoredUpstream{"x": {Name: "x", Definition: []byte(`{"command":""}`)}}
	garbage := map[string]StoredUpstream{"x": {Name: "x", Definition: []byte(`not json`)}}
	cases := []struct {
		name string
		host string
		defs map[string]StoredUpstream
		want error
	}{
		{"unknown host", "nope", catalog(t, "a"), ErrNoHost},
		{"bad host name", "../x", catalog(t, "a"), ErrNoHost},
		{"too many", "example-host", tooMany, nil},
		{"bad upstream name", "example-host", badName, nil},
		{"invalid definition", "example-host", badDef, nil},
		{"garbage definition", "example-host", garbage, nil},
		{"nil map", "example-host", nil, nil},
	}
	for _, c := range cases {
		_, err := s.SetHostUpstreams(c.host, c.defs)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
		if strings.Contains(err.Error(), "s3cret") {
			t.Errorf("%s: secret in error %q", c.name, err)
		}
	}
	got, _ := s.HostUpstreams("example-host")
	if !slices.Equal(upstreamNames(got), []string{"keep"}) {
		t.Fatalf("catalog changed by rejected calls: %v", upstreamNames(got))
	}
}

func TestSetHostUpstreamsRecomputesHashFromDefinition(t *testing.T) {
	s := hostStore(t, "example-host")
	u := stdioDef(t, "a")
	u.Name = "a"
	u.Hash = "forged"
	if _, err := s.SetHostUpstreams("example-host", map[string]StoredUpstream{"a": u}); err != nil {
		t.Fatal(err)
	}
	got, _ := s.HostUpstreams("example-host")
	if len(got) != 1 || got[0].Hash == "forged" || got[0].Hash != stdioDef(t, "a").Hash {
		t.Fatalf("got %+v", got)
	}
}

func TestSetHostUpstreamsKeyMismatchRejected(t *testing.T) {
	s := hostStore(t, "example-host")
	u := stdioDef(t, "a")
	u.Name = "b"
	if _, err := s.SetHostUpstreams("example-host", map[string]StoredUpstream{"a": u}); err == nil {
		t.Fatal("map key and Name mismatch accepted")
	}
}

func TestSetHostUpstreamsRefusesDisabledHost(t *testing.T) {
	s := hostStore(t, "example-host")
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "a")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DisableHost("example-host"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "a")); !errors.Is(err, ErrHostDisabled) {
		t.Fatalf("got %v", err)
	}
	got, err := s.HostUpstreams("example-host")
	if err != nil || len(got) != 0 {
		t.Fatalf("catalog of a disabled host: %v %v", got, err)
	}
}

func TestHostUpstreamsUnknownHost(t *testing.T) {
	s := hostStore(t)
	if _, err := s.HostUpstreams("nope"); !errors.Is(err, ErrNoHost) {
		t.Fatalf("got %v", err)
	}
}

func TestRegisterForHostWithUpstreams(t *testing.T) {
	s := hostStore(t, "example-host", "other-host")
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha", "beta", "gamma")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetHostUpstreams("other-host", catalog(t, "delta")); err != nil {
		t.Fatal(err)
	}
	sess, err := s.RegisterForHostWithUpstreams("example-host", "one", "strict", time.Hour, []string{"gamma", "alpha", "alpha"})
	if err != nil {
		t.Fatal(err)
	}
	if sess.Host != "example-host" || sess.Profile != "strict" || sess.ExpiresAt == nil || !slices.Equal(sess.UpstreamNames, []string{"alpha", "gamma"}) {
		t.Fatalf("session %+v", sess)
	}
	got, err := s.Upstreams(sess.ID)
	if err != nil || !slices.Equal(upstreamNames(got), []string{"alpha", "gamma"}) {
		t.Fatalf("upstreams %v %v", upstreamNames(got), err)
	}
	want := catalog(t, "alpha")["alpha"]
	if got[0].Hash != want.Hash || string(got[0].Definition) != string(want.Definition) {
		t.Fatalf("copied %+v want %+v", got[0], want)
	}
	loaded, ok := s.Get(sess.ID)
	if !ok || !slices.Equal(loaded.UpstreamNames, []string{"alpha", "gamma"}) {
		t.Fatalf("loaded %+v %v", loaded, ok)
	}
	plain, _, err := s.RegisterForHost("example-host", "plain", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	if u, _ := s.Upstreams(plain.ID); len(u) != 0 || len(plain.UpstreamNames) != 0 {
		t.Fatalf("plain session has upstreams: %v", u)
	}
	empty, err := s.RegisterForHostWithUpstreams("example-host", "empty", "", 0, nil)
	if err != nil || len(empty.UpstreamNames) != 0 {
		t.Fatalf("no names: %+v %v", empty, err)
	}
}

func TestRegisterForHostWithUpstreamsRejections(t *testing.T) {
	s := hostStore(t, "example-host", "other-host")
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetHostUpstreams("other-host", catalog(t, "delta")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddHost("fresh-host"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DisableHost("fresh-host"); err != nil {
		t.Fatal(err)
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = fmt.Sprintf("u%d", i)
	}
	cases := []struct {
		name  string
		host  string
		label string
		names []string
		want  error
	}{
		{"not in catalog", "example-host", "l", []string{"missing"}, ErrUnknownUpstream},
		{"one unknown among known", "example-host", "l", []string{"alpha", "missing"}, ErrUnknownUpstream},
		{"other host's entry", "example-host", "l", []string{"delta"}, ErrUnknownUpstream},
		{"invalid name", "example-host", "l", []string{"../etc"}, ErrUnknownUpstream},
		{"empty name", "example-host", "l", []string{""}, ErrUnknownUpstream},
		{"uppercase", "example-host", "l", []string{"Alpha"}, ErrUnknownUpstream},
		{"more than 64", "example-host", "l", many, ErrUnknownUpstream},
		{"no host", "nope", "l", []string{"alpha"}, ErrNoHost},
		{"disabled host", "fresh-host", "l", []string{"alpha"}, ErrHostDisabled},
		{"empty label", "example-host", "", []string{"alpha"}, nil},
	}
	before := len(s.List())
	for _, c := range cases {
		_, err := s.RegisterForHostWithUpstreams(c.host, c.label, "", 0, c.names)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %v, want %v", c.name, err, c.want)
		}
	}
	if _, err := s.RegisterForHostWithUpstreams("example-host", "l", "", -time.Second, []string{"alpha"}); err == nil {
		t.Error("negative expiry accepted")
	}
	if n := len(s.List()); n != before {
		t.Fatalf("rejected registrations stored %d sessions", n-before)
	}
}

func TestSetHostUpstreamsRefreshesActiveSessions(t *testing.T) {
	s := hostStore(t, "example-host", "other-host")
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha", "beta", "gamma")); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetHostUpstreams("other-host", catalog(t, "alpha")); err != nil {
		t.Fatal(err)
	}
	a, err := s.RegisterForHostWithUpstreams("example-host", "a", "", 0, []string{"alpha", "beta"})
	if err != nil {
		t.Fatal(err)
	}
	b, _ := s.RegisterForHostWithUpstreams("example-host", "b", "", 0, []string{"gamma"})
	none, _, _ := s.RegisterForHost("example-host", "none", "", 0)
	o, _ := s.RegisterForHostWithUpstreams("other-host", "o", "", 0, []string{"alpha"})
	local, _, _ := s.Register("local", "", pm, 0)
	if err := s.SetUpstreams(local.ID, catalog(t, "alpha")); err != nil {
		t.Fatal(err)
	}

	changed := catalog(t, "alpha", "beta")
	alphaNew := stdioDef(t, "different")
	alphaNew.Name = "alpha"
	changed["alpha"] = alphaNew
	aff, err := s.SetHostUpstreams("example-host", changed)
	if err != nil {
		t.Fatal(err)
	}
	if len(aff) != 2 || aff[none.ID] != nil && len(aff[none.ID]) != 0 {
		t.Fatalf("affected %v", aff)
	}
	wantA := map[string]string{"alpha": alphaNew.Hash, "beta": catalog(t, "beta")["beta"].Hash}
	if fmt.Sprint(aff[a.ID]) != fmt.Sprint(wantA) {
		t.Fatalf("a kept %v want %v", aff[a.ID], wantA)
	}
	if kept, ok := aff[b.ID]; !ok || len(kept) != 0 {
		t.Fatalf("b kept %v %v", kept, ok)
	}
	if _, ok := aff[o.ID]; ok {
		t.Fatal("other host's session affected")
	}
	if _, ok := aff[local.ID]; ok {
		t.Fatal("local session affected")
	}
	gotA, _ := s.Upstreams(a.ID)
	if len(gotA) != 2 || gotA[0].Hash != alphaNew.Hash || string(gotA[0].Definition) != string(alphaNew.Definition) {
		t.Fatalf("a upstreams %+v", gotA)
	}
	if gotB, _ := s.Upstreams(b.ID); len(gotB) != 0 {
		t.Fatalf("b upstreams %v", upstreamNames(gotB))
	}
	loadedB, _ := s.Get(b.ID)
	if !slices.Equal(loadedB.UpstreamNames, []string{"gamma"}) {
		t.Fatalf("names are the request, not the intersection: %v", loadedB.UpstreamNames)
	}
	if gotO, _ := s.Upstreams(o.ID); len(gotO) != 1 || gotO[0].Hash != catalog(t, "alpha")["alpha"].Hash {
		t.Fatalf("other host session changed: %+v", gotO)
	}
	if gotL, _ := s.Upstreams(local.ID); len(gotL) != 1 {
		t.Fatalf("local changed: %+v", gotL)
	}

	if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha", "beta", "gamma")); err != nil {
		t.Fatal(err)
	}
	gotB, _ := s.Upstreams(b.ID)
	if !slices.Equal(upstreamNames(gotB), []string{"gamma"}) {
		t.Fatalf("a re-added entry is attached again: %v", upstreamNames(gotB))
	}
}

func TestSetHostUpstreamsSkipsExpiredSessions(t *testing.T) {
	s := hostStore(t, "example-host")
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha")); err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	s.now = func() time.Time { return now }
	sess, err := s.RegisterForHostWithUpstreams("example-host", "a", "", time.Minute, []string{"alpha"})
	if err != nil {
		t.Fatal(err)
	}
	s.now = func() time.Time { return now.Add(time.Hour) }
	aff, err := s.SetHostUpstreams("example-host", map[string]StoredUpstream{})
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := aff[sess.ID]; ok {
		t.Fatalf("expired session affected: %v", aff)
	}
}

func TestDisableHostDropsCatalogAndSessionUpstreams(t *testing.T) {
	s := hostStore(t, "example-host", "other-host")
	for _, h := range []string{"example-host", "other-host"} {
		if _, err := s.SetHostUpstreams(h, catalog(t, "alpha")); err != nil {
			t.Fatal(err)
		}
	}
	a, _ := s.RegisterForHostWithUpstreams("example-host", "a", "", 0, []string{"alpha"})
	o, _ := s.RegisterForHostWithUpstreams("other-host", "o", "", 0, []string{"alpha"})
	if _, err := s.DisableHost("example-host"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM upstreams WHERE session_id = ?`, a.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("session upstream rows left: %d %v", n, err)
	}
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM host_upstreams WHERE host = 'example-host'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("catalog rows left: %d %v", n, err)
	}
	if got, _ := s.Upstreams(o.ID); len(got) != 1 {
		t.Fatalf("other host session lost upstreams: %v", got)
	}
	if got, _ := s.HostUpstreams("other-host"); len(got) != 1 {
		t.Fatalf("other catalog lost: %v", got)
	}
}

func TestRevokeHostSessionDropsItsUpstreamsOnly(t *testing.T) {
	s := hostStore(t, "example-host")
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha")); err != nil {
		t.Fatal(err)
	}
	a, _ := s.RegisterForHostWithUpstreams("example-host", "a", "", 0, []string{"alpha"})
	if ok, err := s.Revoke(a.ID); err != nil || !ok {
		t.Fatal(ok, err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM upstreams WHERE session_id = ?`, a.ID).Scan(&n); err != nil || n != 0 {
		t.Fatalf("upstream rows left: %d %v", n, err)
	}
	if got, _ := s.HostUpstreams("example-host"); len(got) != 1 {
		t.Fatalf("catalog lost: %v", got)
	}
}

func TestHostUpstreamsSurviveReopen(t *testing.T) {
	s, p := newStore(t)
	if _, err := s.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha")); err != nil {
		t.Fatal(err)
	}
	sess, err := s.RegisterForHostWithUpstreams("example-host", "a", "", 0, []string{"alpha"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer s2.Close()
	got, _ := s2.Get(sess.ID)
	if !slices.Equal(got.UpstreamNames, []string{"alpha"}) {
		t.Fatalf("names %v", got.UpstreamNames)
	}
	if ups, _ := s2.Upstreams(sess.ID); len(ups) != 1 {
		t.Fatalf("upstreams %v", ups)
	}
	if cat, _ := s2.HostUpstreams("example-host"); len(cat) != 1 {
		t.Fatalf("catalog %v", cat)
	}
}

func TestSetHostUpstreamsRacesRegister(t *testing.T) {
	s := hostStore(t, "example-host")
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha", "beta")); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	ids := make(chan string, 64)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				sess, err := s.RegisterForHostWithUpstreams("example-host", "r", "", 0, []string{"alpha", "beta"})
				if err != nil {
					if errors.Is(err, ErrUnknownUpstream) {
						continue
					}
					t.Error(err)
					return
				}
				ids <- sess.ID
			}
		}()
	}
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 16; j++ {
				defs := catalog(t, "alpha", "beta")
				if (i+j)%2 == 0 {
					defs = catalog(t, "alpha")
				}
				if _, err := s.SetHostUpstreams("example-host", defs); err != nil {
					t.Error(err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
	close(ids)
	if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha", "beta")); err != nil {
		t.Fatal(err)
	}
	cat, _ := s.HostUpstreams("example-host")
	byName := map[string]string{}
	for _, u := range cat {
		byName[u.Name] = u.Hash
	}
	for id := range ids {
		ups, err := s.Upstreams(id)
		if err != nil {
			t.Fatal(err)
		}
		if !slices.Equal(upstreamNames(ups), []string{"alpha", "beta"}) {
			t.Fatalf("session %s has %v after the final catalog", id, upstreamNames(ups))
		}
		for _, u := range ups {
			if u.Hash != byName[u.Name] {
				t.Fatalf("session %s: stale %s", id, u.Name)
			}
		}
	}
}

func schemaV2DDL(t *testing.T, p string) {
	t.Helper()
	db := rawDB(t, p)
	defer db.Close()
	for _, q := range []string{
		`ALTER TABLE sessions ADD COLUMN host TEXT NOT NULL DEFAULT ''`,
		`CREATE TABLE hosts (name TEXT PRIMARY KEY, token_hash TEXT NOT NULL, pubkey BLOB, enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, last_seen INTEGER)`,
		`CREATE INDEX sessions_host ON sessions(host)`,
		`INSERT INTO hosts (name, token_hash, created_at) VALUES ('example-host', 'h', 1000)`,
		`INSERT INTO sessions (id, label, token_hash, host, created_at) VALUES ('hostsess', 'hs', 'hash-hs', 'example-host', 1)`,
		`UPDATE meta SET value = '2' WHERE key = 'schema_version'`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func rawDB(t *testing.T, p string) *sql.DB {
	t.Helper()
	db, err := sql.Open("sqlite", (&url.URL{Scheme: "file", Path: p, RawQuery: "_pragma=journal_mode(WAL)"}).String())
	if err != nil {
		t.Fatal(err)
	}
	return db
}

func schemaV3DDL(t *testing.T, p string) {
	t.Helper()
	schemaV2DDL(t, p)
	db := rawDB(t, p)
	defer db.Close()
	for _, q := range []string{
		`ALTER TABLE hosts ADD COLUMN token_expires INTEGER`,
		`UPDATE hosts SET token_expires = created_at + 1000`,
		`UPDATE meta SET value = '3' WHERE key = 'schema_version'`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenMigratesToV4(t *testing.T) {
	cases := []struct {
		name  string
		build func(t *testing.T) string
		host  bool
	}{
		{"v1", v1DB, false},
		{"v2", func(t *testing.T) string { p := v1DB(t); schemaV2DDL(t, p); return p }, true},
		{"v3", func(t *testing.T) string { p := v1DB(t); schemaV3DDL(t, p); return p }, true},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			p := c.build(t)
			for round := 1; round <= 2; round++ {
				s, err := Open(p)
				if err != nil {
					t.Fatalf("round %d: %v", round, err)
				}
				if v := schemaVersion(t, s); v != "5" {
					t.Fatalf("round %d: version %q", round, v)
				}
				old, ok := s.Get("abc123")
				if !ok || old.Label != "old" || len(old.UpstreamNames) != 0 || len(old.PathMap) != 1 {
					t.Fatalf("round %d: old session %+v %v", round, old, ok)
				}
				if ups, err := s.Upstreams("abc123"); err != nil || len(ups) != 1 {
					t.Fatalf("round %d: old upstreams %v %v", round, ups, err)
				}
				if c.host {
					hs, ok := s.Get("hostsess")
					if !ok || hs.Host != "example-host" || len(hs.UpstreamNames) != 0 {
						t.Fatalf("round %d: host session %+v %v", round, hs, ok)
					}
				} else if round == 1 {
					if _, err := s.AddHost("example-host"); err != nil {
						t.Fatal(err)
					}
				}
				if _, err := s.SetHostUpstreams("example-host", catalog(t, "alpha")); err != nil {
					t.Fatalf("round %d: %v", round, err)
				}
				sess, err := s.RegisterForHostWithUpstreams("example-host", "n", "", 0, []string{"alpha"})
				if err != nil {
					t.Fatalf("round %d: %v", round, err)
				}
				if ups, _ := s.Upstreams(sess.ID); len(ups) != 1 {
					t.Fatalf("round %d: %v", round, ups)
				}
				if err := s.Close(); err != nil {
					t.Fatal(err)
				}
			}
		})
	}
}
