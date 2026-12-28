package session

import (
	"crypto/ed25519"
	"crypto/rand"
	"database/sql"
	"errors"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"
)

func newKey(t *testing.T) ed25519.PublicKey {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return pub
}

func TestAddHostNames(t *testing.T) {
	cases := []struct {
		name string
		ok   bool
	}{
		{"example-host", true},
		{"a", true},
		{"0host", true},
		{strings.Repeat("a", 32), true},
		{strings.Repeat("a", 33), false},
		{"", false},
		{"-host", false},
		{"Host", false},
		{"ho_st", false},
		{"ho.st", false},
		{"ho st", false},
		{"höst", false},
		{"host/x", false},
	}
	for _, c := range cases {
		s, _ := newStore(t)
		_, err := s.AddHost(c.name)
		if (err == nil) != c.ok {
			t.Errorf("%q: err %v, want ok=%v", c.name, err, c.ok)
		}
	}
}

func TestAddHostIssuesOneShotTokenAndStoresOnlyItsHash(t *testing.T) {
	s, p := newStore(t)
	tok, err := s.AddHost("example-host")
	if err != nil {
		t.Fatal(err)
	}
	if len(tok) != 64 {
		t.Fatalf("token %q is not 32 random bytes hex", tok)
	}
	other, err := s.AddHost("other-host")
	if err != nil || other == tok {
		t.Fatalf("tokens must differ: %v", err)
	}
	h, ok := s.Host("example-host")
	if !ok || !h.Enabled || h.PubKey != nil || h.CreatedAt.IsZero() || !h.LastSeen.IsZero() {
		t.Fatalf("fresh host: %+v %v", h, ok)
	}
	raw, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	wal, _ := os.ReadFile(p + "-wal")
	if strings.Contains(string(raw)+string(wal), tok) {
		t.Fatal("plaintext enrollment token in the db")
	}
}

func TestAddHostRefusesExistingNameAndRevokedNameStaysBurned(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddHost("example-host"); !errors.Is(err, ErrHostExists) {
		t.Fatalf("duplicate: %v", err)
	}
	if _, err := s.DisableHost("example-host"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddHost("example-host"); !errors.Is(err, ErrHostExists) {
		t.Fatalf("burned name reusable: %v", err)
	}
}

func TestEnrollHost(t *testing.T) {
	pub := newKey(t)
	cases := []struct {
		name  string
		setup func(t *testing.T, s *Store, tok string)
		host  string
		token func(tok string) string
		key   ed25519.PublicKey
		ok    bool
	}{
		{"valid", nil, "example-host", func(t string) string { return t }, pub, true},
		{"wrong token", nil, "example-host", func(string) string { return strings.Repeat("0", 64) }, pub, false},
		{"empty token", nil, "example-host", func(string) string { return "" }, pub, false},
		{"unknown host", nil, "nope", func(t string) string { return t }, pub, false},
		{"short key", nil, "example-host", func(t string) string { return t }, pub[:10], false},
		{"nil key", nil, "example-host", func(t string) string { return t }, nil, false},
		{"second enroll with the same token", func(t *testing.T, s *Store, tok string) {
			if err := s.EnrollHost("example-host", tok, newKey(t)); err != nil {
				t.Fatal(err)
			}
		}, "example-host", func(t string) string { return t }, pub, false},
		{"after revoke", func(t *testing.T, s *Store, tok string) {
			if _, err := s.DisableHost("example-host"); err != nil {
				t.Fatal(err)
			}
		}, "example-host", func(t string) string { return t }, pub, false},
	}
	for _, c := range cases {
		s, _ := newStore(t)
		tok, err := s.AddHost("example-host")
		if err != nil {
			t.Fatal(err)
		}
		if c.setup != nil {
			c.setup(t, s, tok)
		}
		err = s.EnrollHost(c.host, c.token(tok), c.key)
		if (err == nil) != c.ok {
			t.Errorf("%s: err %v, want ok=%v", c.name, err, c.ok)
			continue
		}
		if !c.ok && !errors.Is(err, ErrEnrollment) {
			t.Errorf("%s: err %v is not ErrEnrollment", c.name, err)
		}
		if c.ok {
			h, _ := s.Host("example-host")
			if !h.PubKey.Equal(pub) {
				t.Errorf("%s: key not stored: %+v", c.name, h)
			}
		}
	}
}

func TestEnrolledKeyIsNeverReplaced(t *testing.T) {
	s, _ := newStore(t)
	tok, _ := s.AddHost("example-host")
	first := newKey(t)
	if err := s.EnrollHost("example-host", tok, first); err != nil {
		t.Fatal(err)
	}
	if err := s.EnrollHost("example-host", tok, newKey(t)); err == nil {
		t.Fatal("second enrollment replaced the key")
	}
	if h, _ := s.Host("example-host"); !h.PubKey.Equal(first) {
		t.Fatal("key changed")
	}
}

func TestHostsListAndTouch(t *testing.T) {
	s, _ := newStore(t)
	for _, n := range []string{"b-host", "a-host", "c-host"} {
		if _, err := s.AddHost(n); err != nil {
			t.Fatal(err)
		}
	}
	var names []string
	for _, h := range s.Hosts() {
		names = append(names, h.Name)
	}
	if !slices.Equal(names, []string{"a-host", "b-host", "c-host"}) {
		t.Fatalf("order: %v", names)
	}
	at := time.Unix(1_800_000_000, 0)
	s.TouchHost("b-host", at)
	s.TouchHost("missing", at)
	h, _ := s.Host("b-host")
	if !h.LastSeen.Equal(at) {
		t.Fatalf("last seen %v", h.LastSeen)
	}
	if _, ok := s.Host("missing"); ok {
		t.Fatal("phantom host")
	}
}

func TestRegisterForHost(t *testing.T) {
	s, _ := newStore(t)
	tok, _ := s.AddHost("example-host")
	if err := s.EnrollHost("example-host", tok, newKey(t)); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddHost("pending-host"); err != nil {
		t.Fatal(err)
	}
	sess, token, err := s.RegisterForHost("example-host", "remote one", "strict", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if token != "" {
		t.Fatalf("token returned: %q", token)
	}
	if sess.Host != "example-host" || sess.Label != "remote one" || sess.Profile != "strict" || len(sess.PathMap) != 0 || sess.ExpiresAt == nil {
		t.Fatalf("session: %+v", sess)
	}
	if sess.TokenHash == "" {
		t.Fatal("empty token hash")
	}
	other, _, err := s.RegisterForHost("example-host", "remote two", "", 0)
	if err != nil || other.TokenHash == sess.TokenHash || other.ID == sess.ID {
		t.Fatalf("second session: %+v %v", other, err)
	}
	if !s.Active(sess.ID) {
		t.Fatal("host session not active")
	}
	var found Session
	for _, l := range s.List() {
		if l.ID == sess.ID {
			found = l
		}
	}
	if found.Host != "example-host" || found.Profile != "strict" {
		t.Fatalf("listed: %+v", found)
	}
	if _, ok := s.Lookup(sess.TokenHash); ok {
		t.Fatal("token hash accepted as a token")
	}
	local, tokL, _ := s.Register("local", "", pm, 0)
	got, ok := s.Lookup(tokL)
	if !ok || got.Host != "" || got.ID != local.ID {
		t.Fatalf("local session: %+v %v", got, ok)
	}
}

func TestRegisterForHostRejections(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.AddHost("gone-host"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DisableHost("gone-host"); err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name        string
		host, label string
		expires     time.Duration
		wantIsErr   error
	}{
		{"unknown host", "nope", "l", 0, ErrNoHost},
		{"disabled host", "gone-host", "l", 0, ErrHostDisabled},
		{"empty label", "example-host", "", 0, nil},
		{"negative expiry", "example-host", "l", -time.Second, nil},
	}
	for _, c := range cases {
		_, _, err := s.RegisterForHost(c.host, c.label, "", c.expires)
		if err == nil {
			t.Errorf("%s: accepted", c.name)
			continue
		}
		if c.wantIsErr != nil && !errors.Is(err, c.wantIsErr) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
	if got := len(s.List()); got != 0 {
		t.Fatalf("%d sessions left behind", got)
	}
}

func TestHostSessionExpires(t *testing.T) {
	s, _ := newStore(t)
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	if _, err := s.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	sess, _, err := s.RegisterForHost("example-host", "l", "", time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	now = now.Add(2 * time.Minute)
	if s.Active(sess.ID) {
		t.Fatal("expired host session active")
	}
	ids, err := s.PurgeExpired()
	if err != nil || !slices.Equal(ids, []string{sess.ID}) {
		t.Fatalf("purge: %v %v", ids, err)
	}
}

func TestDisableHostRevokesOnlyItsSessions(t *testing.T) {
	s, _ := newStore(t)
	for _, n := range []string{"example-host", "other-host"} {
		if _, err := s.AddHost(n); err != nil {
			t.Fatal(err)
		}
	}
	a, _, _ := s.RegisterForHost("example-host", "a", "", 0)
	b, _, _ := s.RegisterForHost("example-host", "b", "", 0)
	c, _, _ := s.RegisterForHost("other-host", "c", "", 0)
	local, tok, _ := s.Register("local", "", pm, 0)

	ids, err := s.DisableHost("example-host")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{a.ID, b.ID}
	slices.Sort(want)
	slices.Sort(ids)
	if !slices.Equal(ids, want) {
		t.Fatalf("ids %v, want %v", ids, want)
	}
	if s.Active(a.ID) || s.Active(b.ID) {
		t.Fatal("host session survived")
	}
	if !s.Active(c.ID) || !s.Active(local.ID) {
		t.Fatal("unrelated session revoked")
	}
	if _, ok := s.Lookup(tok); !ok {
		t.Fatal("local token revoked")
	}
	h, ok := s.Host("example-host")
	if !ok || h.Enabled {
		t.Fatalf("host after disable: %+v %v", h, ok)
	}
	if _, _, err := s.RegisterForHost("example-host", "d", "", 0); !errors.Is(err, ErrHostDisabled) {
		t.Fatalf("register on disabled: %v", err)
	}
	again, err := s.DisableHost("example-host")
	if err != nil || len(again) != 0 {
		t.Fatalf("second disable: %v %v", again, err)
	}
	if _, err := s.DisableHost("nope"); !errors.Is(err, ErrNoHost) {
		t.Fatalf("unknown: %v", err)
	}
}

func TestDisableHostIsAtomic(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	sess, _, _ := s.RegisterForHost("example-host", "a", "", 0)
	if _, err := s.db.Exec(`CREATE TRIGGER block_delete BEFORE DELETE ON sessions BEGIN SELECT RAISE(ABORT, 'no'); END`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.DisableHost("example-host"); err == nil {
		t.Fatal("expected failure")
	}
	if h, _ := s.Host("example-host"); !h.Enabled {
		t.Fatal("host disabled although revocation failed")
	}
	if !s.Active(sess.ID) {
		t.Fatal("session gone")
	}
}

const schemaV1 = `
CREATE TABLE sessions (
  id TEXT PRIMARY KEY,
  label TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  profile TEXT NOT NULL DEFAULT '',
  expires_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE TABLE session_paths (
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  ord INTEGER NOT NULL,
  container TEXT NOT NULL,
  host TEXT NOT NULL,
  PRIMARY KEY (session_id, ord)
);
CREATE TABLE upstreams (
  session_id TEXT NOT NULL REFERENCES sessions(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  definition BLOB NOT NULL,
  definition_hash TEXT NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (session_id, name)
);
CREATE TABLE meta (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
INSERT INTO meta (key, value) VALUES ('schema_version', '1');
INSERT INTO sessions (id, label, token_hash, profile, created_at) VALUES ('abc123', 'old', 'hash-old', 'strict', 1);
INSERT INTO session_paths (session_id, ord, container, host) VALUES ('abc123', 0, '/workspace', '/home/u/proj');
INSERT INTO upstreams (session_id, name, definition, definition_hash, updated_at) VALUES ('abc123', 'u', x'7b7d', 'h', 1);
`

func v1DB(t *testing.T) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state", "gatekeeper.db")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	dsn := (&url.URL{Scheme: "file", Path: p, RawQuery: "_pragma=journal_mode(WAL)"}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(schemaV1); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	return p
}

func schemaVersion(t *testing.T, s *Store) string {
	t.Helper()
	var v string
	if err := s.db.QueryRow(`SELECT value FROM meta WHERE key = 'schema_version'`).Scan(&v); err != nil {
		t.Fatal(err)
	}
	return v
}

func TestOpenMigratesV1DB(t *testing.T) {
	p := v1DB(t)
	for round := 1; round <= 2; round++ {
		s, err := Open(p)
		if err != nil {
			t.Fatalf("open round %d: %v", round, err)
		}
		if v := schemaVersion(t, s); v != "10" {
			t.Fatalf("round %d: schema_version %q", round, v)
		}
		got, ok := s.load("id", "abc123")
		if !ok || got.Label != "old" || got.Profile != "strict" || got.Host != "" || !got.Sandboxed() || len(got.PathMap) != 1 || got.PathMap[0].Host != "/home/u/proj" {
			t.Fatalf("round %d: session %+v %v", round, got, ok)
		}
		ups, err := s.Upstreams("abc123")
		if err != nil || len(ups) != 1 {
			t.Fatalf("round %d: upstreams %v %v", round, ups, err)
		}
		if _, err := s.AddHost("example-host"); round == 1 && err != nil {
			t.Fatalf("add host after migration: %v", err)
		}
		if _, _, err := s.RegisterForHost("example-host", "r", "", 0); err != nil {
			t.Fatal(err)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestOpenFreshDBIsTheLatestVersion(t *testing.T) {
	s, _ := newStore(t)
	if v := schemaVersion(t, s); v != "10" {
		t.Fatalf("schema_version %q", v)
	}
}

func TestHostsSurviveReopen(t *testing.T) {
	s, p := newStore(t)
	tok, _ := s.AddHost("example-host")
	pub := newKey(t)
	if err := s.EnrollHost("example-host", tok, pub); err != nil {
		t.Fatal(err)
	}
	sess, _, _ := s.RegisterForHost("example-host", "a", "", 0)
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	h, ok := s2.Host("example-host")
	if !ok || !h.PubKey.Equal(pub) || !h.Enabled {
		t.Fatalf("host: %+v", h)
	}
	if !s2.Active(sess.ID) {
		t.Fatal("host session lost")
	}
}

func TestEnrollHostRefusesKeyOfAnotherHost(t *testing.T) {
	s, _ := newStore(t)
	tokA, _ := s.AddHost("host-a")
	tokB, _ := s.AddHost("host-b")
	pub := newKey(t)
	if err := s.EnrollHost("host-a", tokA, pub); err != nil {
		t.Fatal(err)
	}
	err := s.EnrollHost("host-b", tokB, pub)
	if !errors.Is(err, ErrKeyInUse) || !errors.Is(err, ErrEnrollment) {
		t.Fatalf("got %v", err)
	}
	if h, _ := s.Host("host-b"); h.PubKey != nil {
		t.Fatal("key stored")
	}
	if err := s.EnrollHost("host-b", tokB, newKey(t)); err != nil {
		t.Fatalf("token burned by refused key: %v", err)
	}
}

func TestEnrollmentTokenExpires(t *testing.T) {
	s, _ := newStore(t)
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	tok, _ := s.AddHost("example-host")
	now = now.Add(24*time.Hour + time.Second)
	err := s.EnrollHost("example-host", tok, newKey(t))
	if !errors.Is(err, ErrEnrollment) {
		t.Fatalf("got %v", err)
	}
	if h, _ := s.Host("example-host"); h.PubKey != nil {
		t.Fatal("enrolled with expired token")
	}
}

func TestEnrollmentTokenValidWithinTTL(t *testing.T) {
	s, _ := newStore(t)
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	tok, _ := s.AddHost("example-host")
	now = now.Add(24*time.Hour - time.Second)
	if err := s.EnrollHost("example-host", tok, newKey(t)); err != nil {
		t.Fatal(err)
	}
}

func TestAddHostTTLConfigurable(t *testing.T) {
	s, _ := newStore(t)
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { return now }
	s.AddHostTTL = time.Minute
	tok, _ := s.AddHost("example-host")
	now = now.Add(2 * time.Minute)
	if err := s.EnrollHost("example-host", tok, newKey(t)); !errors.Is(err, ErrEnrollment) {
		t.Fatalf("got %v", err)
	}
}

func TestOpenMigratesV2DB(t *testing.T) {
	p := v1DB(t)
	dsn := (&url.URL{Scheme: "file", Path: p}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`ALTER TABLE sessions ADD COLUMN host TEXT NOT NULL DEFAULT ''`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`CREATE TABLE hosts (name TEXT PRIMARY KEY, token_hash TEXT NOT NULL, pubkey BLOB, enabled INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, last_seen INTEGER)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO hosts (name, token_hash, created_at) VALUES ('example-host', 'h', 1000)`); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`UPDATE meta SET value = '2' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	if err := db.Close(); err != nil {
		t.Fatal(err)
	}
	for round := 1; round <= 2; round++ {
		s, err := Open(p)
		if err != nil {
			t.Fatalf("round %d: %v", round, err)
		}
		if v := schemaVersion(t, s); v != "10" {
			t.Fatalf("round %d: version %q", round, v)
		}
		if _, ok := s.Host("example-host"); !ok {
			t.Fatal("host lost")
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestGetFindsLocalAndHostSessionsByID(t *testing.T) {
	s, _ := newStore(t)
	local, _, err := s.Register("lab", "", []PathPair{{Container: "/w", Host: t.TempDir()}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	tok, err := s.AddHost("example-host")
	if err != nil {
		t.Fatal(err)
	}
	if err := s.EnrollHost("example-host", tok, newKey(t)); err != nil {
		t.Fatal(err)
	}
	remote, _, err := s.RegisterForHost("example-host", "example-host/lab", "p", time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if got, ok := s.Get(local.ID); !ok || got.ID != local.ID || got.Host != "" || len(got.PathMap) != 1 {
		t.Fatalf("local: %+v %v", got, ok)
	}
	if got, ok := s.Get(remote.ID); !ok || got.Host != "example-host" || got.Profile != "p" || got.ExpiresAt == nil {
		t.Fatalf("remote: %+v %v", got, ok)
	}
	if _, ok := s.Get("nope"); ok {
		t.Fatal("unknown id found")
	}
	if _, err := s.Revoke(remote.ID); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Get(remote.ID); ok {
		t.Fatal("revoked session found")
	}
}
