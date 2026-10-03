package session

import (
	"encoding/json"
	"errors"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func newStore(t *testing.T) (*Store, string) {
	t.Helper()
	p := filepath.Join(t.TempDir(), "state", "gatekeeper.db")
	s, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s, p
}

var pm = []PathPair{{Container: "/workspace", Host: "/home/u/proj"}}

func TestRegisterLookup(t *testing.T) {
	s, _ := newStore(t)
	sess, tok, err := s.Register("a", "default", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s.Lookup(tok)
	if !ok || got.ID != sess.ID || got.Label != "a" {
		t.Fatalf("lookup failed: %+v %v", got, ok)
	}
	if _, ok := s.Lookup(tok + "x"); ok {
		t.Fatal("wrong token accepted")
	}
	if _, ok := s.Lookup(""); ok {
		t.Fatal("empty token accepted")
	}
}

func TestRevokeAndPersistence(t *testing.T) {
	s, p := newStore(t)
	sess, tok, _ := s.Register("a", "", pm, 0)
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if _, ok := s2.Lookup(tok); !ok {
		t.Fatal("not persisted")
	}
	ok, err := s.Revoke(sess.ID)
	if !ok || err != nil {
		t.Fatal("revoke failed:", err)
	}
	ok, err = s.Revoke(sess.ID)
	if ok || err != nil {
		t.Fatal("revoke not-found should return (false, nil)")
	}
	if _, ok := s.Lookup(tok); ok {
		t.Fatal("revoked token accepted")
	}
}

func TestExpiry(t *testing.T) {
	s, _ := newStore(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	_, tok, _ := s.Register("a", "", pm, time.Minute)
	if _, ok := s.Lookup(tok); !ok {
		t.Fatal("fresh token rejected")
	}
	s.now = func() time.Time { return now.Add(2 * time.Minute) }
	if _, ok := s.Lookup(tok); ok {
		t.Fatal("expired token accepted")
	}
}

func TestRegisterValidation(t *testing.T) {
	s, _ := newStore(t)
	if _, _, err := s.Register("", "", pm, 0); err == nil {
		t.Fatal("empty label accepted")
	}
	if _, _, err := s.Register("a", "", nil, 0); err == nil {
		t.Fatal("empty path map accepted")
	}
	if _, _, err := s.Register("a", "", []PathPair{{Container: "rel", Host: "/x"}}, 0); err == nil {
		t.Fatal("relative container path accepted")
	}
	if _, _, err := s.Register("a", "", []PathPair{{Container: "/w", Host: "rel"}}, 0); err == nil {
		t.Fatal("relative host path accepted")
	}
}

func TestRevokePersisted(t *testing.T) {
	s, p := newStore(t)
	sess, tok, _ := s.Register("a", "", pm, 0)
	ok, err := s.Revoke(sess.ID)
	if !ok || err != nil {
		t.Fatal("revoke failed:", err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if _, ok := s2.Lookup(tok); ok {
		t.Fatal("revoked token found after reopen")
	}
}

func TestNegativeExpiresInRejected(t *testing.T) {
	s, _ := newStore(t)
	_, _, err := s.Register("a", "", pm, -1*time.Minute)
	if err == nil {
		t.Fatal("negative expiresIn accepted")
	}
}

func TestActive(t *testing.T) {
	s, _ := newStore(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	forever, _, err := s.Register("a", "", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	short, _, err := s.Register("b", "", pm, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if !s.Active(forever.ID) || !s.Active(short.ID) {
		t.Fatal("fresh sessions inactive")
	}
	if s.Active("") || s.Active("nope") {
		t.Fatal("unknown session active")
	}
	s.now = func() time.Time { return now.Add(time.Minute) }
	if s.Active(short.ID) || !s.Active(forever.ID) {
		t.Fatal("expiry not applied")
	}
	if ok, err := s.Revoke(forever.ID); !ok || err != nil {
		t.Fatalf("Revoke = %v, %v", ok, err)
	}
	if s.Active(forever.ID) {
		t.Fatal("revoked session active")
	}
}

func TestCorruptDBFailsOpen(t *testing.T) {
	p := filepath.Join(t.TempDir(), "state", "gatekeeper.db")
	if err := os.MkdirAll(filepath.Dir(p), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, []byte("this is definitely not a sqlite database file, just text"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Open(p); err == nil {
		t.Fatal("corrupt db did not fail Open")
	}
}

func TestWritesFailOnClosedStoreAndLeaveNoSession(t *testing.T) {
	s, p := newStore(t)
	sess, tok, err := s.Register("a", "", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.Register("b", "", pm, 0); err == nil {
		t.Fatal("register on a closed store must fail")
	}
	if ok, err := s.Revoke(sess.ID); ok || err == nil {
		t.Fatalf("revoke on a closed store = %v, %v; want (false, err)", ok, err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if _, ok := s2.Lookup(tok); !ok {
		t.Fatal("session must survive a failed revoke")
	}
	if got := s2.List(); len(got) != 1 {
		t.Fatalf("failed register left rows behind: %+v", got)
	}
}

func TestDBIsPrivateAndHoldsNoPlaintextToken(t *testing.T) {
	s, p := newStore(t)
	_, tok, err := s.Register("a", "", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(p)
	if strings.Contains(string(data), tok) {
		t.Fatal("plaintext token in the db file")
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("db perm = %v", fi.Mode().Perm())
	}
	di, _ := os.Stat(filepath.Dir(p))
	if di.Mode().Perm() != 0o700 {
		t.Fatalf("dir perm = %v", di.Mode().Perm())
	}
}

func TestSessionsSurviveReopen(t *testing.T) {
	s, p := newStore(t)
	sess, tok, _ := s.Register("a", "work", pm, time.Hour)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	got, ok := s2.Lookup(tok)
	if !ok || got.ID != sess.ID || got.Profile != "work" || len(got.PathMap) != 1 || got.PathMap[0] != pm[0] || got.ExpiresAt == nil {
		t.Fatalf("reopened lookup = %+v %v", got, ok)
	}
}

func TestPathMapKeepsOrder(t *testing.T) {
	s, _ := newStore(t)
	many := []PathPair{{"/c", "/h/c"}, {"/a", "/h/a"}, {"/b", "/h/b"}}
	sess, _, err := s.Register("a", "", many, 0)
	if err != nil {
		t.Fatal(err)
	}
	got := s.List()[0]
	if got.ID != sess.ID || len(got.PathMap) != 3 || got.PathMap[0].Container != "/c" || got.PathMap[2].Container != "/b" {
		t.Fatalf("path map = %+v", got.PathMap)
	}
}

func TestUpstreamsSetListReplaceAndCascade(t *testing.T) {
	s, _ := newStore(t)
	sess, _, _ := s.Register("a", "", pm, 0)
	first := map[string]StoredUpstream{
		"b-up": {Name: "b-up", Definition: json.RawMessage(`{"url":"https://x"}`), Hash: "h1"},
		"a-up": {Name: "a-up", Definition: json.RawMessage(`{"command":"c"}`), Hash: "h2"},
	}
	if err := s.SetUpstreams(sess.ID, first); err != nil {
		t.Fatal(err)
	}
	got, err := s.Upstreams(sess.ID)
	if err != nil || len(got) != 2 || got[0].Name != "a-up" || got[1].Name != "b-up" || got[0].Hash != "h2" {
		t.Fatalf("upstreams = %+v, %v", got, err)
	}
	// A second call replaces the whole set.
	if err := s.SetUpstreams(sess.ID, map[string]StoredUpstream{"c-up": {Name: "c-up", Definition: json.RawMessage(`{"command":"d"}`), Hash: "h3"}}); err != nil {
		t.Fatal(err)
	}
	got, _ = s.Upstreams(sess.ID)
	if len(got) != 1 || got[0].Name != "c-up" {
		t.Fatalf("after replace = %+v", got)
	}
	if ok, err := s.Revoke(sess.ID); err != nil || !ok {
		t.Fatalf("revoke = %v %v", ok, err)
	}
	if _, err := s.Upstreams(sess.ID); !errors.Is(err, ErrNoSession) {
		t.Fatalf("upstreams after revoke: %v", err)
	}
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM upstreams`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("orphan upstream rows: %d %v", n, err)
	}
}

func TestSetUpstreamsUnknownSession(t *testing.T) {
	s, _ := newStore(t)
	err := s.SetUpstreams("nope", map[string]StoredUpstream{"x": {Name: "x", Definition: json.RawMessage(`{}`), Hash: "h"}})
	if !errors.Is(err, ErrNoSession) {
		t.Fatalf("err = %v", err)
	}
}

func TestPurgeExpired(t *testing.T) {
	s, _ := newStore(t)
	now := time.Now()
	s.now = func() time.Time { return now }
	short, _, _ := s.Register("short", "", pm, time.Minute)
	long, _, _ := s.Register("long", "", pm, 0)
	_ = s.SetUpstreams(short.ID, map[string]StoredUpstream{"u": {Name: "u", Definition: json.RawMessage(`{"command":"c"}`), Hash: "h"}})
	s.now = func() time.Time { return now.Add(2 * time.Minute) }
	ids, err := s.PurgeExpired()
	if err != nil || len(ids) != 1 || ids[0] != short.ID {
		t.Fatalf("purged = %v, %v", ids, err)
	}
	if !s.Active(long.ID) || s.Active(short.ID) {
		t.Fatal("wrong sessions remain")
	}
	if _, err := s.Upstreams(short.ID); !errors.Is(err, ErrNoSession) {
		t.Fatalf("expired session still has upstreams: %v", err)
	}
}

func TestImportLegacyOnce(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "sessions.json")
	body := `[{"id":"abc","label":"old","token_hash":"` + HashToken("tok") + `","path_map":[{"container":"/w","host":"/h/w"}],"profile":"p"}]`
	if err := os.WriteFile(legacy, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "gatekeeper.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	n, err := s.ImportLegacy(legacy)
	if err != nil || n != 1 {
		t.Fatalf("import = %d, %v", n, err)
	}
	got, ok := s.Lookup("tok")
	if !ok || got.ID != "abc" || got.Label != "old" || got.Profile != "p" || got.PathMap[0].Host != "/h/w" {
		t.Fatalf("imported lookup = %+v %v", got, ok)
	}
	if _, err := os.Stat(legacy); !errors.Is(err, os.ErrNotExist) {
		t.Fatal("legacy file must be renamed")
	}
	if _, err := os.Stat(legacy + ".imported"); err != nil {
		t.Fatalf("renamed file missing: %v", err)
	}
	// Second call: nothing to do, no error.
	if n, err := s.ImportLegacy(legacy); err != nil || n != 0 {
		t.Fatalf("second import = %d, %v", n, err)
	}
}

func TestImportLegacyIgnoredWhenDBHasSessions(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "sessions.json")
	_ = os.WriteFile(legacy, []byte(`[]`), 0o600)
	s, _ := Open(filepath.Join(dir, "gatekeeper.db"))
	t.Cleanup(func() { _ = s.Close() })
	_, _, _ = s.Register("a", "", pm, 0)
	if n, err := s.ImportLegacy(legacy); err != nil || n != 0 {
		t.Fatalf("import = %d, %v", n, err)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("file must stay when the db already has sessions: %v", err)
	}
}

func TestImportLegacyRejectsMalformedFile(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "sessions.json")
	_ = os.WriteFile(legacy, []byte(`{not json`), 0o600)
	s, _ := Open(filepath.Join(dir, "gatekeeper.db"))
	t.Cleanup(func() { _ = s.Close() })
	if _, err := s.ImportLegacy(legacy); err == nil {
		t.Fatal("malformed legacy file must be an error")
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatal("malformed file must not be renamed")
	}
}

func TestImportLegacyIsAtomic(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "sessions.json")
	entry := func(id, tok string) string {
		return `{"id":"` + id + `","label":"l","token_hash":"` + HashToken(tok) + `","path_map":[{"container":"/w","host":"/h/w"}]}`
	}
	bad := `[` + entry("a", "t1") + `,` + entry("a", "t2") + `]`
	if err := os.WriteFile(legacy, []byte(bad), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := Open(filepath.Join(dir, "gatekeeper.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	if _, err := s.ImportLegacy(legacy); err == nil {
		t.Fatal("duplicate id must fail the import")
	}
	if got := s.List(); len(got) != 0 {
		t.Fatalf("half-imported db: %+v", got)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("file must stay in place: %v", err)
	}
	good := `[` + entry("a", "t1") + `,` + entry("b", "t2") + `]`
	if err := os.WriteFile(legacy, []byte(good), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ImportLegacy(legacy); err != nil || n != 2 {
		t.Fatalf("retry = %d, %v", n, err)
	}
}

func TestSessionWithoutPathsIsNotFound(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.db.Exec(`INSERT INTO sessions (id, label, token_hash, created_at) VALUES ('x', 'l', ?, 0)`, HashToken("tok")); err != nil {
		t.Fatal(err)
	}
	if _, ok := s.Lookup("tok"); ok {
		t.Fatal("pathless session found by Lookup")
	}
	if s.Active("x") {
		t.Fatal("pathless session active")
	}
}

func legacyEntry(id, tok string) string {
	return `{"id":"` + id + `","label":"l","token_hash":"` + HashToken(tok) + `","path_map":[{"container":"/w","host":"/h/w"}]}`
}

func legacyFlag(t *testing.T, s *Store) bool {
	t.Helper()
	var n int
	if err := s.db.QueryRow(`SELECT COUNT(*) FROM meta WHERE key = ?`, legacyImportedKey).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

func revokeAll(t *testing.T, s *Store) {
	t.Helper()
	for _, sess := range s.List() {
		if ok, err := s.Revoke(sess.ID); !ok || err != nil {
			t.Fatalf("revoke %s = %v, %v", sess.ID, ok, err)
		}
	}
	if got := s.List(); len(got) != 0 {
		t.Fatalf("sessions left: %+v", got)
	}
}

func TestImportLegacyNeverReimportsRevokedSessions(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "sessions.json")
	body := `[` + legacyEntry("a", "tok") + `]`
	if err := os.WriteFile(legacy, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "gatekeeper.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	if n, err := s.ImportLegacy(legacy); err != nil || n != 1 {
		t.Fatalf("import = %d, %v", n, err)
	}
	revokeAll(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	if err := os.WriteFile(legacy, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := s2.ImportLegacy(legacy); err != nil || n != 0 {
		t.Fatalf("reimport = %d, %v", n, err)
	}
	if _, ok := s2.Lookup("tok"); ok {
		t.Fatal("revoked token valid again after a reimport")
	}
}

func TestImportLegacyFailedRenameIsHarmless(t *testing.T) {
	dir := t.TempDir()
	legacy := filepath.Join(dir, "sessions.json")
	body := `[` + legacyEntry("a", "tok") + `]`
	if err := os.WriteFile(legacy, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	dbPath := filepath.Join(dir, "gatekeeper.db")
	s, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	s.rename = func(string, string) error { return errors.New("read-only file system") }
	if n, err := s.ImportLegacy(legacy); err != nil || n != 1 {
		t.Fatalf("import with failing rename = %d, %v", n, err)
	}
	if _, err := os.Stat(legacy); err != nil {
		t.Fatalf("file must stay when the rename failed: %v", err)
	}
	// The next start finds the file again: no error, no second import.
	if n, err := s.ImportLegacy(legacy); err != nil || n != 0 {
		t.Fatalf("second import = %d, %v", n, err)
	}
	revokeAll(t, s)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(dbPath)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s2.Close() })
	s2.rename = func(string, string) error { return errors.New("read-only file system") }
	if n, err := s2.ImportLegacy(legacy); err != nil || n != 0 {
		t.Fatalf("import after restart = %d, %v", n, err)
	}
	if _, ok := s2.Lookup("tok"); ok {
		t.Fatal("revoked token valid again")
	}
	// With a working rename the leftover is moved aside, still without import.
	s2.rename = os.Rename
	if n, err := s2.ImportLegacy(legacy); err != nil || n != 0 {
		t.Fatalf("import with working rename = %d, %v", n, err)
	}
	if _, err := os.Stat(legacy + ".imported"); err != nil {
		t.Fatalf("leftover not renamed: %v", err)
	}
}

func TestImportLegacyRejectsInvalidEntries(t *testing.T) {
	good := legacyEntry("a", "t1")
	tests := []struct{ name, entry string }{
		{"empty id", `{"id":"","label":"l","token_hash":"h","path_map":[{"container":"/w","host":"/h"}]}`},
		{"missing id", `{"label":"l","token_hash":"h","path_map":[{"container":"/w","host":"/h"}]}`},
		{"empty token hash", `{"id":"b","label":"l","token_hash":"","path_map":[{"container":"/w","host":"/h"}]}`},
		{"missing path map", `{"id":"b","label":"l","token_hash":"h"}`},
		{"empty path map", `{"id":"b","label":"l","token_hash":"h","path_map":[]}`},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			legacy := filepath.Join(dir, "sessions.json")
			if err := os.WriteFile(legacy, []byte(`[`+good+`,`+tc.entry+`]`), 0o600); err != nil {
				t.Fatal(err)
			}
			s, err := Open(filepath.Join(dir, "gatekeeper.db"))
			if err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() { _ = s.Close() })
			if n, err := s.ImportLegacy(legacy); err == nil || n != 0 {
				t.Fatalf("import = %d, %v; want an error", n, err)
			}
			if got := s.List(); len(got) != 0 {
				t.Fatalf("db not empty: %+v", got)
			}
			if legacyFlag(t, s) {
				t.Fatal("legacy_imported set by a rejected import")
			}
			if _, err := os.Stat(legacy); err != nil {
				t.Fatalf("file must stay: %v", err)
			}
		})
	}
}

func captureLog(t *testing.T) *strings.Builder {
	t.Helper()
	var b strings.Builder
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&b, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	return &b
}

func TestLoadFailureIsLoggedRateLimited(t *testing.T) {
	s, _ := newStore(t)
	_, tok, _ := s.Register("a", "", pm, 0)
	now := time.Now()
	s.now = func() time.Time { return now }
	logs := captureLog(t)
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	for range 5 {
		if _, ok := s.Lookup(tok); ok {
			t.Fatal("closed store found a session")
		}
	}
	if got := strings.Count(logs.String(), "session lookup failed"); got != 1 {
		t.Fatalf("warnings = %d, want 1:\n%s", got, logs)
	}
	if strings.Contains(logs.String(), tok) || strings.Contains(logs.String(), HashToken(tok)) {
		t.Fatal("log leaks the token")
	}
	now = now.Add(2 * time.Minute)
	s.Active("x")
	if got := strings.Count(logs.String(), "session lookup failed"); got != 2 {
		t.Fatalf("warnings after the interval = %d, want 2", got)
	}
}

func TestMissingSessionIsNotLogged(t *testing.T) {
	s, _ := newStore(t)
	logs := captureLog(t)
	if _, ok := s.Lookup("nope"); ok {
		t.Fatal("unknown token found")
	}
	if logs.Len() != 0 {
		t.Fatalf("absent session logged: %s", logs)
	}
}

func TestRawTokenNeverStored(t *testing.T) {
	s, p := newStore(t)
	sess, tok, err := s.Register("a", "", pm, 0)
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
	// The db is closed before scanning; the -wal file is scanned too in case
	// a checkpoint did not happen.
	got, ok := s2.Lookup(tok)
	if !ok || got.ID != sess.ID || got.TokenHash != HashToken(tok) {
		t.Fatalf("lookup = %+v %v", got, ok)
	}
	if err := s2.Close(); err != nil {
		t.Fatal(err)
	}
	for _, f := range []string{p, p + "-wal"} {
		data, err := os.ReadFile(f)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(data), tok) {
			t.Fatalf("raw token found in %s", f)
		}
	}
}
