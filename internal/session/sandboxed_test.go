package session

import (
	"database/sql"
	"encoding/json"
	"net/url"
	"os"
	"path/filepath"
	"testing"
)

func TestRegisterIsSandboxed(t *testing.T) {
	s, _ := newStore(t)
	sess, tok, err := s.Register("a", "", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	if !sess.Sandboxed() {
		t.Fatal("Register must return a sandboxed session")
	}
	got, ok := s.Lookup(tok)
	if !ok || !got.Sandboxed() {
		t.Fatalf("stored session not sandboxed: %+v %v", got, ok)
	}
}

func TestRegisterUnsandboxedPersists(t *testing.T) {
	s, p := newStore(t)
	sess, tok, err := s.RegisterUnsandboxed("host", "", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	if sess.Sandboxed() {
		t.Fatal("RegisterUnsandboxed returned a sandboxed session")
	}
	if got, ok := s.Lookup(tok); !ok || got.Sandboxed() {
		t.Fatalf("lookup: %+v %v", got, ok)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s2, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s2.Close() }()
	got, ok := s2.Lookup(tok)
	if !ok || got.Sandboxed() {
		t.Fatalf("after reopen: %+v %v", got, ok)
	}
	list := s2.List()
	if len(list) != 1 || list[0].Sandboxed() {
		t.Fatalf("list: %+v", list)
	}
}

func TestRegisterUnsandboxedValidates(t *testing.T) {
	s, _ := newStore(t)
	if _, _, err := s.RegisterUnsandboxed("", "", pm, 0); err == nil {
		t.Fatal("empty label accepted")
	}
	if _, _, err := s.RegisterUnsandboxed("a", "", nil, 0); err == nil {
		t.Fatal("empty path map accepted")
	}
}

func TestHostSessionsAreSandboxed(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.AddHost("example-host"); err != nil {
		t.Fatal(err)
	}
	sess, _, err := s.RegisterForHost("example-host", "r", "", 0)
	if err != nil {
		t.Fatal(err)
	}
	got, ok := s.Get(sess.ID)
	if !ok || !got.Sandboxed() || !sess.Sandboxed() {
		t.Fatalf("host session not sandboxed: %+v %v", got, ok)
	}
}

func TestSandboxedColumnDefaultsToTrue(t *testing.T) {
	s, _ := newStore(t)
	if _, err := s.db.Exec(`INSERT INTO sessions (id, label, token_hash, created_at) VALUES ('raw1', 'raw', 'hash-raw', 1)`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO session_paths (session_id, ord, container, host) VALUES ('raw1', 0, '/w', '/home/u/proj')`); err != nil {
		t.Fatal(err)
	}
	got, ok := s.Get("raw1")
	if !ok || !got.Sandboxed() {
		t.Fatalf("row without the column value must read as sandboxed: %+v %v", got, ok)
	}
}

func TestOpenMigratesV5DBRowsToSandboxed(t *testing.T) {
	s, p := newStore(t)
	if _, err := s.db.Exec(`ALTER TABLE sessions DROP COLUMN sandboxed`); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`UPDATE meta SET value = '5' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	dsn := (&url.URL{Scheme: "file", Path: p}).String()
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		t.Fatal(err)
	}
	for _, q := range []string{
		`INSERT INTO sessions (id, label, token_hash, profile, created_at) VALUES ('old1', 'old', 'hash-old', 'strict', 1)`,
		`INSERT INTO session_paths (session_id, ord, container, host) VALUES ('old1', 0, '/workspace', '/home/u/proj')`,
	} {
		if _, err := db.Exec(q); err != nil {
			t.Fatal(err)
		}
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
		var raw int
		if err := s.db.QueryRow(`SELECT sandboxed FROM sessions WHERE id = 'old1'`).Scan(&raw); err != nil || raw != 1 {
			t.Fatalf("round %d: raw column %d %v", round, raw, err)
		}
		got, ok := s.Get("old1")
		if !ok || !got.Sandboxed() || got.Profile != "strict" {
			t.Fatalf("round %d: %+v %v", round, got, ok)
		}
		if err := s.Close(); err != nil {
			t.Fatal(err)
		}
	}
}

func TestImportLegacySessionsAreSandboxed(t *testing.T) {
	s, _ := newStore(t)
	legacy := filepath.Join(t.TempDir(), "sessions.json")
	data, err := json.Marshal([]map[string]any{{
		"id": "leg1", "label": "l", "token_hash": "h1",
		"path_map": []map[string]string{{"container": "/w", "host": "/home/u/proj"}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(legacy, data, 0o600); err != nil {
		t.Fatal(err)
	}
	if n, err := s.ImportLegacy(legacy); err != nil || n != 1 {
		t.Fatalf("%d %v", n, err)
	}
	got, ok := s.Get("leg1")
	if !ok || !got.Sandboxed() {
		t.Fatalf("%+v %v", got, ok)
	}
}
