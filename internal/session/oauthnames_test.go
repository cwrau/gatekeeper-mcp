package session

import (
	"encoding/json"
	"maps"
	"testing"
	"time"
)

func TestStoredLoginsGetTheOneNameTheyAreRegisteredUnder(t *testing.T) {
	s, p := newStore(t)
	for _, resource := range []string{"https://one.example.com/mcp", "https://two.example.com/mcp", "https://none.example.com/mcp"} {
		if err := s.PutOAuthToken(OAuthToken{Resource: resource, Issuer: "i", ClientID: "c", AccessToken: "a"}); err != nil {
			t.Fatal(err)
		}
	}
	def := func(url string) StoredUpstream {
		return StoredUpstream{Definition: json.RawMessage(`{"type":"http","url":"` + url + `"}`), Hash: url}
	}
	sess, _, err := s.Register("a", "default", pm, 0)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.SetUpstreams(sess.ID, map[string]StoredUpstream{
		"one": def("https://ONE.example.com:443/mcp/"), "two": def("https://two.example.com/mcp"),
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO host_upstreams (host, name, definition, definition_hash, updated_at) VALUES ('h', 'other', ?, 'h', 0)`, []byte(def("https://two.example.com/mcp").Definition)); err != nil {
		t.Fatal(err)
	}
	old, _, err := s.Register("old", "default", pm, time.Nanosecond)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`INSERT INTO upstreams (session_id, name, definition, definition_hash, updated_at) VALUES (?, 'stale', ?, 's', 0)`, old.ID, []byte(def("https://one.example.com/mcp").Definition)); err != nil {
		t.Fatal(err)
	}
	if err := s.SetUpstreams(sess.ID, map[string]StoredUpstream{
		"one":    def("https://ONE.example.com:443/mcp/"),
		"two":    def("https://two.example.com/mcp"),
		"off":    {Definition: json.RawMessage(`{"type":"http","url":"https://one.example.com/mcp","auth":"none"}`), Hash: "off"},
		"static": {Definition: json.RawMessage(`{"type":"http","url":"https://one.example.com/mcp","headers":{"authorization":"x"}}`), Hash: "static"},
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.db.Exec(`DROP TABLE oauth_names; UPDATE meta SET value = '9' WHERE key = 'schema_version'`); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	s, err = Open(p)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	got, err := s.OAuthNames()
	want := map[string]string{"https://one.example.com/mcp": "one", "https://two.example.com/mcp": "", "https://none.example.com/mcp": ""}
	if err != nil || !maps.Equal(got, want) {
		t.Fatalf("names %v %v", got, err)
	}
}

func TestAnOAuthNameIsReplacedAndRemoved(t *testing.T) {
	s, _ := newStore(t)
	const u = "https://one.example.com/mcp"
	for _, name := range []string{"first", "second"} {
		if err := s.BindOAuthName(u, name); err != nil {
			t.Fatal(err)
		}
	}
	if got, _ := s.OAuthNames(); got[u] != "second" {
		t.Fatalf("names %v", got)
	}
	if had, err := s.UnbindOAuthName(u); err != nil || !had {
		t.Fatal(err)
	}
	if got, _ := s.OAuthNames(); len(got) != 0 {
		t.Fatalf("names %v", got)
	}
}
