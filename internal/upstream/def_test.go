package upstream

import (
	"strings"
	"testing"
)

func TestParseDefKinds(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		kind Kind
	}{
		{"stdio default", `{"command":"npx","args":["-y","x"],"env":{"TOKEN":"t"}}`, KindStdio},
		{"stdio explicit", `{"type":"stdio","command":"c"}`, KindStdio},
		{"http", `{"type":"http","url":"https://e.example/mcp","headers":{"Authorization":"Bearer t"}}`, KindHTTP},
		{"sse", `{"type":"sse","url":"http://e.example/sse"}`, KindSSE},
	}
	for _, tc := range cases {
		d, err := ParseDef([]byte(tc.raw))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if d.Kind() != tc.kind {
			t.Errorf("%s: kind = %v, want %v", tc.name, d.Kind(), tc.kind)
		}
	}
}

func TestParseDefRejects(t *testing.T) {
	long := strings.Repeat("a", 5000)
	bad := map[string]string{
		"not an object":          `[1]`,
		"trailing data":          `{"command":"c"} {"command":"d"}`,
		"unknown field":          `{"command":"c","bogus":1}`,
		"stdio without command":  `{"type":"stdio"}`,
		"stdio with url":         `{"command":"c","url":"https://x"}`,
		"stdio with headers":     `{"command":"c","headers":{"a":"b"}}`,
		"http without url":       `{"type":"http"}`,
		"http with command":      `{"type":"http","url":"https://x","command":"c"}`,
		"http with env":          `{"type":"http","url":"https://x","env":{"A":"b"}}`,
		"bad url scheme":         `{"type":"http","url":"ftp://x"}`,
		"url without host":       `{"type":"http","url":"https://"}`,
		"unknown type":           `{"type":"ws","url":"https://x"}`,
		"env key with equals":    `{"command":"c","env":{"A=B":"v"}}`,
		"env key empty":          `{"command":"c","env":{"":"v"}}`,
		"env value with NUL":     "{\"command\":\"c\",\"env\":{\"A\":\"v\\u0000\"}}",
		"header with newline":    `{"type":"http","url":"https://x","headers":{"A":"b\nc"}}`,
		"header name with space": `{"type":"http","url":"https://x","headers":{"A B":"c"}}`,
		"command too long":       `{"command":"` + long + `"}`,
		"too many args":          `{"command":"c","args":[` + strings.Repeat(`"a",`, 300) + `"a"]}`,
	}
	for name, raw := range bad {
		if _, err := ParseDef([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParseDefErrorsNeverContainValues(t *testing.T) {
	const secret = "S3CRET-VALUE"
	bad := []string{
		`{"type":"http","url":"https://` + secret + `","command":"c"}`,
		`{"command":"c","env":{"A=B":"` + secret + `"}}`,
		`{"type":"http","url":"ftp://` + secret + `"}`,
		`{"type":"http","url":"https://x","headers":{"A B":"` + secret + `"}}`,
		`{"command":"c","url":"` + secret + `"}`,
		`{"bogus":"` + secret + `"}`,
	}
	for _, raw := range bad {
		_, err := ParseDef([]byte(raw))
		if err == nil {
			t.Errorf("accepted %q", raw)
			continue
		}
		if strings.Contains(err.Error(), secret) {
			t.Errorf("error leaks a value: %v", err)
		}
	}
}

func TestCanonicalAndHashAreStable(t *testing.T) {
	a, _ := ParseDef([]byte(`{"command":"c","env":{"B":"2","A":"1"},"args":["x"]}`))
	b, _ := ParseDef([]byte(`{"type":"stdio","args":["x"],"command":"c","env":{"A":"1","B":"2"}}`))
	if string(a.Canonical()) != string(b.Canonical()) || a.Hash() != b.Hash() {
		t.Fatalf("equivalent definitions differ:\n%s\n%s", a.Canonical(), b.Canonical())
	}
	c, _ := ParseDef([]byte(`{"command":"c","env":{"A":"1","B":"3"},"args":["x"]}`))
	if a.Hash() == c.Hash() {
		t.Fatal("a changed secret must change the hash")
	}
	if len(a.Hash()) != 64 {
		t.Fatalf("hash = %q", a.Hash())
	}
}

func TestParseDefRejectsControlCharsInHeaderValues(t *testing.T) {
	for name, v := range map[string]string{"SOH": `\u0001`, "DEL": `\u007f`, "CR": `\r`, "LF": `\n`, "NUL": `\u0000`, "ESC": `\u001b`} {
		raw := `{"type":"http","url":"https://x","headers":{"A":"b` + v + `c"}}`
		if _, err := ParseDef([]byte(raw)); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
	if _, err := ParseDef([]byte(`{"type":"http","url":"https://x","headers":{"A":"b\tc"}}`)); err != nil {
		t.Errorf("HTAB rejected: %v", err)
	}
}

func TestParseDefRejectsBrowserRelayEnv(t *testing.T) {
	for _, k := range []string{"BROWSER", "XDG_CURRENT_DESKTOP", "XDG_UTILS_OVERRIDE_DE", "GATEKEEPER_BROWSER_SOCKET", "GATEKEEPER_BROWSER_DISPLAY"} {
		if _, err := ParseDef([]byte(`{"command":"c","env":{"` + k + `":"x"}}`)); err == nil {
			t.Errorf("%s accepted in a definition's env", k)
		}
	}
	if _, err := ParseDef([]byte(`{"command":"c","env":{"DISPLAY":":0"}}`)); err != nil {
		t.Errorf("DISPLAY refused: %v", err)
	}
}

func TestParseDefOAuth(t *testing.T) {
	cases := []struct {
		name string
		raw  string
		mode AuthMode
	}{
		{"http without headers is auto", `{"type":"http","url":"https://e.example/mcp"}`, AuthAuto},
		{"explicit auto", `{"type":"http","url":"https://e.example/mcp","auth":"auto"}`, AuthAuto},
		{"static Authorization header disables auto", `{"type":"http","url":"https://e.example/mcp","headers":{"authorization":"Bearer t"}}`, AuthNone},
		{"other headers keep auto", `{"type":"http","url":"https://e.example/mcp","headers":{"X-Team":"a"}}`, AuthAuto},
		{"explicit none", `{"type":"sse","url":"https://e.example/sse","auth":"none"}`, AuthNone},
		{"explicit oauth with client", `{"type":"http","url":"https://e.example/mcp","auth":"oauth","oauth":{"client_id":"c","client_secret":"s","scope":"a b"}}`, AuthOAuth},
		{"oauth block alone", `{"type":"http","url":"https://e.example/mcp","oauth":{"client_id":"c"}}`, AuthAuto},
		{"stdio", `{"command":"c"}`, AuthNone},
	}
	for _, tc := range cases {
		d, err := ParseDef([]byte(tc.raw))
		if err != nil {
			t.Errorf("%s: %v", tc.name, err)
			continue
		}
		if d.AuthMode() != tc.mode {
			t.Errorf("%s: mode %v, want %v", tc.name, d.AuthMode(), tc.mode)
		}
	}
	bad := map[string]string{
		"unknown auth":              `{"type":"http","url":"https://x","auth":"basic"}`,
		"auth on stdio":             `{"command":"c","auth":"oauth"}`,
		"oauth block on stdio":      `{"command":"c","oauth":{"client_id":"c"}}`,
		"oauth block with none":     `{"type":"http","url":"https://x","auth":"none","oauth":{"client_id":"c"}}`,
		"oauth with static auth":    `{"type":"http","url":"https://x","auth":"oauth","headers":{"Authorization":"Bearer t"}}`,
		"secret without client":     `{"type":"http","url":"https://x","oauth":{"client_secret":"s"}}`,
		"client id with newline":    `{"type":"http","url":"https://x","oauth":{"client_id":"a\nb"}}`,
		"unknown oauth field":       `{"type":"http","url":"https://x","oauth":{"redirect_uri":"https://y"}}`,
		"oauth over plain http url": `{"type":"http","url":"http://x","auth":"oauth"}`,
	}
	for name, raw := range bad {
		if _, err := ParseDef([]byte(raw)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestOAuthFieldsKeepOldHashes(t *testing.T) {
	d, err := ParseDef([]byte(`{"type":"http","url":"https://e.example/mcp"}`))
	if err != nil {
		t.Fatal(err)
	}
	if got := string(d.Canonical()); got != `{"type":"http","url":"https://e.example/mcp"}` {
		t.Fatalf("canonical %s", got)
	}
}
