package browserrelay

import (
	"errors"
	"strings"
	"testing"
)

const issuer = "https://issuer.example.com"

func authURL(extra string) string {
	return issuer + "/auth?client_id=kubernetes&response_type=code&redirect_uri=http%3A%2F%2Flocalhost%3A18000&state=st4te&code_challenge=abc&code_challenge_method=S256" + extra
}

func TestParseLoginRelay(t *testing.T) {
	l, err := ParseLogin(authURL(""), []string{issuer})
	if err != nil {
		t.Fatal(err)
	}
	if l.Mode != ModeRelay || l.Host != "issuer.example.com" || l.ClientID != "kubernetes" || l.State != "st4te" ||
		l.CallbackHost != "localhost" || l.CallbackPort != 18000 || l.CallbackPath != "/" || l.Origin != issuer {
		t.Fatalf("got %+v", l)
	}
}

func TestParseLoginOpenOnly(t *testing.T) {
	l, err := ParseLogin(issuer+"/device?user_code=ABCD-EFGH", []string{issuer})
	if err != nil {
		t.Fatal(err)
	}
	if l.Mode != ModeOpenOnly || l.Host != "issuer.example.com" {
		t.Fatalf("got %+v", l)
	}
}

func TestParseLoginRefusals(t *testing.T) {
	long := authURL("&x=" + strings.Repeat("a", maxURL))
	for name, raw := range map[string]string{
		"http":              strings.Replace(authURL(""), "https://", "http://", 1),
		"other origin":      strings.Replace(authURL(""), "issuer.example.com", "evil.example.com", 1),
		"suffix origin":     strings.Replace(authURL(""), "issuer.example.com", "issuer.example.com.evil.example", 1),
		"userinfo":          strings.Replace(authURL(""), "https://", "https://u@", 1),
		"too long":          long,
		"control":           authURL("&x=a\nb"),
		"space":             authURL("&x=a b"),
		"no pkce":           strings.Replace(authURL(""), "&code_challenge_method=S256", "", 1),
		"plain pkce":        strings.Replace(authURL(""), "S256", "plain", 1),
		"no challenge":      strings.Replace(authURL(""), "&code_challenge=abc", "", 1),
		"no state":          strings.Replace(authURL(""), "&state=st4te", "", 1),
		"two states":        authURL("&state=other"),
		"no client":         strings.Replace(authURL(""), "client_id=kubernetes&", "", 1),
		"implicit":          strings.Replace(authURL(""), "response_type=code", "response_type=token", 1),
		"remote redirect":   strings.Replace(authURL(""), "localhost%3A18000", "evil.example%3A18000", 1),
		"https redirect":    strings.Replace(authURL(""), "http%3A%2F%2Flocalhost", "https%3A%2F%2Flocalhost", 1),
		"no port":           strings.Replace(authURL(""), "%3A18000", "", 1),
		"two redirects":     authURL("&redirect_uri=http%3A%2F%2Flocalhost%3A1"),
		"redirect fragment": strings.Replace(authURL(""), "18000", "18000%23x", 1),
		"0.0.0.0 redirect":  strings.Replace(authURL(""), "localhost", "0.0.0.0", 1),
		"port padded":       strings.Replace(authURL(""), "18000", "018000", 1),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := ParseLogin(raw, []string{issuer}); !errors.Is(err, ErrRefused) {
				t.Fatalf("want refusal, got %v", err)
			}
		})
	}
}

func TestNormalizeOrigin(t *testing.T) {
	for in, want := range map[string]string{
		"https://Issuer.Example.com":      "https://issuer.example.com",
		"https://issuer.example.com/":     "https://issuer.example.com",
		"https://issuer.example.com:443":  "https://issuer.example.com",
		"https://issuer.example.com:8443": "https://issuer.example.com:8443",
	} {
		got, err := NormalizeOrigin(in)
		if err != nil || got != want {
			t.Errorf("%s: got %q, %v", in, got, err)
		}
	}
	for _, in := range []string{"http://issuer.example.com", "https://issuer.example.com/auth", "https://u@issuer.example.com", "https://issuer.example.com?x=1", "issuer.example.com", "https://issuer.example.com:0"} {
		if _, err := NormalizeOrigin(in); err == nil {
			t.Errorf("%s: want error", in)
		}
	}
}

func TestParseLoginDefaultPortMatches(t *testing.T) {
	raw := strings.Replace(authURL(""), "issuer.example.com", "issuer.example.com:443", 1)
	if _, err := ParseLogin(raw, []string{issuer}); err != nil {
		t.Fatal(err)
	}
}

func TestParseLoopback(t *testing.T) {
	for raw, want := range map[string]bool{
		"http://localhost:18000/":         true,
		"http://127.0.0.1:18000":          true,
		"http://[::1]:18000/cb?code=x":    true,
		"http://localhost/":               false,
		"https://localhost:18000/":        false,
		"http://example.com:18000/":       false,
		"http://u@localhost:18000/":       false,
		"http://localhost:70000/":         false,
		"http://127.0.0.2:18000/":         false,
		"http://localhost:18000/#frag":    false,
		"http://localhost.:18000/":        false,
		"http://localhost:18000/%zz":      false,
		"http://localhost:18000/?a=%zz":   false,
		"http://localhost:18000/\x01path": false,
	} {
		if _, ok := parseLoopback(raw); ok != want {
			t.Errorf("%q: got %v want %v", raw, ok, want)
		}
	}
}

func TestOpenableURL(t *testing.T) {
	for raw, want := range map[string]bool{
		"https://example.com/x":   true,
		"http://localhost:1/":     true,
		"file:///etc/passwd":      false,
		"-h":                      false,
		"mailto:a@example.com":    false,
		"https://u@example.com/":  false,
		"javascript:alert(1)":     false,
		"https://example.com/a b": false,
	} {
		if got := OpenableURL(raw); got != want {
			t.Errorf("%q: got %v want %v", raw, got, want)
		}
	}
}
