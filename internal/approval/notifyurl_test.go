package approval

import (
	"context"
	"fmt"
	"net/url"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestExpandNotifyURL(t *testing.T) {
	const base = "https://gate.example.com"
	for _, tc := range []struct{ name, tpl, id, secret, want string }{
		{"unset is the page URL", "", "i1", "s1", "https://gate.example.com/a/s1"},
		{"id only", "https://agent.example.com/plugins/gatekeeper/approvals/{id}", "i1", "s1", "https://agent.example.com/plugins/gatekeeper/approvals/i1"},
		{"secret", "{base}/a/{secret}", "i1", "s1", "https://gate.example.com/a/s1"},
		{"all placeholders", "{base}/x/{id}?s={secret}&i={id}", "i1", "s1", "https://gate.example.com/x/i1?s=s1&i=i1"},
		{"base only", "{base}", "i1", "s1", "https://gate.example.com"},
		{"escaping", "https://a.example.com/{id}/{secret}", "a/b c?#", "x%y/z", "https://a.example.com/a%2Fb%20c%3F%23/x%25y%2Fz"},
		{"values are not re-expanded", "https://a.example.com/{id}/{secret}", "{secret}", "{id}", "https://a.example.com/%7Bsecret%7D/%7Bid%7D"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := ExpandNotifyURL(tc.tpl, base+"/", tc.id, tc.secret); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestValidateNotifyURLTemplate(t *testing.T) {
	const base = "https://gate.example.com"
	for _, ok := range []string{
		"", "{base}/a/{secret}", "https://agent.example.com/plugins/gatekeeper/approvals/{id}",
		"http://127.0.0.1:9/{id}", "{base}", "https://a.example.com/p?id={id}&s={secret}#{id}",
		"https://a.example.com/{id}{secret}",
	} {
		if err := ValidateNotifyURLTemplate(ok, base); err != nil {
			t.Errorf("%q rejected: %v", ok, err)
		}
	}
	for _, bad := range []struct{ tpl, want string }{
		{"https://a.example.com/{nope}", "{nope}"},
		{"https://a.example.com/{ID}", "{ID}"},
		{"https://a.example.com/{}", "{}"},
		{"https://a.example.com/{id", "unterminated"},
		{"https://a.example.com/id}", "unmatched"},
		{"https://a.example.com/{{id}}", "placeholder"},
		{"https://a.example.com/a b", "whitespace"},
		{"https://a.example.com/a\tb", "whitespace"},
		{"https://a.example.com/a\nb", "whitespace"},
		{"https://a.example.com/a\x00b", "control"},
		{"https://a.example.com/a‮b", "control"},
		{"agent.example.com/{id}", "http(s)"},
		{"ftp://a.example.com/{id}", "http(s)"},
		{"javascript:alert({id})", "http(s)"},
		{"https:///{id}", "http(s)"},
		{"/a/{id}", "http(s)"},
		{"https://{id}.example.com/", "host"},
		{"https://{secret}.example.com/", "host"},
		{"https://a.example.com@{id}/", "host"},
		{"https://{id}@a.example.com/", "host"},
		{"{id}://a.example.com/", "host"},
		{"https://a.example.com\\{id}", "http(s)"},
		{"https://a.example.com%2F{id}", "http(s)"},
		{"https://a.example.com:{id}/", "host"},
	} {
		err := ValidateNotifyURLTemplate(bad.tpl, base)
		if err == nil {
			t.Errorf("%q accepted", bad.tpl)
			continue
		}
		if !strings.Contains(err.Error(), "approval.notify_url_template") || !strings.Contains(err.Error(), bad.want) {
			t.Errorf("%q: error %q lacks key name or %q", bad.tpl, err, bad.want)
		}
	}
}

func TestNotificationURLFollowsTemplate(t *testing.T) {
	for _, tc := range []struct {
		name, tpl string
		check     func(t *testing.T, n Notification)
	}{
		{"unset", "", func(t *testing.T, n Notification) {
			if !strings.HasPrefix(n.URL, "https://g/a/") || n.URL == "https://g/a/" {
				t.Fatalf("url = %q", n.URL)
			}
		}},
		{"id only", "https://agent.example.com/p/{id}", func(t *testing.T, n Notification) {
			if want := "https://agent.example.com/p/" + n.ID; n.URL != want {
				t.Fatalf("url = %q, want %q", n.URL, want)
			}
		}},
		{"base and secret", "{base}/a/{secret}", func(t *testing.T, n Notification) {
			if !strings.HasPrefix(n.URL, "https://g/a/") || n.URL == "https://g/a/" {
				t.Fatalf("url = %q", n.URL)
			}
		}},
		{"base only", "{base}/z/{id}", func(t *testing.T, n Notification) {
			if want := "https://g/z/" + n.ID; n.URL != want {
				t.Fatalf("url = %q, want %q", n.URL, want)
			}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fn := &fakeNotifier{}
			m := NewManager(time.Minute, "https://g/", fn)
			mustSetTemplate(t, m, tc.tpl)
			h := m.Create("s1", 2, desc())
			n := fn.last(t)
			if n.ID != h.ID {
				t.Fatalf("id = %q", n.ID)
			}
			tc.check(t, n)
		})
	}
}

// The page secret must stay out of a notification whose template omits {secret}.
func TestTemplateWithoutSecretDoesNotCarryTheCapability(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Minute, "https://g", fn)
	mustSetTemplate(t, m, "https://agent.example.com/p/{id}")
	h := m.Create("s1", 2, desc())
	n := fn.last(t)
	if secret := secretFor(t, m, h.ID); strings.Contains(n.URL, secret) || n.URL != "https://agent.example.com/p/"+h.ID {
		t.Fatalf("url %q carries the page secret or is wrong", n.URL)
	}
}

func secretFor(t *testing.T, m *Manager, id string) string {
	t.Helper()
	m.mu.Lock()
	defer m.mu.Unlock()
	p := m.byID[id]
	if p == nil || p.secret == "" {
		t.Fatalf("no pending %s", id)
	}
	return p.secret
}

func TestTemplatedURLIsRedactedInNotifierErrors(t *testing.T) {
	for _, tc := range []struct {
		name, tpl string
		secret    bool // template carries the page secret
	}{
		{"secret in url", "https://agent.example.com/p/{id}?k={secret}", true},
		{"secret in path", "{base}/a/{secret}", true},
		{"no secret", "https://agent.example.com/p/{id}", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			logs := captureSlog(t)
			var mu sync.Mutex
			var got []Notification
			m := NewManager(time.Minute, "https://g", funcNotifier(func(_ context.Context, n Notification) error {
				mu.Lock()
				got = append(got, n)
				mu.Unlock()
				return fmt.Errorf("delivery to %s failed", n.URL)
			}))
			mustSetTemplate(t, m, tc.tpl)
			m.Create("s1", 2, desc())
			waitFor(t, "notify failure log", func() bool { return strings.Contains(logs.String(), "approval notification failed") })
			mu.Lock()
			notifURL := got[0].URL
			mu.Unlock()
			if strings.Contains(logs.String(), notifURL) || strings.Contains(logs.String(), "agent.example.com/p/") {
				t.Fatalf("templated URL leaked into logs: %s", logs)
			}
			if !strings.Contains(logs.String(), "[redacted]") {
				t.Fatalf("no redaction marker: %s", logs)
			}
			if tc.secret {
				if s := secretFor(t, m, got[0].ID); strings.Contains(logs.String(), s) || !strings.Contains(notifURL, s) {
					t.Fatalf("secret %q leaked or missing from url %q: %s", s, notifURL, logs)
				}
			}
		})
	}
}

func mustSetTemplate(t *testing.T, m *Manager, tpl string) {
	t.Helper()
	if err := m.SetNotifyURLTemplate(tpl); err != nil {
		t.Fatal(err)
	}
}

// A notifier may echo only the secret or a piece of the URL, not the whole URL.
func TestSecretRedactedWhenNotifierEchoesOnlyTheSecret(t *testing.T) {
	for name, echo := range map[string]func(secret string) string{
		"raw secret":     func(s string) string { return s },
		"escaped secret": func(s string) string { return url.PathEscape(s) },
	} {
		t.Run(name, func(t *testing.T) {
			logs := captureSlog(t)
			var m *Manager
			m = NewManager(time.Minute, "https://g", funcNotifier(func(_ context.Context, n Notification) error {
				m.mu.Lock()
				s := m.byID[n.ID].secret
				m.mu.Unlock()
				return fmt.Errorf("bad credential %s", echo(s))
			}))
			mustSetTemplate(t, m, "https://agent.example.com/p/{id}?k={secret}")
			h := m.Create("s1", 2, desc())
			waitFor(t, "notify failure log", func() bool { return strings.Contains(logs.String(), "approval notification failed") })
			if s := secretFor(t, m, h.ID); strings.Contains(logs.String(), s) {
				t.Fatalf("secret leaked: %s", logs)
			}
		})
	}
}

func TestSetNotifyURLTemplateRejectsInvalidAndKeepsThePrevious(t *testing.T) {
	fn := &fakeNotifier{}
	m := NewManager(time.Minute, "https://g", fn)
	mustSetTemplate(t, m, "https://agent.example.com/p/{id}")
	if err := m.SetNotifyURLTemplate("https://agent.example.com/{bogus}"); err == nil {
		t.Fatal("invalid template accepted")
	}
	h := m.Create("s1", 2, desc())
	if n := fn.last(t); n.URL != "https://agent.example.com/p/"+h.ID {
		t.Fatalf("url = %q, previous template not kept", n.URL)
	}
}
