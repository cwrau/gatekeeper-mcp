package web

import (
	"net/url"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/rules"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type rememberEnv struct {
	*env
	svc  *rules.Service
	sess session.Session
}

func newRememberEnv(t *testing.T) *rememberEnv {
	t.Helper()
	svc := &rules.Service{Config: func() *policy.Config { return nil }}
	e := newEnv(t, func(c *Config) { c.Rules = svc })
	al, err := audit.Open(filepath.Join(t.TempDir(), "a", "audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	svc.Store, svc.Approvals, svc.Audit = e.store, e.m, al
	sess, _, err := e.store.Register("aoe:0123456789abcdef", "", []session.PathPair{{Container: "/w", Host: "/h"}}, 0)
	if err != nil {
		t.Fatal(err)
	}
	return &rememberEnv{env: e, svc: svc, sess: sess}
}

func (e *rememberEnv) pending(branch string) *approval.Handle {
	a := policy.Action{
		Tool: "git_push", SessionID: e.sess.ID, SessionLabel: e.sess.Label, Args: map[string]string{"branch": branch, "force": "false"},
		Facts: func(n string) (string, bool) {
			v, ok := map[string]string{"repo": "github.com/me/app", "owner": "me", "host": "github.com", "protected": "false"}[n]
			return v, ok
		},
	}
	o := e.svc.NewOffer(&policy.Config{}, e.sess, a, policy.Decision{Tier: policy.Tier2, Rememberable: true, AskedBy: "default"})
	h := e.m.ReserveMeta(e.sess.ID, 2, approval.Desc{Tool: "git_push", Facts: map[string]string{"branch": branch}}, approval.Meta{Remember: o, SessionLabel: e.sess.Label})
	h.Announce()
	return h
}

var (
	offerRE   = regexp.MustCompile(`name="offer" value="([0-9a-f]{64})"`)
	confirmRE = regexp.MustCompile(`data-begin="(/confirm/[0-9a-f]+)/begin"`)
)

func first(t *testing.T, re *regexp.Regexp, body string) string {
	t.Helper()
	m := re.FindStringSubmatch(body)
	if m == nil {
		t.Fatalf("%s not in %q", re, body)
	}
	return m[1]
}

func (b *browser) confirm(t *testing.T, a *softAuth, page string) resp {
	t.Helper()
	p := first(t, confirmRE, page)
	begin := b.postJSON(p+"/begin", "{}")
	if begin.code != 200 {
		return begin
	}
	return b.postJSON(p+"/finish", string(a.get(t, []byte(begin.body))))
}

func (b *browser) choose(t *testing.T, id string, v url.Values) resp {
	t.Helper()
	form := b.get("/p/" + id + "/remember")
	if form.code != 200 {
		t.Fatalf("form %d %q", form.code, form.body)
	}
	v.Set("csrf", csrfOf(t, form.body))
	v.Set("offer", first(t, offerRE, form.body))
	return b.postForm("/p/"+id+"/remember", v, nil)
}

func TestRememberNeedsAFreshPasskeyCheck(t *testing.T) {
	e := newRememberEnv(t)
	b, a := loggedIn(t, e.env, "laptop")
	h := e.pending("feat/x")
	if r := b.get("/p/" + h.ID); !strings.Contains(r.body, "/p/"+h.ID+"/remember") {
		t.Fatalf("no remember link: %q", r.body)
	}
	form := b.get("/p/" + h.ID + "/remember")
	for _, want := range []string{`name="who" value="session" checked`, `name="covers" value="tool" checked`, `name="where" value="repo" checked`, `value="anywhere"`, "BROAD", `value="sandboxed"`} {
		if !strings.Contains(form.body, want) {
			t.Errorf("form lacks %q", want)
		}
	}
	page := b.choose(t, h.ID, url.Values{"effect": {"allow"}, "who": {"session"}})
	if page.code != 200 || !strings.Contains(page.body, "Allow without asking") || !strings.Contains(page.body, "webauthn.js") {
		t.Fatalf("preview %d %q", page.code, page.body)
	}
	if _, ok := e.m.LookupID(h.ID); !ok {
		t.Fatal("decided before the passkey check")
	}
	if list, _ := e.svc.List(); len(list) != 0 {
		t.Fatal("stored before the passkey check")
	}
	if r := b.confirm(t, a, page.body); r.code != 200 {
		t.Fatalf("confirm %d %q", r.code, r.body)
	}
	if res := waitResult(t, h); res.Outcome != approval.Approved || res.Channel != "web:laptop" {
		t.Fatalf("%+v", res)
	}
	if list, _ := e.svc.List(); len(list) != 1 {
		t.Fatalf("rules %d", len(list))
	}
	if r := b.confirm(t, a, page.body); r.code == 200 {
		t.Fatal("a confirmation worked twice")
	}
}

func TestRememberRefusals(t *testing.T) {
	e := newRememberEnv(t)
	b, a := loggedIn(t, e.env, "laptop")
	h := e.pending("feat/x")
	page := b.choose(t, h.ID, url.Values{"effect": {"allow"}})

	other := e.browser()
	other.login(t, a, "")
	if r := other.confirm(t, a, page.body); r.code == 200 {
		t.Fatal("another web session confirmed it")
	}
	stranger := newSoftAuth(t, testHost, testOrigin)
	if r := b.confirm(t, stranger, page.body); r.code == 200 {
		t.Fatal("an unknown passkey confirmed it")
	}
	anon := e.browser()
	if r := anon.get("/p/" + h.ID + "/remember"); r.code == 200 {
		t.Fatal("form without login")
	}
	if r := anon.postForm("/p/"+h.ID+"/remember", url.Values{"effect": {"allow"}}, nil); r.code == 200 {
		t.Fatal("post without login")
	}
	if r := b.postForm("/p/"+h.ID+"/remember", url.Values{"effect": {"allow"}, "csrf": {"no"}}, nil); r.code != 403 {
		t.Fatalf("csrf: %d", r.code)
	}
	if r := b.choose(t, h.ID, url.Values{"effect": {"allow"}, "who": {"everyone"}}); r.code != 400 {
		t.Fatalf("unoffered choice: %d", r.code)
	}
	n := e.notif.waitFor(t, h.ID)
	secret := strings.TrimPrefix(n.URL, testOrigin)
	pg := anon.get(secret)
	if !strings.Contains(pg.body, `href="/p/`+h.ID+`"`) || strings.Contains(pg.body, "name=\"effect\"") {
		t.Fatalf("secret page: %q", pg.body)
	}
	anon.postForm(secret, url.Values{"decision": {"approve"}, "effect": {"allow"}}, nil)
	if _, ok := e.m.LookupID(h.ID); !ok {
		t.Fatal("secret link remembered or decided with extra fields")
	}
}

func TestRulesPageDeleteAndShorten(t *testing.T) {
	e := newRememberEnv(t)
	b, a := loggedIn(t, e.env, "laptop")
	remember := func(branch string, v url.Values) {
		h := e.pending(branch)
		if r := b.confirm(t, a, b.choose(t, h.ID, v).body); r.code != 200 {
			t.Fatalf("remember: %d %q", r.code, r.body)
		}
	}
	remember("a", url.Values{"effect": {"allow"}})
	remember("b", url.Values{"effect": {"deny"}, "until": {"forever"}, "reason": {"no"}})
	list, _ := e.svc.List()
	allow, deny := list[0].ID, list[1].ID
	page := b.get("/rules")
	if page.code != 200 || !strings.Contains(page.body, "Allow without asking") || !strings.Contains(page.body, "Refuse:") {
		t.Fatalf("rules page %d %q", page.code, page.body)
	}
	csrf := csrfOf(t, page.body)
	if r := b.postForm("/rules/"+allow+"/shorten", url.Values{"csrf": {csrf}, "date": {e.clk.Now().AddDate(0, 0, 1).Format("2006-01-02")}}, nil); r.code != 200 {
		t.Fatalf("shorten %d %q", r.code, r.body)
	}
	if r := b.postForm("/rules/"+allow+"/delete", url.Values{"csrf": {csrf}}, nil); r.code != 200 {
		t.Fatalf("delete allow %d %q", r.code, r.body)
	}
	confirm := b.postForm("/rules/"+deny+"/delete", url.Values{"csrf": {csrf}}, nil)
	if list, _ := e.svc.List(); len(list) != 1 {
		t.Fatalf("deny deleted without a passkey check: %d", len(list))
	}
	if r := b.confirm(t, a, confirm.body); r.code != 200 {
		t.Fatalf("confirm delete %d %q", r.code, r.body)
	}
	if list, _ := e.svc.List(); len(list) != 0 {
		t.Fatalf("left %d", len(list))
	}
	if r := e.browser().get("/rules"); r.code == 200 {
		t.Fatal("rules without login")
	}
}
