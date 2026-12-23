package web

import (
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/go-webauthn/webauthn/protocol"
	"github.com/go-webauthn/webauthn/webauthn"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/rules"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	rulesPath  = "/rules"
	maxStepUps = 16
)

type stepUp struct {
	session string
	expires time.Time
	data    *webauthn.SessionData
	run     func(credential string) (string, error)
}

func init() {
	template.Must(pages.New("remember").Parse(head + `<h1>Remember this choice: {{.Tool}}</h1>
<form method="post">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<input type="hidden" name="offer" value="{{.Offer}}">
{{range .Groups}}<fieldset><legend>{{.Title}}</legend>
{{$id := .ID}}{{$def := .Default}}{{range .Options}}<p><label><input type="radio" name="{{$id}}" value="{{.ID}}"{{if eq .ID $def}} checked{{end}}> {{if .Broad}}<strong>⚠ BROAD:</strong> {{end}}{{.Label}}</label></p>
{{end}}</fieldset>
{{end}}{{if .Args}}<fieldset><legend>Arguments to hold fixed (only for "the ticked arguments fixed")</legend>
{{range .Args}}<p><label><input type="checkbox" name="fix" value="{{.Name}}"> {{.Shown}}</label></p>
{{end}}</fieldset>
{{end}}<p><label>Date, for "until the end of a date" <input type="date" name="date"></label></p>
<p><label>Reason shown to the agent (refuse only) <input name="reason" maxlength="200"></label></p>
{{if .Allow}}<button name="effect" value="allow">Preview: always ALLOW</button>{{else}}<p>The policy rule that asked does not allow remembering an approval.</p>{{end}}
<button name="effect" value="deny">Preview: always REFUSE</button>
</form>
<p><a href="/p/{{.ID}}">Back, decide just this once</a></p>
</body></html>
`))
	template.Must(pages.New("stepup").Parse(head + `<h1>{{.Title}}</h1>
<p>{{if .Broad}}<strong>⚠ </strong>{{end}}{{.Text}}</p>
<div id="ceremony" data-mode="login" data-begin="{{.Begin}}" data-finish="{{.Finish}}"><button id="go" type="button">Confirm with passkey</button></div>
<p id="status" role="status"></p>
<p><a href="{{.Back}}">Cancel</a></p>
<script src="/static/webauthn.js"></script>
</body></html>
`))
	template.Must(pages.New("rules").Parse(head + `<h1>Remembered rules</h1>
{{$csrf := .CSRF}}{{if .Rules}}<ul>{{range .Rules}}<li><p>{{if .Broad}}<strong>⚠ </strong>{{end}}{{.Text}}</p>
<p>Created {{.Created}}{{if .Expires}}, ends {{.Expires}}{{end}}, used {{.Uses}} times{{if .LastUsed}}, last {{.LastUsed}}{{end}}{{if .Inactive}}, <strong>inactive: {{.Inactive}}</strong>{{end}}</p>
<form method="post" action="/rules/{{.ID}}/delete"><input type="hidden" name="csrf" value="{{$csrf}}"><button>Delete</button></form>
{{if .Allow}}<form method="post" action="/rules/{{.ID}}/shorten"><input type="hidden" name="csrf" value="{{$csrf}}"><label>End earlier, at the end of <input type="date" name="date"></label> <button>Shorten</button></form>{{end}}
</li>{{end}}</ul>{{else}}<p>None.</p>{{end}}
<p><a href="/">Back to the inbox</a></p>
</body></html>
`))
}

func (s *Server) formPost(w http.ResponseWriter, r *http.Request) (webSession, url.Values, bool) {
	ws, ok := s.authenticate(r)
	if !ok {
		plain(w, http.StatusUnauthorized, "login required")
		return ws, nil, false
	}
	if !s.originOK(r) {
		plain(w, http.StatusForbidden, "forbidden")
		return ws, nil, false
	}
	body, ok := readBody(w, r, "application/x-www-form-urlencoded", maxJSONBody)
	if !ok {
		return ws, nil, false
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		plain(w, http.StatusBadRequest, "bad request")
		return ws, nil, false
	}
	if len(vals["csrf"]) != 1 || !csrfOK(ws, vals["csrf"][0]) {
		plain(w, http.StatusForbidden, "forbidden")
		return ws, nil, false
	}
	delete(vals, "csrf")
	return ws, vals, true
}

func parseChoice(vals url.Values) (policy.Choice, string, bool) {
	var c policy.Choice
	offer := ""
	fields := map[string]*string{
		"effect": &c.Effect, "who": &c.Who, "covers": &c.Covers, "match": &c.Match, "where": &c.Where,
		"until": &c.Until, "date": &c.Date, "then": &c.Then, "reason": &c.Reason, "offer": &offer,
	}
	for k, v := range vals {
		if k == "fix" {
			c.Fix = v
			continue
		}
		dst, ok := fields[k]
		if !ok || len(v) != 1 {
			return c, "", false
		}
		*dst = v[0]
	}
	if c.Effect == policy.EffectDeny {
		c.Then = ""
	} else {
		c.Reason = ""
	}
	return c, offer, true
}

type shownArg struct {
	Name  string
	Shown template.HTML
}

func (s *Server) serveRememberForm(w http.ResponseWriter, r *http.Request, id string) {
	ws, ok := s.authenticate(r)
	if !ok {
		loginOrBounce(w, r, "/p/"+id+"/remember")
		return
	}
	o, v, ok := s.cfg.Rules.Offer(id)
	if !ok {
		notFound(w)
		return
	}
	type option struct {
		ID    string
		Label template.HTML
		Broad bool
	}
	type group struct {
		ID, Title, Default string
		Options            []option
	}
	var groups []group
	for _, g := range o.Groups {
		out := group{ID: g.ID, Title: g.Title, Default: g.Default}
		for _, x := range g.Options {
			out.Options = append(out.Options, option{x.ID, approval.InlineHTML(x.Label), x.Broad})
		}
		groups = append(groups, out)
	}
	var args []shownArg
	for _, a := range o.Args {
		args = append(args, shownArg{a.Name, approval.InlineHTML(a.Name + " = " + a.Value)})
	}
	render(w, "remember", map[string]any{
		"Title": "Remember this choice", "ID": v.ID, "Tool": approval.InlineHTML(v.Desc.Tool), "CSRF": ws.csrf,
		"Offer": o.Hash(), "Groups": groups, "Args": args, "Allow": o.Allow,
	}, false)
}

func (s *Server) newStepUp(ws webSession, run func(string) (string, error)) (string, bool) {
	id := hexToken()
	now := s.now()
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, v := range s.stepUps {
		if !now.Before(v.expires) || v.session == ws.csrf {
			delete(s.stepUps, k)
		}
	}
	if len(s.stepUps) >= maxStepUps {
		return "", false
	}
	s.stepUps[id] = &stepUp{session: ws.csrf, expires: now.Add(loginTTL), run: run}
	return id, true
}

func (s *Server) renderStepUp(w http.ResponseWriter, ws webSession, title, text, back string, broad bool, run func(string) (string, error)) {
	id, ok := s.newStepUp(ws, run)
	if !ok {
		plain(w, http.StatusServiceUnavailable, "too many confirmations in progress")
		return
	}
	render(w, "stepup", map[string]any{
		"Title": title, "Text": approval.InlineHTML(text), "Broad": broad, "Back": back,
		"Begin": "/confirm/" + id + "/begin", "Finish": "/confirm/" + id + "/finish",
	}, true)
}

func rememberError(w http.ResponseWriter, err error) {
	var invalid *rules.InvalidError
	switch {
	case errors.As(err, &invalid), errors.Is(err, rules.ErrTooMany), errors.Is(err, rules.ErrNotShorter):
		plain(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, rules.ErrOfferChanged):
		plain(w, http.StatusConflict, err.Error())
	case errors.Is(err, approval.ErrNotPending), errors.Is(err, rules.ErrNoOffer), errors.Is(err, session.ErrNoRemembered):
		notFound(w)
	default:
		slog.Error("remembered rule request failed", "error", err)
		plain(w, http.StatusInternalServerError, "internal error")
	}
}

func (s *Server) serveRememberPreview(w http.ResponseWriter, r *http.Request, id string) {
	ws, vals, ok := s.formPost(w, r)
	if !ok {
		return
	}
	c, offer, ok := parseChoice(vals)
	if !ok {
		plain(w, http.StatusBadRequest, "bad request")
		return
	}
	rule, err := s.cfg.Rules.Preview(id, c)
	if err != nil {
		rememberError(w, err)
		return
	}
	s.renderStepUp(w, ws, "Remember this choice?", rule.Text, "/p/"+id, rule.Broad, func(cred string) (string, error) {
		if _, err := s.cfg.Rules.Decide(id, offer, c, "web:"+cred); err != nil {
			return "", err
		}
		if c.Effect == policy.EffectAllow {
			return "Approved and remembered.", nil
		}
		return "Denied and remembered.", nil
	})
}

func (s *Server) serveRules(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.authenticate(r)
	if !ok {
		loginOrBounce(w, r, rulesPath)
		return
	}
	list, err := s.cfg.Rules.List()
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	stamp := func(t time.Time) string {
		if t.IsZero() {
			return ""
		}
		return t.UTC().Format(time.RFC3339)
	}
	type row struct {
		ID, Created, Expires, LastUsed, Inactive string
		Text                                     template.HTML
		Uses                                     int64
		Allow, Broad                             bool
	}
	out := make([]row, 0, len(list))
	for _, e := range list {
		out = append(out, row{
			ID: e.ID, Text: approval.InlineHTML(e.Text), Created: stamp(e.Created), Expires: stamp(e.Expires), LastUsed: stamp(e.LastUsed),
			Uses: e.Uses, Inactive: e.Inactive, Allow: e.Effect == policy.EffectAllow, Broad: e.Broad,
		})
	}
	render(w, "rules", map[string]any{"Title": "Remembered rules", "Rules": out, "CSRF": ws.csrf}, false)
}

func (s *Server) serveRuleChange(w http.ResponseWriter, r *http.Request, id, verb string) {
	ws, vals, ok := s.formPost(w, r)
	if !ok {
		return
	}
	done := func(msg string) { render(w, "done", map[string]any{"Title": "gatekeeper", "Msg": msg}, false) }
	if verb == "shorten" {
		day, err := time.ParseInLocation(time.DateOnly, vals.Get("date"), time.Local)
		if err != nil || len(vals) != 1 {
			plain(w, http.StatusBadRequest, "choose a date")
			return
		}
		if err := s.cfg.Rules.Shorten(id, day.AddDate(0, 0, 1), "web:"+ws.cred); err != nil {
			rememberError(w, err)
			return
		}
		done("Shortened.")
		return
	}
	if len(vals) != 0 {
		plain(w, http.StatusBadRequest, "bad request")
		return
	}
	err := s.cfg.Rules.Delete(id, "web:"+ws.cred, false)
	if errors.Is(err, rules.ErrNeedsConfirmation) {
		list, lerr := s.cfg.Rules.List()
		i := slices.IndexFunc(list, func(e rules.Entry) bool { return e.ID == id })
		if lerr != nil || i < 0 {
			notFound(w)
			return
		}
		s.renderStepUp(w, ws, "Delete this refusal?", list[i].Text, rulesPath, true, func(cred string) (string, error) {
			return "Deleted.", s.cfg.Rules.Delete(id, "web:"+cred, true)
		})
		return
	}
	if err != nil {
		rememberError(w, err)
		return
	}
	done("Deleted.")
}

func (s *Server) routeConfirm(w http.ResponseWriter, r *http.Request, rest string) {
	id, step, _ := strings.Cut(rest, "/")
	if (step != "begin" && step != "finish") || r.Method != http.MethodPost {
		notFound(w)
		return
	}
	if !s.ceremonyGuard(w, r) {
		return
	}
	ws, ok := s.authenticate(r)
	if !ok {
		plain(w, http.StatusUnauthorized, "login required")
		return
	}
	now := s.now()
	s.mu.Lock()
	st := s.stepUps[id]
	if st == nil || st.session != ws.csrf || !now.Before(st.expires) {
		s.mu.Unlock()
		notFound(w)
		return
	}
	if step == "finish" {
		delete(s.stepUps, id)
	}
	data := st.data
	s.mu.Unlock()

	body, ok := readBody(w, r, "application/json", maxJSONBody)
	if !ok {
		return
	}
	if step == "begin" {
		opts, fresh, ok := s.beginAssertion(w)
		if !ok {
			return
		}
		s.mu.Lock()
		st.data = fresh
		s.mu.Unlock()
		writeJSON(w, opts)
		return
	}
	if data == nil {
		plain(w, http.StatusUnauthorized, "confirmation failed")
		return
	}
	cred, ok := s.verifyAssertion(w, body, *data)
	if !ok {
		return
	}
	msg, err := st.run(cred)
	if err != nil {
		rememberError(w, err)
		return
	}
	writeJSON(w, map[string]string{"message": msg})
}

func (s *Server) beginAssertion(w http.ResponseWriter) (*protocol.CredentialAssertion, *webauthn.SessionData, bool) {
	u, _, err := s.loadUser()
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return nil, nil, false
	}
	if len(u.creds) == 0 {
		plain(w, http.StatusUnauthorized, "login failed")
		return nil, nil, false
	}
	opts, data, err := s.wa.BeginLogin(u, webauthn.WithUserVerification(protocol.VerificationRequired))
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return nil, nil, false
	}
	return opts, data, true
}
