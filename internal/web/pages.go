package web

import (
	"bytes"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

const head = `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex"><title>{{.Title}}</title></head>
<body>
`

var pages = template.Must(template.New("inbox").Parse(head + `<h1>Pending approvals</h1>
{{if .Items}}<ul>{{range .Items}}<li><a href="/p/{{.ID}}">{{.Tool}}</a> tier {{.Tier}}, session {{if .AoETitle}}<bdi>{{.AoETitle}}</bdi> ({{.AoEID}}){{else}}{{.Session}}{{end}}, expires <time datetime="{{.Expires}}">{{.Expires}}</time></li>{{end}}</ul>{{else}}<p>Nothing is waiting.</p>{{end}}
<h2>Actions needed</h2>
{{if .Actions}}<ul>{{range .Actions}}<li><a href="/act/{{.ID}}">{{.Summary}}</a>, expires <time datetime="{{.Expires}}">{{.Expires}}</time></li>{{end}}</ul>{{else}}<p>No action needed.</p>{{end}}
{{if .Logins}}<p><a href="/logins">Server logins</a></p>{{end}}
{{if .Rules}}<p><a href="/rules">Remembered rules</a></p>{{end}}
<p>Logged in with {{.Cred}}.</p>
<form method="post" action="/logout"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Log out</button></form>
</body></html>
`))

func init() {
	template.Must(pages.New("aoe").Parse(`{{if .AoETitle}}<bdi>{{.AoETitle}}</bdi> ({{.AoEID}}){{else}}{{.AoEID}}{{end}}`))
	template.Must(pages.New("approval").Parse(head + `<h1>{{.Tool}}</h1>
<p>Approval {{.ID}}</p>
<p>Session {{.Session}}{{if .Label}} ({{.Label}}){{end}}</p>
{{if .AoEID}}<p>Agent session {{if .AoEURL}}<a href="{{.AoEURL}}" rel="noreferrer noopener">{{template "aoe" .}}</a>{{else}}{{template "aoe" .}}{{end}}</p>{{end}}
<p>Tier {{.Tier}}{{if .Rule}}, rule {{.Rule}}{{end}}</p>
<p>Expires <time datetime="{{.Expires}}">{{.Expires}}</time></p>
<table>{{range .Facts}}<tr><th>{{.K}} ({{.Len}} chars)</th><td>{{.V}}</td></tr>{{end}}</table>
<form method="post">
<input type="hidden" name="csrf" value="{{.CSRF}}">
<label>Reason (deny only) <input name="reason" maxlength="200"></label>
<button name="decision" value="approve">Approve</button>
<button name="decision" value="deny">Deny</button>
</form>
{{if .Remember}}<p><a href="/p/{{.ID}}/remember">Approve or deny and remember…</a></p>{{end}}
<p><a href="/">Back to the inbox</a></p>
</body></html>
`))
	template.Must(pages.New("action").Parse(head + `<h1>{{.Summary}}</h1>
<p>Action {{.ID}} ({{.Kind}})</p>
<p>Raised <time datetime="{{.Created}}">{{.Created}}</time>, expires <time datetime="{{.Expires}}">{{.Expires}}</time></p>
{{if .Note}}<p>{{.Note}}</p>{{end}}
{{if .Link}}<p><a href="{{.Link}}" rel="noreferrer noopener">Open the login page</a></p>{{end}}
{{if .Missing}}<p>Permissions a tool call was refused for:</p>{{template "scopes" .Missing}}{{end}}
{{if .OAuthLogin}}<form method="post" action="/act/{{.ID}}/login"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Log in</button></form>
<form method="post" action="/act/{{.ID}}/cancel"><input type="hidden" name="csrf" value="{{.CSRF}}"><button>Don't log in</button></form>{{end}}
<p><a href="/">Back to the inbox</a></p>
</body></html>
`))
	template.Must(pages.New("done").Parse(head + `<p>{{.Msg}}</p>
<p><a href="/">Back to the inbox</a></p>
</body></html>
`))
	template.Must(pages.New("gone").Parse(head + `<h1>This action is no longer waiting</h1>
<p>{{.Msg}}</p>
<p><a href="/">Back to the inbox</a></p>
</body></html>
`))
	template.Must(pages.New("ceremony").Parse(head + `<h1>{{.Title}}</h1>
{{if .Name}}<p>Passkey name: {{.Name}}</p>{{end}}
<div id="ceremony" data-mode="{{.Mode}}" data-begin="{{.Begin}}" data-finish="{{.Finish}}"><button id="go" type="button">{{.Button}}</button></div>
<p id="status" role="status"></p>
<script src="/static/webauthn.js"></script>
</body></html>
`))
}

func render(w http.ResponseWriter, name string, data map[string]any, scripts bool) {
	renderStatus(w, http.StatusOK, name, data, scripts)
}

func renderStatus(w http.ResponseWriter, code int, name string, data map[string]any, scripts bool) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, name, data); err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	respond(w, code, "text/html; charset=utf-8", buf.Bytes(), scripts)
}

var goneReasons = map[string]string{
	"done":     "It was finished.",
	"exited":   "The tool that asked for it has stopped: it either finished the login in the laptop's browser or gave up. If it asks again, the new request shows up in the inbox.",
	"replaced": "A newer request replaced it, and that one is no longer waiting either.",
	"expired":  "It expired before it was finished.",
	"canceled": "It was canceled.",
}

const goneUnknown = "It was finished, expired or never existed. Open actions are listed in the inbox."

func (s *Server) serveActionGone(w http.ResponseWriter, id string) {
	if s.cfg.ActionClosed != nil {
		if outcome, next, ok := s.cfg.ActionClosed(id); ok {
			if next != id && validApprovalID(next) {
				if _, open := s.approvals.LookupAction(next); open {
					redirect(w, "/act/"+next)
					return
				}
			}
			msg, known := goneReasons[outcome]
			if !known {
				msg = goneUnknown
			}
			renderStatus(w, http.StatusGone, "gone", map[string]any{"Title": "No longer waiting", "Msg": msg}, false)
			return
		}
	}
	renderStatus(w, http.StatusNotFound, "gone", map[string]any{"Title": "No longer waiting", "Msg": goneUnknown}, false)
}

func loginRedirect(w http.ResponseWriter, next string) {
	redirect(w, "/login?"+url.Values{"next": {next}}.Encode())
}

func validNext(n string) bool {
	for _, prefix := range []string{"/p/", "/act/"} {
		if id, ok := strings.CutPrefix(n, prefix); ok && validApprovalID(id) {
			return true
		}
	}
	if id, ok := strings.CutSuffix(n, "/remember"); ok {
		id, ok = strings.CutPrefix(id, "/p/")
		return ok && validApprovalID(id)
	}
	return n == "/" || n == loginsPath || n == rulesPath
}

type actionItem struct {
	ID      string
	Summary template.HTML
	Expires string
}

func (s *Server) serveAction(w http.ResponseWriter, r *http.Request, id string) {
	ws, ok := s.authenticate(r)
	if !ok {
		loginOrBounce(w, r, "/act/"+id)
		return
	}
	a, ok := s.approvals.LookupAction(id)
	if !ok {
		s.serveActionGone(w, id)
		return
	}
	var link, note string
	if s.cfg.ActionDetail != nil {
		link, note = s.cfg.ActionDetail(id)
		if u, err := url.Parse(link); err != nil || u.Scheme != "https" || u.Host == "" {
			link = ""
		}
	}
	login := s.cfg.OAuth != nil && s.cfg.OAuth.IsLogin(id)
	var missing []string
	if login {
		missing = s.cfg.OAuth.MissingScopes(id)
	}
	render(w, "action", map[string]any{
		"Title": "Action needed", "ID": a.ID, "Kind": approval.InlineHTML(a.Kind), "Summary": approval.InlineHTML(a.Summary),
		"Created": a.CreatedAt.UTC().Format(time.RFC3339), "Expires": a.ExpiresAt.UTC().Format(time.RFC3339),
		"Link": link, "Note": note, "OAuthLogin": login, "Missing": missing, "CSRF": ws.csrf,
	}, false)
}

type inboxItem struct {
	ID       string
	Tool     template.HTML
	Tier     int
	Session  template.HTML
	AoETitle template.HTML
	AoEID    string
	Expires  string
}

func (s *Server) serveInbox(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.authenticate(r)
	if !ok {
		loginOrBounce(w, r, "/")
		return
	}
	var items []inboxItem
	for _, v := range s.approvals.PendingViews() {
		label := v.SessionLabel
		if label == "" {
			label = v.SessionID
		}
		title, id := s.cfg.AoE.TitleAndID(v.SessionLabel)
		if id != "" {
			label = id
		}
		var shown template.HTML
		if title != "" {
			shown = approval.InlineHTML(title)
		}
		items = append(items, inboxItem{
			ID: v.ID, Tool: approval.InlineHTML(v.Desc.Tool), Tier: v.Tier, Session: approval.InlineHTML(label), AoETitle: shown, AoEID: id,
			Expires: v.ExpiresAt.UTC().Format(time.RFC3339),
		})
	}
	var acts []actionItem
	for _, a := range s.approvals.ActionViews() {
		acts = append(acts, actionItem{ID: a.ID, Summary: approval.InlineHTML(a.Summary), Expires: a.ExpiresAt.UTC().Format(time.RFC3339)})
	}
	render(w, "inbox", map[string]any{"Title": "gatekeeper", "Items": items, "Actions": acts, "Logins": s.cfg.OAuth != nil, "Rules": s.cfg.Rules != nil, "Cred": ws.cred, "CSRF": ws.csrf}, false)
}

func (s *Server) serveApproval(w http.ResponseWriter, r *http.Request, id string) {
	ws, ok := s.authenticate(r)
	if !ok {
		loginOrBounce(w, r, "/p/"+id)
		return
	}
	v, ok := s.approvals.LookupID(id)
	if !ok {
		notFound(w)
		return
	}
	var aoeTitle template.HTML
	var aoeID, aoeURL string
	if as := s.cfg.AoE.Find(v.SessionLabel); as != nil {
		aoeID, aoeURL = as.ID, as.URL
		if as.Title != "" {
			aoeTitle = approval.InlineHTML(as.Title)
		}
	}
	render(w, "approval", map[string]any{
		"AoETitle": aoeTitle, "AoEID": aoeID, "AoEURL": aoeURL,
		"Title": "Approve action", "Tool": approval.InlineHTML(v.Desc.Tool), "ID": v.ID,
		"Session": approval.InlineHTML(v.SessionID), "Label": approval.InlineHTML(v.SessionLabel),
		"Tier": v.Tier, "Rule": approval.InlineHTML(v.Rule), "Expires": v.ExpiresAt.UTC().Format(time.RFC3339),
		"Facts": approval.FactRows(v), "CSRF": ws.csrf, "Remember": s.cfg.Rules != nil && v.Remember != nil,
	}, false)
}

type decisionForm struct {
	csrf, reason string
	approve      bool
}

func parseDecisionForm(body []byte) (decisionForm, bool) {
	vals, err := url.ParseQuery(string(body))
	if err != nil {
		return decisionForm{}, false
	}
	var f decisionForm
	for k, v := range vals {
		if len(v) != 1 {
			return decisionForm{}, false
		}
		switch k {
		case "csrf":
			f.csrf = v[0]
		case "reason":
			f.reason = v[0]
		case "decision":
			switch v[0] {
			case "approve":
				f.approve = true
			case "deny":
			default:
				return decisionForm{}, false
			}
		default:
			return decisionForm{}, false
		}
	}
	if len(vals["decision"]) != 1 || len(vals["csrf"]) != 1 {
		return decisionForm{}, false
	}
	return f, true
}

func (s *Server) serveApprovalDecision(w http.ResponseWriter, r *http.Request, id string) {
	ws, ok := s.authenticate(r)
	if !ok {
		plain(w, http.StatusUnauthorized, "login required")
		return
	}
	if !s.originOK(r) {
		plain(w, http.StatusForbidden, "forbidden")
		return
	}
	body, ok := readBody(w, r, "application/x-www-form-urlencoded", maxFormBody)
	if !ok {
		return
	}
	f, ok := parseDecisionForm(body)
	if !ok {
		plain(w, http.StatusBadRequest, "bad request")
		return
	}
	if !csrfOK(ws, f.csrf) {
		plain(w, http.StatusForbidden, "forbidden")
		return
	}
	reason := ""
	if f.reason != "" {
		if f.approve {
			plain(w, http.StatusBadRequest, "a reason is only allowed when denying")
			return
		}
		var err error
		if reason, err = approval.SanitizeReason(f.reason); err != nil {
			plain(w, http.StatusBadRequest, "the reason must be valid text of at most 200 characters")
			return
		}
	}
	if err := s.approvals.DecideIDWith(id, f.approve, "web:"+ws.cred, reason); err != nil {
		if errors.Is(err, approval.ErrNotPending) {
			notFound(w)
			return
		}
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	msg := "Denied."
	if f.approve {
		msg = "Approved."
	}
	slog.Info("approval decided on the web page", "approval_id", id, "credential", ws.cred, "approved", f.approve)
	render(w, "done", map[string]any{"Title": "gatekeeper", "Msg": msg}, false)
}

func (s *Server) serveLoginPage(w http.ResponseWriter, r *http.Request) {
	next := r.URL.Query().Get("next")
	if !validNext(next) {
		next = "/"
	}
	render(w, "ceremony", map[string]any{
		"Title": "Log in to gatekeeper", "Mode": "login", "Button": "Log in with a passkey",
		"Begin": "/login/begin", "Finish": "/login/finish?" + url.Values{"next": {next}}.Encode(),
	}, true)
}

func (s *Server) serveLogout(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.authenticate(r)
	if !ok {
		plain(w, http.StatusUnauthorized, "login required")
		return
	}
	if !s.originOK(r) {
		plain(w, http.StatusForbidden, "forbidden")
		return
	}
	body, ok := readBody(w, r, "application/x-www-form-urlencoded", maxFormBody)
	if !ok {
		return
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil || len(vals) != 1 || len(vals["csrf"]) != 1 || !csrfOK(ws, vals["csrf"][0]) {
		plain(w, http.StatusForbidden, "forbidden")
		return
	}
	s.dropSession(r)
	s.clearCookie(w, sessionCookie)
	redirect(w, "/login")
}

func (s *Server) serveEnrollPage(w http.ResponseWriter, id string) {
	s.mu.Lock()
	e := s.enrolls[id]
	ok := e != nil && s.now().Before(e.expires)
	name := ""
	if ok {
		name = e.name
	}
	s.mu.Unlock()
	if !ok {
		notFound(w)
		return
	}
	render(w, "ceremony", map[string]any{
		"Title": "Add a passkey to gatekeeper", "Mode": "enroll", "Button": "Create the passkey", "Name": name,
		"Begin": "/enroll/" + id + "/begin", "Finish": "/enroll/" + id + "/finish",
	}, true)
}

func init() {
	template.Must(pages.New("bounce").Parse(`<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="robots" content="noindex"><meta http-equiv="refresh" content="0;url={{.Target}}"><title>gatekeeper</title></head>
<body><p><a href="{{.Target}}">Continue</a></p></body></html>
`))
}

func loginOrBounce(w http.ResponseWriter, r *http.Request, target string) {
	switch r.Header.Get("Sec-Fetch-Site") {
	case "cross-site", "same-site":
		render(w, "bounce", map[string]any{"Target": target}, false)
	default:
		loginRedirect(w, target)
	}
}
