package web

import (
	"bytes"
	"errors"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
)

const (
	oauthFlowCookie = "__Host-gk_oauth"
	maxOAuthQuery   = 8 << 10
	loginsPath      = "/logins"
)

func init() {
	template.Must(pages.New("scopes").Parse(`{{if not .}}<p>none</p>{{else if gt (len .) 5}}<details><summary>{{len .}} permissions</summary><p>{{range .}}{{.}} {{end}}</p></details>{{else}}<p>{{range .}}{{.}} {{end}}</p>{{end}}`))
	template.Must(pages.New("logins").Parse(head + `<h1>Server logins</h1>
<p>Logins gatekeeper stores for MCP servers. A new login replaces the stored one only after it worked.</p>
{{$csrf := .CSRF}}{{range .Items}}<h2>{{.Name}}</h2>
<p>{{.Server}}</p>
<p>Login server {{.Issuer}}</p>
<p>Granted permissions:</p>{{template "scopes" .Granted}}
<p>Asked for:</p>{{template "scopes" .Requested}}
<p>{{if .Expires}}Access expires <time datetime="{{.Expires}}">{{.Expires}}</time>{{if .Refreshable}}, renewed automatically{{end}}{{else}}No expiry given{{end}}. Last changed <time datetime="{{.Updated}}">{{.Updated}}</time>.</p>
<form method="post" action="/logins/{{.ID}}/login"><input type="hidden" name="csrf" value="{{$csrf}}"><button>Log in again</button></form>
{{else}}<p>No login is stored.</p>{{end}}
<p><a href="/">Back to the inbox</a></p>
</body></html>
`))
	template.Must(pages.New("oauth_go").Parse(head + `<h1>{{.Summary}}</h1>
<p>Login server {{.Host}}</p>
<p>Gatekeeper asks for these permissions:</p>{{template "scopes" .Scopes}}
<p><a href="{{.URL}}" rel="noreferrer noopener">Continue to the login server</a></p>
<p>The link works once, in this browser, for 10 minutes.</p>
<p><a href="/act/{{.ID}}">Back</a></p>
</body></html>
`))
	template.Must(pages.New("oauth_done").Parse(head + `<h1>{{.Title}}</h1>
<p>{{.Msg}}</p>
<p><a href="/">To the inbox</a></p>
</body></html>
`))
}

func (s *Server) buttonOK(w http.ResponseWriter, r *http.Request) bool {
	ws, ok := s.authenticate(r)
	if !ok {
		plain(w, http.StatusUnauthorized, "login required")
		return false
	}
	if !s.originOK(r) {
		plain(w, http.StatusForbidden, "forbidden")
		return false
	}
	body, ok := readBody(w, r, "application/x-www-form-urlencoded", maxFormBody)
	if !ok {
		return false
	}
	vals, err := url.ParseQuery(string(body))
	if err != nil || len(vals) != 1 || len(vals["csrf"]) != 1 || !csrfOK(ws, vals.Get("csrf")) {
		plain(w, http.StatusForbidden, "forbidden")
		return false
	}
	return true
}

type loginItem struct {
	oauth.Login
	Granted   []string
	Requested []string
	Expires   string
	Updated   string
}

func (s *Server) serveLogins(w http.ResponseWriter, r *http.Request) {
	ws, ok := s.authenticate(r)
	if !ok {
		loginOrBounce(w, r, loginsPath)
		return
	}
	logins, err := s.cfg.OAuth.Logins()
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	items := make([]loginItem, 0, len(logins))
	for _, l := range logins {
		it := loginItem{Login: l, Granted: strings.Fields(l.Scope), Requested: strings.Fields(l.RequestedScope), Updated: l.UpdatedAt.UTC().Format(time.RFC3339)}
		if !l.ExpiresAt.IsZero() {
			it.Expires = l.ExpiresAt.UTC().Format(time.RFC3339)
		}
		items = append(items, it)
	}
	render(w, "logins", map[string]any{"Title": "Server logins", "Items": items, "CSRF": ws.csrf}, false)
}

func (s *Server) serveRelogin(w http.ResponseWriter, r *http.Request, id string) {
	if !s.buttonOK(w, r) {
		return
	}
	action, err := s.cfg.OAuth.Relogin(id)
	if err != nil {
		code := http.StatusConflict
		if errors.Is(err, oauth.ErrNoGrant) {
			code = http.StatusNotFound
		}
		renderStatus(w, code, "oauth_done", map[string]any{"Title": "The login could not start", "Msg": err.Error()}, false)
		return
	}
	redirect(w, "/act/"+action)
}

func (s *Server) serveOAuthCancel(w http.ResponseWriter, r *http.Request, id string) {
	if !s.buttonOK(w, r) {
		return
	}
	if !s.cfg.OAuth.Deny(id) {
		s.serveActionGone(w, id)
		return
	}
	render(w, "done", map[string]any{"Title": "Not logged in", "Msg": "The login was refused. Tool calls that waited for it fail; a stored login stays as it was."}, false)
}

func (s *Server) serveOAuthStart(w http.ResponseWriter, r *http.Request, id string) {
	if !s.buttonOK(w, r) {
		return
	}
	a, open := s.approvals.LookupAction(id)
	if !open || !s.cfg.OAuth.IsLogin(id) {
		s.serveActionGone(w, id)
		return
	}
	authURL, cookie, err := s.cfg.OAuth.Start(r.Context(), id)
	if err != nil {
		slog.Warn("OAuth login could not start", "action_id", id, "error", err)
		renderStatus(w, http.StatusBadGateway, "oauth_done", map[string]any{"Title": "The login could not start", "Msg": err.Error()}, false)
		return
	}
	target, err := url.Parse(authURL)
	if err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	http.SetCookie(w, &http.Cookie{
		Name: oauthFlowCookie, Value: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(oauth.FlowTTL / time.Second),
	})
	render(w, "oauth_go", map[string]any{"Title": "Log in", "ID": id, "Summary": a.Summary, "Host": target.Host, "Scopes": strings.Fields(target.Query().Get("scope")), "URL": template.URL(authURL)}, false) //nolint:gosec // authURL is the login server's https authorization endpoint from validated metadata
}

func (s *Server) serveOAuthCallback(w http.ResponseWriter, r *http.Request) {
	if len(r.URL.RawQuery) > maxOAuthQuery {
		plain(w, http.StatusBadRequest, "bad request")
		return
	}
	var cookie string
	if c, err := r.Cookie(oauthFlowCookie); err == nil {
		cookie = c.Value
	}
	http.SetCookie(w, &http.Cookie{Name: oauthFlowCookie, Value: "", Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode, MaxAge: -1})
	res, err := s.cfg.OAuth.Callback(r.Context(), r.URL.Query(), cookie)
	if err != nil {
		slog.Warn("OAuth login failed", "error", err)
		renderNoReferrer(w, http.StatusBadRequest, map[string]any{"Title": "The login failed", "Msg": err.Error()})
		return
	}
	renderNoReferrer(w, http.StatusOK, map[string]any{
		"Title": "Logged in",
		"Msg":   "Upstream " + res.Name + " is logged in. " + scopeText(res) + " A tool call that is still waiting goes on by itself, others need a retry; if tools are missing, reconnect the MCP server there.",
	})
}

func scopeText(res oauth.Result) string {
	switch {
	case res.Scope == "" && res.RequestedScope == "":
		return "No scope was asked for or granted."
	case res.Scope == res.RequestedScope:
		return "Granted scope: " + res.Scope + "."
	default:
		return "Granted scope: " + res.Scope + " (asked for: " + res.RequestedScope + ")."
	}
}

func renderNoReferrer(w http.ResponseWriter, code int, data map[string]any) {
	var buf bytes.Buffer
	if err := pages.ExecuteTemplate(&buf, "oauth_done", data); err != nil {
		plain(w, http.StatusInternalServerError, "internal error")
		return
	}
	setHeaders(w, false)
	h := w.Header()
	h.Set("Referrer-Policy", "no-referrer")
	h.Set("Content-Type", "text/html; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(buf.Len()))
	w.WriteHeader(code)
	_, _ = w.Write(buf.Bytes())
}
