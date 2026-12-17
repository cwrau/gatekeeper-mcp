package web

import (
	"bytes"
	"html/template"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/oauth"
)

const (
	oauthFlowCookie = "__Host-gk_oauth"
	maxOAuthQuery   = 8 << 10
)

func init() {
	template.Must(pages.New("oauth_go").Parse(head + `<h1>{{.Summary}}</h1>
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

func (s *Server) serveOAuthStart(w http.ResponseWriter, r *http.Request, id string) {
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
	if err != nil || len(vals) != 1 || len(vals["csrf"]) != 1 || !csrfOK(ws, vals.Get("csrf")) {
		plain(w, http.StatusForbidden, "forbidden")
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
	http.SetCookie(w, &http.Cookie{
		Name: oauthFlowCookie, Value: cookie, Path: "/", Secure: true, HttpOnly: true, SameSite: http.SameSiteLaxMode,
		MaxAge: int(oauth.FlowTTL / time.Second),
	})
	render(w, "oauth_go", map[string]any{"Title": "Log in", "ID": id, "Summary": a.Summary, "URL": template.URL(authURL)}, false) //nolint:gosec // authURL is the login server's https authorization endpoint from validated metadata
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
		"Msg":   "Upstream " + res.Name + " is logged in. " + scopeText(res) + " Retry the tool call in your session; if its tools are missing, reconnect the MCP server there.",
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
