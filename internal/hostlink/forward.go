package hostlink

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpname"
	"github.com/cwrau/gatekeeper-mcp/internal/mcpserver"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

const (
	unknownSession   = "unknown session"
	unknownUpstream  = hostproto.UnknownUpstreamText
	resultTooLarge   = "result is larger than 4 MiB"
	resultNotEncoded = "result could not be encoded"
)

type Upstreams interface {
	List(sess session.Session) []mcpserver.UpstreamInfo
	Tools(ctx context.Context, sess session.Session, name string) ([]*mcp.Tool, bool, error)
	Call(ctx context.Context, sess session.Session, name, tool string, raw json.RawMessage) (*mcp.CallToolResult, error)
}

type PRTools interface {
	RemotePRCreate(ctx context.Context, sess session.Session, in hostproto.PRCreateArgs) (gate.Output, error)
	RemotePRComment(ctx context.Context, sess session.Session, in hostproto.PRCommentArgs) (gate.Output, error)
	RemotePRMerge(ctx context.Context, sess session.Session, in hostproto.PRMergeArgs) (gate.Output, error)
}

func isPRTool(tool string) bool {
	return tool == hostproto.ToolPRCreate || tool == hostproto.ToolPRComment || tool == hostproto.ToolPRMerge
}

func (s *Server) activeSession(host, id string) (session.Session, bool) {
	sess, ok := s.ownSession(host, id)
	if !ok || !s.o.Store.Active(sess.ID) {
		return session.Session{}, false
	}
	return sess, true
}

func (s *Server) listUpstreams(w http.ResponseWriter, r *http.Request, host string, _ []byte) {
	sess, ok := s.activeSession(host, r.PathValue("id"))
	if !ok || s.o.Upstreams == nil {
		writeError(w, http.StatusNotFound, unknownSession)
		return
	}
	out := hostproto.UpstreamsResponse{Upstreams: []hostproto.UpstreamInfo{}}
	for _, u := range s.o.Upstreams.List(sess) {
		out.Upstreams = append(out.Upstreams, hostproto.UpstreamInfo{Name: u.Name, Type: u.Type})
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) listUpstreamTools(w http.ResponseWriter, r *http.Request, host string, _ []byte) {
	sess, ok := s.activeSession(host, r.PathValue("id"))
	name := r.PathValue("name")
	if !ok || s.o.Upstreams == nil {
		writeError(w, http.StatusNotFound, unknownSession)
		return
	}
	if !mcpname.Valid(name) {
		writeError(w, http.StatusNotFound, unknownUpstream)
		return
	}
	list, known, err := s.o.Upstreams.Tools(r.Context(), sess, name)
	if !known {
		writeError(w, http.StatusNotFound, unknownUpstream)
		return
	}
	if err != nil {
		slog.Warn("hostlink upstream tools unavailable", "host", host, "session_id", sess.ID, "upstream", name, "error", err)
		writeError(w, http.StatusBadGateway, "upstream unavailable")
		return
	}
	out := hostproto.ToolsResponse{Tools: make([]hostproto.ToolInfo, 0, len(list))}
	for _, t := range list {
		info, err := toolInfo(t)
		if err != nil {
			slog.Warn("hostlink upstream tool skipped: not encodable", "host", host, "upstream", name, "tool", t.Name)
			continue
		}
		out.Tools = append(out.Tools, info)
	}
	writeJSON(w, http.StatusOK, out)
}

func toolInfo(t *mcp.Tool) (hostproto.ToolInfo, error) {
	info := hostproto.ToolInfo{Name: t.Name, Title: t.Title, Description: t.Description}
	var err error
	if info.InputSchema, err = json.Marshal(t.InputSchema); err != nil {
		return info, err
	}
	if t.OutputSchema != nil {
		if info.OutputSchema, err = json.Marshal(t.OutputSchema); err != nil {
			return info, err
		}
	}
	if t.Annotations != nil {
		if info.Annotations, err = json.Marshal(t.Annotations); err != nil {
			return info, err
		}
	}
	return info, nil
}

func (s *Server) callPR(w http.ResponseWriter, host string, sess session.Session, req hostproto.CallRequest) {
	var run func(ctx context.Context) (gate.Output, error)
	var repoURL string
	switch req.Tool {
	case hostproto.ToolPRCreate:
		var a hostproto.PRCreateArgs
		if err := decodeJSON(req.Args, &a); err != nil {
			writeError(w, http.StatusBadRequest, "invalid call arguments")
			return
		}
		repoURL, run = a.RepoURL, func(ctx context.Context) (gate.Output, error) { return s.o.PRs.RemotePRCreate(ctx, sess, a) }
	case hostproto.ToolPRComment:
		var a hostproto.PRCommentArgs
		if err := decodeJSON(req.Args, &a); err != nil {
			writeError(w, http.StatusBadRequest, "invalid call arguments")
			return
		}
		repoURL, run = a.RepoURL, func(ctx context.Context) (gate.Output, error) { return s.o.PRs.RemotePRComment(ctx, sess, a) }
	default:
		var a hostproto.PRMergeArgs
		if err := decodeJSON(req.Args, &a); err != nil {
			writeError(w, http.StatusBadRequest, "invalid call arguments")
			return
		}
		repoURL, run = a.RepoURL, func(ctx context.Context) (gate.Output, error) { return s.o.PRs.RemotePRMerge(ctx, sess, a) }
	}
	if problem := repoURLProblem(repoURL); problem != "" {
		writeError(w, http.StatusBadRequest, problem)
		return
	}
	id, err := s.newCall(host, sess.ID, true, func(ctx context.Context) (*hostproto.CallOutput, error) {
		out, err := run(ctx)
		if err != nil {
			return nil, err
		}
		return &hostproto.CallOutput{Stdout: out.Stdout}, nil
	})
	s.respondCall(w, id, err)
}

func splitMCPTool(tool string) (server, name string, ok bool) {
	rest, found := strings.CutPrefix(tool, hostproto.MCPToolPrefix)
	if !found {
		return "", "", false
	}
	server, name, found = strings.Cut(rest, "/")
	if !found || !mcpname.Valid(server) || !mcpserver.ValidToolName(name) {
		return "", "", false
	}
	return server, name, true
}

func (s *Server) callMCP(w http.ResponseWriter, host string, sess session.Session, req hostproto.CallRequest) {
	server, tool, ok := splitMCPTool(req.Tool)
	if !ok {
		writeError(w, http.StatusBadRequest, "invalid tool")
		return
	}
	known := slices.ContainsFunc(s.o.Upstreams.List(sess), func(u mcpserver.UpstreamInfo) bool { return u.Name == server })
	if !known {
		writeError(w, http.StatusNotFound, unknownUpstream)
		return
	}
	args := slices.Clone(unescapeHTML(req.Args))
	id, err := s.newCall(host, sess.ID, true, func(ctx context.Context) (*hostproto.CallOutput, error) {
		res, err := s.o.Upstreams.Call(ctx, sess, server, tool, args)
		if err != nil {
			return nil, err
		}
		b, merr := json.Marshal(res)
		if merr != nil {
			return nil, errors.New(resultNotEncoded)
		}
		if len(b) > upstream.MaxResultBytes {
			return nil, fmt.Errorf("result of %s/%s is larger than 4 MiB", server, tool)
		}
		return &hostproto.CallOutput{Result: b}, nil
	})
	s.respondCall(w, id, err)
}

func unescapeHTML(raw []byte) []byte {
	if !bytes.Contains(raw, []byte(`\u00`)) {
		return raw
	}
	out := make([]byte, 0, len(raw))
	inString := false
	for i := 0; i < len(raw); i++ {
		c := raw[i]
		switch {
		case !inString:
			inString = c == '"'
			out = append(out, c)
		case c == '"':
			inString = false
			out = append(out, c)
		case c == '\\' && i+1 < len(raw):
			if r, ok := htmlEscape(raw[i:]); ok {
				out = append(out, r)
				i += 5
				continue
			}
			out = append(out, c, raw[i+1])
			i++
		default:
			out = append(out, c)
		}
	}
	return out
}

func htmlEscape(b []byte) (byte, bool) {
	if len(b) < 6 || b[1] != 'u' || b[2] != '0' || b[3] != '0' {
		return 0, false
	}
	switch strings.ToLower(string(b[4:6])) {
	case "3c":
		return '<', true
	case "3e":
		return '>', true
	case "26":
		return '&', true
	}
	return 0, false
}
