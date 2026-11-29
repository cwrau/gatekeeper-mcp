package hostlink

import (
	"context"
	"errors"
	"net/http"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

const (
	maxFetchHaves    = 256
	maxResignedBytes = 4 << 20
)

func isGitTool(tool string) bool {
	return tool == hostproto.ToolGitPush || tool == hostproto.ToolGitFetch
}

func (s *Server) callPush(w http.ResponseWriter, host string, sess session.Session, req hostproto.CallRequest) {
	var args hostproto.PushArgs
	if err := decodeJSON(req.Args, &args); err != nil {
		writeError(w, http.StatusBadRequest, "invalid call arguments")
		return
	}
	if problem := repoURLProblem(args.RepoURL); problem != "" {
		writeError(w, http.StatusBadRequest, problem)
		return
	}
	var up doneUpload
	if args.UploadID != "" {
		var status int
		var msg string
		if up, status, msg = s.takeUploadFor(host, args.UploadID, args.RepoID, args.RepoURL); status != 0 {
			writeError(w, status, msg)
			return
		}
	}
	id, err := s.newCall(host, sess.ID, true, func(ctx context.Context) (*hostproto.CallOutput, error) {
		if up.bundleSHA != "" {
			ctx = tools.WithBundleSHA256(ctx, up.bundleSHA)
		}
		res, err := s.o.Git.RemotePush(ctx, sess, args)
		if err != nil {
			return nil, err
		}
		var total int
		for _, r := range res.Resigned {
			total += len(r.Object)
		}
		if total > maxResignedBytes {
			return nil, errors.New(resultTooLarge)
		}
		return &hostproto.CallOutput{Stdout: res.Stdout, NewTip: res.NewTip, Resigned: res.Resigned}, nil
	})
	if err != nil && args.UploadID != "" {
		s.restoreUpload(args.UploadID, up)
	}
	s.respondCall(w, id, err)
}

func (s *Server) callFetch(w http.ResponseWriter, host string, sess session.Session, req hostproto.CallRequest) {
	var args hostproto.FetchArgs
	if err := decodeJSON(req.Args, &args); err != nil || len(args.Have) > maxFetchHaves {
		writeError(w, http.StatusBadRequest, "invalid call arguments")
		return
	}
	if problem := repoURLProblem(args.RepoURL); problem != "" {
		writeError(w, http.StatusBadRequest, problem)
		return
	}
	id, err := s.newCall(host, sess.ID, true, func(ctx context.Context) (*hostproto.CallOutput, error) {
		return s.fetchDownload(ctx, host, sess, args)
	})
	s.respondCall(w, id, err)
}
