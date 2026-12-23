package mcpserver

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

const (
	loginBudget   = 570 * time.Second
	maxLoginTries = 4
)

type loginError string

func (e loginError) Error() string { return string(e) }

func (u *Upstreams) afterLogin(caller, run context.Context, deadline time.Time, name string, retryable func(error) bool, try func() error) error {
	for n := 1; ; n++ {
		err := try()
		if err == nil || n == maxLoginTries || !retryable(err) {
			return err
		}
		if !errors.Is(err, upstream.ErrLoginChanged) {
			ne, ok := errors.AsType[*actions.NeededError](err)
			if !ok || ne.LoginAction() == "" || u.deps.LoginWait == nil {
				return err
			}
			if werr := u.awaitLogin(caller, run, deadline, name, ne); werr != nil {
				return werr
			}
		}
		if caller.Err() != nil || run.Err() != nil {
			return loginError("the call to upstream " + name + " was canceled before it ran")
		}
	}
}

func (u *Upstreams) awaitLogin(caller, run context.Context, deadline time.Time, name string, ne *actions.NeededError) error {
	ctx, cancel := context.WithDeadline(caller, deadline)
	defer cancel()
	defer context.AfterFunc(run, cancel)()
	outcome, err := u.deps.LoginWait(ctx, ne.LoginAction())
	switch {
	case caller.Err() != nil || run.Err() != nil:
		return loginError("the call to upstream " + name + " was canceled while it waited for a login")
	case errors.Is(err, context.DeadlineExceeded) || (err == nil && outcome == actions.Expired):
		return loginError(ne.Summary + "; nobody logged in in time, so the call did not run; retry it after the login")
	case err != nil:
		return loginError("waiting for the login to upstream " + name + " failed; the call did not run")
	case outcome == actions.Canceled:
		return loginError("the user refused the login to upstream " + name + "; the call did not run")
	default:
		return nil
	}
}

func (px *proxy) callAfterLogin(sess session.Session, ref upstreamRef, reqCtx context.Context) mcp.Middleware {
	return func(next mcp.MethodHandler) mcp.MethodHandler {
		return func(ctx context.Context, method string, req mcp.Request) (out mcp.Result, err error) {
			call, ok := req.(*mcp.CallToolRequest)
			if !ok || call.Params == nil {
				return next(ctx, method, req)
			}
			defer func() {
				if p := recover(); p != nil {
					slog.Error("proxy call panicked", "upstream", ref.name, "panic_type", fmt.Sprintf("%T", p))
					out, err = errResult("internal error"), nil
				}
			}()
			ctx, cancel := context.WithCancel(ctx)
			defer cancel()
			defer context.AfterFunc(reqCtx, cancel)()
			res, err := px.Call(ctx, sess, ref.name, call.Params.Name, call.Params.Arguments)
			if err != nil {
				return errResult(err.Error()), nil
			}
			return res, nil
		}
	}
}
