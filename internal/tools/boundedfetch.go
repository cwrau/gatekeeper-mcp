package tools

import (
	"context"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

var fetchWatchInterval = 200 * time.Millisecond

func watchFetchSize(cancel context.CancelFunc, lim scratch.FetchLimits) (stop func() int64) {
	var exceeded atomic.Int64
	quit := make(chan struct{})
	done := make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(fetchWatchInterval)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				if n := lim.FetchedBytes(); n > lim.FileBytes {
					exceeded.Store(n)
					cancel()
					return
				}
			}
		}
	}()
	return func() int64 {
		close(quit)
		<-done
		return exceeded.Load()
	}
}

func (d *Deps) boundedFetch(ctx context.Context, sess session.Session, repo *scratch.Repo, remoteName string, lim scratch.FetchLimits,
	fetch func(context.Context, gitexec.Runner) (gitexec.Result, error),
) (res gitexec.Result, fetchErr, endErr error) {
	defer lim.Done()
	runner := gitexec.LimitMemory(gitexec.LimitFileSize(d.Git, lim.Limiter, lim.FileBytes), lim.Limiter, lim.MemBytes)
	fctx, cancel := context.WithCancel(ctx)
	stop := watchFetchSize(cancel, lim)
	res, fetchErr = fetch(fctx, runner)
	over := stop()
	cancel()
	if over > 0 {
		res, fetchErr = gitexec.Result{}, &scratch.TooLargeError{What: "fetched objects", Size: over, Limit: lim.FileBytes}
	}
	if fetchErr != nil || res.ExitCode != 0 {
		if err := repo.RemoveFetchTemps(lim); err != nil {
			slog.Warn("temporary files of a failed fetch could not be removed", "host", sess.Host, "error", err)
		}
	}
	endErr = repo.EndFetch(context.WithoutCancel(ctx), remoteName)
	d.Scratch.Invalidate(sess.Host)
	return res, fetchErr, endErr
}
