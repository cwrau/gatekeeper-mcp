package gitexec

import (
	"context"
	"fmt"
	"os/exec"
	"slices"
)

func LookLimiter() (string, error) { return exec.LookPath("prlimit") }

type limitRunner struct {
	inner   Runner
	limiter string
	flags   []string
}

func LimitMemory(r Runner, limiter string, bytes int64) Runner {
	return limit(r, limiter, "as", bytes)
}

func LimitFileSize(r Runner, limiter string, bytes int64) Runner {
	return limit(r, limiter, "fsize", bytes)
}

func limit(r Runner, limiter, flag string, bytes int64) Runner {
	if limiter == "" || bytes <= 0 {
		return r
	}
	arg := fmt.Sprintf("--%s=%d", flag, bytes)
	if l, ok := r.(limitRunner); ok && l.limiter == limiter {
		return limitRunner{inner: l.inner, limiter: limiter, flags: append(slices.Clone(l.flags), arg)}
	}
	return limitRunner{inner: r, limiter: limiter, flags: []string{arg}}
}

func (l limitRunner) Run(ctx context.Context, dir string, env []string, name string, args ...string) (Result, error) {
	if name != "git" {
		return l.inner.Run(ctx, dir, env, name, args...)
	}
	wrapped := append(append(slices.Clone(l.flags), "--", "git"), args...)
	return l.inner.Run(ctx, dir, env, l.limiter, wrapped...)
}
