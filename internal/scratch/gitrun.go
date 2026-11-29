package scratch

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
)

const (
	defaultCmdTimeout = 60 * time.Second
	defaultOutputCap  = 1 << 20
	emptyTree         = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
)

type runOpts struct {
	stdin     []byte
	outputCap int
	timeout   time.Duration
	extraEnv  []string
	noRepo    bool
	memLimit  int64
	limiter   string
}

func gitCommand(limiter string, memLimit int64, args []string) (string, []string) {
	if limiter == "" || memLimit <= 0 {
		return "git", args
	}
	return limiter, append([]string{fmt.Sprintf("--as=%d", memLimit), "--", "git"}, args...)
}

type limitBuf struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
}

func (l *limitBuf) Write(p []byte) (int, error) {
	room := l.limit - l.buf.Len()
	if len(p) > room {
		l.exceeded = true
		l.buf.Write(p[:max(room, 0)])
	} else {
		l.buf.Write(p)
	}
	return len(p), nil
}

type gitError struct {
	args   []string
	code   int
	stderr string
}

func (e *gitError) Error() string {
	return fmt.Sprintf("git %s: exit %d: %s", strings.Join(e.args, " "), e.code, strings.TrimSpace(e.stderr))
}

var hardenArgs = []string{
	"-c", "core.hooksPath=/dev/null",
	"-c", "core.fsmonitor=false",
	"-c", "core.untrackedCache=false",
	"-c", "core.attributesFile=/dev/null",
	"-c", "core.excludesFile=/dev/null",
	"-c", "protocol.allow=never",
	"-c", "protocol.file.allow=user",
	"-c", "gc.auto=0",
	"-c", "maintenance.auto=false",
}

func baseEnv() []string {
	env := gitexec.SafeEnv(os.Environ())
	return append(env,
		"GIT_CONFIG_GLOBAL=/dev/null",
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_ATTR_NOSYSTEM=1",
		"GIT_NO_REPLACE_OBJECTS=1",
		"GIT_OPTIONAL_LOCKS=0",
		"GIT_TERMINAL_PROMPT=0",
		"LC_ALL=C",
	)
}

func runGit(ctx context.Context, dir string, o runOpts, args ...string) ([]byte, error) {
	if o.timeout == 0 {
		o.timeout = defaultCmdTimeout
	}
	if o.outputCap == 0 {
		o.outputCap = defaultOutputCap
	}
	ctx, cancel := context.WithTimeout(ctx, o.timeout)
	defer cancel()
	full := append(append([]string{}, hardenArgs...), args...)
	name, cargs := gitCommand(o.limiter, o.memLimit, full)
	cmd := exec.CommandContext(ctx, name, cargs...)
	cmd.Dir = dir
	cmd.Env = append(baseEnv(), o.extraEnv...)
	cmd.WaitDelay = 5 * time.Second
	if o.stdin != nil {
		cmd.Stdin = bytes.NewReader(o.stdin)
	}
	stdout := &limitBuf{limit: o.outputCap}
	stderr := &limitBuf{limit: 64 << 10}
	cmd.Stdout, cmd.Stderr = stdout, stderr
	err := cmd.Run()
	if err != nil {
		if cerr := ctx.Err(); cerr != nil {
			return nil, fmt.Errorf("git %s: %w", args[0], cerr)
		}
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			return stdout.buf.Bytes(), &gitError{args: args, code: ee.ExitCode(), stderr: stderr.buf.String()}
		}
		return nil, fmt.Errorf("git %s: %w", args[0], err)
	}
	if stdout.exceeded {
		return stdout.buf.Bytes(), &outputLimitError{limit: o.outputCap}
	}
	return stdout.buf.Bytes(), nil
}

type outputLimitError struct{ limit int }

func (e *outputLimitError) Error() string { return fmt.Sprintf("git output exceeds %d bytes", e.limit) }

func (r *Repo) git(ctx context.Context, o runOpts, args ...string) ([]byte, error) {
	o.extraEnv = append(o.extraEnv, "GIT_DIR="+r.gitDir(), "GIT_WORK_TREE="+r.Dir)
	return runGit(ctx, r.Dir, o, args...)
}

func (r *Repo) gitDir() string { return r.Dir + "/.git" }

func isHex(s string) bool {
	if s == "" {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func checkSHA(what, s string) error {
	if len(s) != 40 || !isHex(s) {
		return fmt.Errorf("%s: %q is not a sha1 object id", what, s)
	}
	return nil
}
