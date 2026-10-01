// Package forge drives the gh and glab CLIs on behalf of an untrusted agent
// and implements the four-eyes check that gates merging.
package forge

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/remote"
)

const (
	maxStdout     = 8 << 20
	maxStderr     = 64 << 10
	maxErrMessage = 500
	waitDelay     = time.Second
)

type Runner interface {
	Output(ctx context.Context, name string, args ...string) ([]byte, error)
}

// OSRunner runs the CLI in a fresh empty temp dir (so no repository config is
// discovered) with bounded output and an environment that disables prompts.
type OSRunner struct{}

var runnerEnv = []string{
	"GH_PROMPT_DISABLED=1",
	"GH_NO_UPDATE_NOTIFIER=1",
	"NO_COLOR=1",
	"GLAB_CHECK_UPDATE=false",
}

// capWriter keeps at most limit bytes and discards the rest. When onExceed is
// set it is called on the first discarded byte.
type capWriter struct {
	buf      bytes.Buffer
	limit    int
	exceeded bool
	onExceed func()
}

func (w *capWriter) Write(p []byte) (int, error) {
	room := w.limit - w.buf.Len()
	if len(p) <= room {
		w.buf.Write(p)
		return len(p), nil
	}
	if room > 0 {
		w.buf.Write(p[:room])
	}
	if !w.exceeded {
		w.exceeded = true
		if w.onExceed != nil {
			w.onExceed()
		}
	}
	return len(p), nil
}

func (OSRunner) Output(ctx context.Context, name string, args ...string) (out []byte, err error) {
	dir, err := os.MkdirTemp("", "gatekeeper-forge-")
	if err != nil {
		return nil, fmt.Errorf("create scratch dir: %w", err)
	}
	defer func() {
		if rmErr := os.RemoveAll(dir); rmErr != nil {
			out = nil
			err = errors.Join(err, fmt.Errorf("remove scratch dir: %w", rmErr))
		}
	}()

	ctx, cancel := context.WithCancel(ctx)
	defer cancel()
	cmd := exec.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), runnerEnv...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		return syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
	}
	cmd.WaitDelay = waitDelay
	stdout := &capWriter{limit: maxStdout, onExceed: cancel}
	stderr := &capWriter{limit: maxStderr}
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	runErr := cmd.Run()
	if stdout.exceeded {
		return nil, fmt.Errorf("%s: output exceeds %d bytes", name, maxStdout)
	}
	if runErr != nil {
		msg := scrub(stderr.buf.String(), dir)
		if ctx.Err() != nil {
			runErr = fmt.Errorf("%w: %w", ctx.Err(), runErr)
		}
		if msg == "" {
			return nil, fmt.Errorf("%s: %w", name, runErr)
		}
		return nil, fmt.Errorf("%s: %w: %s", name, runErr, msg)
	}
	return stdout.buf.Bytes(), nil
}

// scrub replaces host paths, drops invalid UTF-8 and control characters, and
// keeps at most maxErrMessage characters.
func scrub(s, scratch string) string {
	for _, v := range []string{"XDG_CONFIG_HOME", "GH_CONFIG_DIR", "GLAB_CONFIG_DIR"} {
		if dir := os.Getenv(v); dir != "" && dir != "/" {
			s = strings.ReplaceAll(s, dir, "<config>")
		}
	}
	if home := os.Getenv("HOME"); home != "" && home != "/" {
		s = strings.ReplaceAll(s, home, "~")
	}
	s = strings.ReplaceAll(s, scratch, "<tmp>")
	s = strings.ToValidUTF8(s, "?")
	s = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\t' {
			return ' '
		}
		if r < 0x20 || r == 0x7f {
			return -1
		}
		return r
	}, s)
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) > maxErrMessage {
		s = string([]rune(s)[:maxErrMessage])
	}
	return s
}

type Review struct {
	Author, Self, HeadSHA string
	Approvers             []string
	Problem               string
}

// sameUser compares logins case-insensitively over ASCII only. Empty never matches.
func sameUser(a, b string) bool {
	return a != "" && b != "" && asciiLower(a) == asciiLower(b)
}

func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}

// CheckFourEyes fails closed: it re-validates the approvers against author and
// host user instead of trusting the forge client to have filtered them.
func CheckFourEyes(r Review) error {
	if r.Problem != "" {
		return fmt.Errorf("four-eyes check failed: %s", r.Problem)
	}
	if r.HeadSHA == "" {
		return errors.New("four-eyes check failed: head commit unknown")
	}
	if r.Author == "" {
		return errors.New("four-eyes check failed: PR author unknown")
	}
	if r.Self == "" {
		return errors.New("four-eyes check failed: host user unknown")
	}
	for _, a := range r.Approvers {
		if a != "" && !sameUser(a, r.Author) && !sameUser(a, r.Self) {
			return nil
		}
	}
	return errors.New("four-eyes check failed: no valid approval from a reviewer other than the author and the host user for the current head commit")
}

type Forge interface {
	Create(ctx context.Context, repo remote.Info, title, body, base, head string, draft bool) (string, error)
	Comment(ctx context.Context, repo remote.Info, number int, body string) error
	Approvals(ctx context.Context, repo remote.Info, number int) (Review, error)
	Merge(ctx context.Context, repo remote.Info, number int, headSHA, method string) (string, error)
}

var shaRegex = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)

func checkNumber(n int) error {
	if n <= 0 {
		return fmt.Errorf("invalid number %d", n)
	}
	return nil
}

func checkMethod(m string) error {
	switch m {
	case "merge", "squash", "rebase":
		return nil
	}
	return fmt.Errorf("invalid merge method %q", m)
}

func checkSHA(s string) error {
	if !shaRegex.MatchString(s) {
		return errors.New("head sha must be a full lowercase hex commit id")
	}
	return nil
}

func checkNoNUL(field, s string) error {
	if strings.IndexByte(s, 0) >= 0 {
		return fmt.Errorf("%s contains a NUL byte", field)
	}
	return nil
}

// checkRepo re-validates a possibly hand-built Info by round-tripping it through
// remote.Parse: it must come back unchanged (lowercase, no stray ":" etc).
func checkRepo(r remote.Info) error {
	if r.Host == "" || r.Path == "" {
		return errors.New("repository host and path required")
	}
	parsed, err := remote.Parse("https://" + r.Host + "/" + r.Path)
	if err != nil || parsed != r {
		return fmt.Errorf("invalid repository %q", r.Host+"/"+r.Path)
	}
	return nil
}

// decodeJSON decodes exactly one JSON value, rejecting trailing data and
// duplicate object keys. Keys are compared after folding every rune to the
// smallest rune of its unicode.SimpleFold orbit, which is the equivalence
// encoding/json uses to match keys to struct fields (so "state", "State",
// U+017F "ſtate" and U+212A "K" variants collide).
func decodeJSON(b []byte, v any) error {
	if err := rejectDuplicateKeys(b); err != nil {
		return err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	if err := dec.Decode(v); err != nil {
		return err
	}
	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return errors.New("trailing data after JSON value")
	}
	return nil
}

func foldKey(s string) string {
	return strings.Map(func(r rune) rune {
		lo := r
		for f := unicode.SimpleFold(r); f != r; f = unicode.SimpleFold(f) {
			if f < lo {
				lo = f
			}
		}
		return lo
	}, s)
}

func rejectDuplicateKeys(b []byte) error {
	type frame struct {
		obj       bool
		expectKey bool
		keys      map[string]bool
	}
	var stack []*frame
	dec := json.NewDecoder(bytes.NewReader(b))
	for {
		tok, err := dec.Token()
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		var top *frame
		if len(stack) > 0 {
			top = stack[len(stack)-1]
		}
		if key, isStr := tok.(string); isStr && top != nil && top.obj && top.expectKey {
			key = foldKey(key)
			if top.keys[key] {
				return fmt.Errorf("duplicate JSON key %q", key)
			}
			top.keys[key] = true
			top.expectKey = false
			continue
		}
		if d, ok := tok.(json.Delim); ok {
			switch d {
			case '{':
				stack = append(stack, &frame{obj: true, expectKey: true, keys: map[string]bool{}})
				continue
			case '[':
				stack = append(stack, &frame{})
				continue
			}
			stack = stack[:len(stack)-1]
		}
		if len(stack) > 0 && stack[len(stack)-1].obj {
			stack[len(stack)-1].expectKey = true
		}
	}
}
