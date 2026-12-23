package signer

import (
	"bytes"
	"context"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

type daemon struct {
	mu      sync.Mutex
	handle  string
	opened  int
	ended   chan struct{}
	signed  []string
	results []pinunlock.Result
	answer  pinunlock.SignAnswer
}

func (d *daemon) Open(int) (string, func(), error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.opened++
	d.ended = make(chan struct{})
	ended := d.ended
	return d.handle, func() { close(ended) }, nil
}

func (d *daemon) Sign(_ context.Context, handle, key string, _ []byte) pinunlock.SignAnswer {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.signed = append(d.signed, handle+" "+key)
	return d.answer
}

func (d *daemon) Result(_ string, r pinunlock.Result) {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.results = append(d.results, r)
}

type sessionRig struct {
	dir, gnupg, sock string
	d                *daemon
}

func newRig(t *testing.T, wrapper bool, answer pinunlock.SignAnswer) *sessionRig {
	t.Helper()
	r := &sessionRig{dir: t.TempDir(), gnupg: t.TempDir(), d: &daemon{handle: strings.Repeat("ab", 16), answer: answer}}
	if wrapper {
		conf := "# comment\npinentry-program /x/bin/" + pinunlock.WrapperName + "\n"
		if err := os.WriteFile(filepath.Join(r.gnupg, "gpg-agent.conf"), []byte(conf), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	r.sock = filepath.Join(t.TempDir(), "p.sock")
	ln, err := net.Listen("unix", r.sock)
	if err != nil {
		t.Fatal(err)
	}
	srv := pinunlock.NewServer(pinunlock.NewHandles())
	srv.SetSigner(r.d, time.Minute)
	done := make(chan error, 1)
	go func() { done <- srv.Serve(ln) }()
	t.Cleanup(func() {
		_ = ln.Close()
		srv.Close()
		if err := <-done; err != nil {
			t.Errorf("serve: %v", err)
		}
	})
	return r
}

func (r *sessionRig) env(extra ...string) []string {
	return append([]string{"PATH=" + r.dir + ":/usr/bin:/bin", "GNUPGHOME=" + r.gnupg, pinunlock.SocketEnv + "=" + r.sock, agentid.Env + "=1"}, extra...)
}

func (r *sessionRig) run(t *testing.T, env []string) (code int, out, errb string) {
	t.Helper()
	var o, e bytes.Buffer
	code = RunHelper(HelperEnv{
		Args: []string{"--status-fd=2", "-bsau", "KEY"}, Environ: env,
		Stdin: strings.NewReader("tree x\n\nmsg\n"), Stdout: &o, Stderr: &e, Self: "/nonexistent",
	})
	return code, o.String(), e.String()
}

const lockedGPG = `log="$GK_LOG"; echo "$PINENTRY_USER_DATA|$*" >>"$log"; cat >/dev/null; echo "[GNUPG:] FAILURE sign 1" >&2; exit 2`

func TestAPlainCommitOfASessionAsksThePhoneWhenTheCardIsLocked(t *testing.T) {
	r := newRig(t, true, pinunlock.SignAnswer{Armor: "ARMOR\n", Status: "[GNUPG:] SIG_CREATED D\n"})
	log := filepath.Join(r.dir, "log")
	script(t, r.dir, "gpg", lockedGPG)
	code, out, errb := r.run(t, r.env("GK_LOG="+log))
	if code != 0 || out != "ARMOR\n" || errb != "[GNUPG:] SIG_CREATED D\n" {
		t.Fatalf("code %d out %q err %q", code, out, errb)
	}
	b, _ := os.ReadFile(log)
	runs := strings.Split(strings.TrimSpace(string(b)), "\n")
	if len(runs) != 2 || runs[0] != "|--pinentry-mode=cancel --status-fd=2 -bsau KEY" || runs[1] != "gatekeeper:"+r.d.handle+"|--status-fd=2 -bsau KEY" {
		t.Fatalf("gpg runs %q", runs)
	}
	r.d.mu.Lock()
	defer r.d.mu.Unlock()
	if len(r.d.signed) != 1 || r.d.signed[0] != r.d.handle+" KEY" {
		t.Fatalf("asked %q", r.d.signed)
	}
	select {
	case <-r.d.ended:
	case <-time.After(2 * time.Second):
		t.Fatal("the run was not ended after the commit")
	}
}

func TestAPlainCommitOfASessionSignsAtOnceWhenTheCardIsUnlocked(t *testing.T) {
	r := newRig(t, true, pinunlock.SignAnswer{Fallback: true})
	script(t, r.dir, "gpg", `cat; echo "[GNUPG:] SIG_CREATED D" >&2`)
	code, out, _ := r.run(t, r.env())
	if code != 0 || out != "tree x\n\nmsg\n" {
		t.Fatalf("code %d out %q", code, out)
	}
	r.d.mu.Lock()
	defer r.d.mu.Unlock()
	if r.d.opened != 0 {
		t.Fatal("gatekeeper was asked although gpg signed")
	}
}

func TestAPlainCommitOfASessionRetriesWithThePhonePIN(t *testing.T) {
	r := newRig(t, true, pinunlock.SignAnswer{Retry: strings.Repeat("cd", 16)})
	script(t, r.dir, "gpg", `cat >/dev/null; if [ "$PINENTRY_USER_DATA" = "gatekeeper:`+strings.Repeat("cd", 16)+`" ]; then echo SIG; echo "[GNUPG:] SIG_CREATED D" >&2; exit 0; fi; exit 2`)
	code, out, _ := r.run(t, r.env())
	if code != 0 || out != "SIG\n" {
		t.Fatalf("code %d out %q", code, out)
	}
	deadline := time.After(2 * time.Second)
	for {
		r.d.mu.Lock()
		n := len(r.d.results)
		ok := n == 1 && r.d.results[0].OK
		r.d.mu.Unlock()
		if ok {
			return
		}
		select {
		case <-deadline:
			t.Fatalf("result not reported: %d", n)
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func TestAPlainCommitOfASessionFailsClearlyWhenThePhoneCannotBeAsked(t *testing.T) {
	for name, tc := range map[string]struct {
		wrapper bool
		sock    string
		answer  pinunlock.SignAnswer
		want    string
		opened  int
	}{
		"fallback":      {true, "", pinunlock.SignAnswer{Fallback: true}, "could not ask the phone", 1},
		"fallback note": {true, "", pinunlock.SignAnswer{Fallback: true, Note: "the key is not one of signing.card_keys"}, "gatekeeper: the key is not one of signing.card_keys", 1},
		"phone error":   {true, "", pinunlock.SignAnswer{Error: "the phone did not send the PIN in time"}, "signing on the phone failed: the phone did not send the PIN in time", 1},
		"no wrapper":    {false, "", pinunlock.SignAnswer{Armor: "X"}, pinunlock.WrapperName, 0},
		"no gatekeeper": {true, "/nonexistent/p.sock", pinunlock.SignAnswer{Armor: "X"}, "gatekeeper is not reachable", 0},
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t, tc.wrapper, tc.answer)
			log := filepath.Join(r.dir, "log")
			script(t, r.dir, "gpg", lockedGPG)
			env := r.env("GK_LOG=" + log)
			if tc.sock != "" {
				env = append(env, pinunlock.SocketEnv+"="+tc.sock)
			}
			code, out, errb := r.run(t, env)
			if code == 0 || out != "" || !strings.Contains(errb, tc.want) || !strings.Contains(errb, "No PIN dialog") {
				t.Fatalf("code %d out %q err %q", code, out, errb)
			}
			r.d.mu.Lock()
			defer r.d.mu.Unlock()
			if r.d.opened != tc.opened {
				t.Fatalf("opened %d", r.d.opened)
			}
			b, _ := os.ReadFile(log)
			if tc.opened == 0 && strings.Count(string(b), "\n") != 1 {
				t.Fatalf("gpg ran more than once without a handle: %q", b)
			}
		})
	}
}

func TestAPlainCommitOfASessionKeepsWorkingForOtherGPGCalls(t *testing.T) {
	r := newRig(t, true, pinunlock.SignAnswer{Fallback: true})
	script(t, r.dir, "gpg", `echo "args:$*"; cat`)
	var o, e bytes.Buffer
	code := RunHelper(HelperEnv{
		Args: []string{"--status-fd=1", "--verify", "sig", "-"}, Environ: r.env(),
		Stdin: strings.NewReader("payload"), Stdout: &o, Stderr: &e, Self: "/nonexistent",
	})
	if code != 0 || o.String() != "args:--status-fd=1 --verify sig -\npayload" {
		t.Fatalf("code %d out %q err %q", code, o.String(), e.String())
	}
}
