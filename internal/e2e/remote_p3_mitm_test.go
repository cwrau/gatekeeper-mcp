package e2e

import (
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func (w *p3w) hashCommit(t *testing.T, obj []byte) string {
	t.Helper()
	return shStdin(t, w.repo, string(obj), "hash-object", "-t", "commit", "--literally", "--stdin")
}

func (w *p3w) withNewID(t *testing.T, st *hostproto.CallStatus, i int, obj []byte) {
	t.Helper()
	old := st.Output.Resigned[i].New
	id := w.hashCommit(t, obj)
	st.Output.Resigned[i].Object = obj
	st.Output.Resigned[i].New = id
	if st.Output.NewTip == old {
		st.Output.NewTip = id
	}
	for j := i + 1; j < len(st.Output.Resigned); j++ {
		st.Output.Resigned[j].Object = []byte(strings.Replace(string(st.Output.Resigned[j].Object), "parent "+old, "parent "+id, 1))
		jold := st.Output.Resigned[j].New
		jid := w.hashCommit(t, st.Output.Resigned[j].Object)
		st.Output.Resigned[j].New = jid
		if st.Output.NewTip == jold {
			st.Output.NewTip = jid
		}
		old, id = jold, jid
	}
}

func dropSignature(obj []byte) []byte {
	s := string(obj)
	start := strings.Index(s, "\ngpgsig ")
	end := strings.Index(s, "\n\n")
	if start < 0 || end < start {
		return obj
	}
	return []byte(s[:start] + s[end:])
}

func (w *p3w) resignWith(t *testing.T, obj []byte, key string) []byte {
	t.Helper()
	payload := dropSignature(obj)
	dir := resolvedTemp(t)
	file := filepath.Join(dir, "payload")
	if err := os.WriteFile(file, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("ssh-keygen", "-Y", "sign", "-n", "git", "-f", key, file).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen sign: %v\n%s", err, out)
	}
	sig, err := os.ReadFile(file + ".sig")
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimRight(string(sig), "\n"), "\n")
	header := "gpgsig " + strings.Join(lines, "\n ") + "\n"
	s := string(payload)
	idx := strings.Index(s, "\n\n")
	return []byte(s[:idx+1] + header + s[idx+1:])
}

func TestRemoteP3HostileServerResponses(t *testing.T) {
	w := newP3(t, p3Opts{mitm: true, verifySigners: true})
	other := w.describe(t, w.repo, w.baseSHA)
	rogue := w.rogueKey(t, "rogue")
	n := 0

	attack := func(t *testing.T, want string, arm func(), forge func(st *hostproto.CallStatus)) {
		t.Helper()
		n++
		branch := "feat/mitm" + string(rune('a'+n))
		w.switchBranch(t, branch)
		orig := w.plainN(t, 2, branch[len(branch)-1:])
		state := w.fullState(t)
		local := orig[1].sha
		if forge != nil {
			w.m.arm(isPollGet, func(_ *http.Request, status int, body []byte) (int, []byte) {
				return status, mapStatus(body, forge)
			}, true, false)
		} else {
			arm()
		}
		res := w.push(t, branch)
		w.failedExact(t, res, want)
		if w.m.hits() == 0 {
			t.Fatal("the attacker never saw a matching response")
		}
		if got := w.fullState(t); got != state {
			t.Fatalf("the agent repository changed:\nbefore %s\nafter  %s", state, got)
		}
		if got := sh(t, w.repo, "rev-parse", "refs/heads/"+branch); got != local {
			t.Fatalf("local branch moved to %s", got)
		}
		w.m.disarm()
	}

	t.Run("stripped signature", func(t *testing.T) {
		attack(t, unverifiedText, func() { w.m.arm(isPollGet, nil, false, true) }, nil)
	})
	t.Run("tampered body", func(t *testing.T) {
		attack(t, unverifiedText, func() {
			w.m.arm(isPollGet, func(_ *http.Request, status int, body []byte) (int, []byte) {
				return status, append(append([]byte(nil), body...), ' ')
			}, false, false)
		}, nil)
	})
	t.Run("wrong tree", func(t *testing.T) {
		attack(t, p3AdoptText, nil, func(st *hostproto.CallStatus) {
			if len(st.Output.Resigned) == 0 {
				return
			}
			i := len(st.Output.Resigned) - 1
			obj := string(st.Output.Resigned[i].Object)
			tree := strings.TrimPrefix(strings.SplitN(obj, "\n", 2)[0], "tree ")
			w.withNewID(t, st, i, []byte(strings.Replace(obj, "tree "+tree, "tree "+other.tree, 1)))
		})
	})
	t.Run("extra parent", func(t *testing.T) {
		attack(t, p3AdoptText, nil, func(st *hostproto.CallStatus) {
			if len(st.Output.Resigned) == 0 {
				return
			}
			i := len(st.Output.Resigned) - 1
			obj := string(st.Output.Resigned[i].Object)
			w.withNewID(t, st, i, []byte(strings.Replace(obj, "\nauthor ", "\nparent "+other.sha+"\nauthor ", 1)))
		})
	})
	t.Run("unsigned object", func(t *testing.T) {
		attack(t, p3AdoptText, nil, func(st *hostproto.CallStatus) {
			if len(st.Output.Resigned) == 0 {
				return
			}
			i := len(st.Output.Resigned) - 1
			w.withNewID(t, st, i, dropSignature(st.Output.Resigned[i].Object))
		})
	})
	t.Run("signed by another key", func(t *testing.T) {
		attack(t, p3AdoptText, nil, func(st *hostproto.CallStatus) {
			if len(st.Output.Resigned) == 0 {
				return
			}
			i := len(st.Output.Resigned) - 1
			w.withNewID(t, st, i, w.resignWith(t, st.Output.Resigned[i].Object, rogue))
		})
	})
	t.Run("forged new id", func(t *testing.T) {
		attack(t, p3AdoptText, nil, func(st *hostproto.CallStatus) {
			if len(st.Output.Resigned) == 0 {
				return
			}
			i := len(st.Output.Resigned) - 1
			forged := strings.Repeat("cd", 20)
			if st.Output.NewTip == st.Output.Resigned[i].New {
				st.Output.NewTip = forged
			}
			st.Output.Resigned[i].New = forged
		})
	})
	t.Run("new tip that is not the mapped tip", func(t *testing.T) {
		attack(t, p3BadPushText, nil, func(st *hostproto.CallStatus) {
			st.Output.NewTip = other.sha
		})
	})
	t.Run("old commit that is not part of the pushed history", func(t *testing.T) {
		attack(t, p3AdoptText, nil, func(st *hostproto.CallStatus) {
			if len(st.Output.Resigned) == 0 {
				return
			}
			st.Output.Resigned[0].Old = other.sha
		})
	})
	t.Run("a resigned list on a push that had nothing to re-sign", func(t *testing.T) {
		n++
		w.m.disarm()
		w.switchBranch(t, "feat/nothing")
		stageFile(t, w.repo, "z.txt", "z\n")
		if res := commitIn(t, w.cs, "/workspace", "feat: signed first"); res.IsError {
			t.Fatalf("git_commit: %s", textOf(res))
		}
		state := w.fullState(t)
		w.m.arm(isPollGet, func(_ *http.Request, status int, body []byte) (int, []byte) {
			return status, mapStatus(body, func(st *hostproto.CallStatus) {
				st.Output.NewTip = other.sha
				st.Output.Resigned = []hostproto.ResignedCommit{{Old: other.sha, New: other.sha, Object: []byte("x")}}
			})
		}, true, false)
		res := w.push(t, "feat/nothing")
		w.failedExact(t, res, p3BadPushText)
		if got := w.fullState(t); got != state {
			t.Fatal("the agent repository changed")
		}
		w.m.disarm()
	})

	t.Run("honest control", func(t *testing.T) {
		w.m.disarm()
		w.switchBranch(t, "feat/control")
		orig := w.plainN(t, 2, "k")
		text := w.mustPush(t, "feat/control")
		if !strings.Contains(text, "re-signed 2 commit(s)") {
			t.Fatalf("control output = %q", text)
		}
		w.assertResigned(t, orig, w.bareRange(t, "feat/control"))
	})
}
