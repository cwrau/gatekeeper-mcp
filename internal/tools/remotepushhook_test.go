package tools

import (
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

const rulesHook = `#!/bin/sh
if [ -n "$(git config --get pushrules.skip)" ]; then exit 0; fi
while read ref sha rref rsha; do
  if git log -1 --format=%B "$sha" | grep -q 'customer-x'; then
    printf "  ERROR blocked-name-hash commit %s\n        secret detail\n" "$sha" >&2
    exit 1
  fi
  case "$rref" in
  refs/heads/trunk)
    if [ "$(git config --get pushrules.allowDefaultPush)" != true ]; then
      printf "  ERROR default-branch-push refs/heads/trunk\n" >&2
      exit 1
    fi
    ;;
  esac
done
exit 0
`

func (p *pushFx) installPushHook(t *testing.T, script string) string {
	t.Helper()
	hook := filepath.Join(p.root, "global-pre-push.sh")
	mustWrite(t, hook, script, 0o755)
	p.writeGlobalConfig(t, "[hook \"push-rules\"]\n\tevent = pre-push\n\tcommand = "+hook+"\n")
	return hook
}

func (p *pushFx) pushWith(t *testing.T, tip, branch string, cfg map[string]string) (PushResult, error) {
	t.Helper()
	a := p.args(tip)
	a.Branch = branch
	a.Config = cfg
	return p.deps.RemotePush(p.ctx(), p.rsess, a)
}

func TestRemotePushRunsTheGlobalPushHookWhateverThePerHostGitHooksSay(t *testing.T) {
	for name, hosts := range map[string]map[string]policy.RemoteHost{
		"unset":     {"example-host": {}},
		"none":      {"example-host": {GitHooks: "none"}},
		"inherit":   {"example-host": {GitHooks: "inherit"}},
		"no config": nil,
	} {
		t.Run(name, func(t *testing.T) {
			p := newPushFx(t, 0)
			p.installPushHook(t, rulesHook)
			p.cfg.GitHooks = "none"
			p.cfg.RemoteHosts = hosts
			c1 := p.commit(t, "feat: customer-x thing", map[string]string{"a.txt": "1\n"})
			p.upload(t)
			if _, err := p.pushWith(t, c1, "feat/x", nil); err == nil || !strings.Contains(err.Error(), "rejected by the push rules") || strings.Contains(err.Error(), "blocked-name-hash") || strings.Contains(err.Error(), "secret detail") {
				t.Fatalf("push of a customer name went through or lost the hook text: %v", err)
			}
			if p.remoteBranch("feat/x") != "" {
				t.Fatal("pushed past the global hook")
			}
		})
	}
}

func TestRemotePushHostSentPushrulesSkipIsIgnored(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, rulesHook)
	p.cfg.RepoConfigAllow = []string{"pushrules.*"}
	c1 := p.commit(t, "feat: customer-x thing", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	_, err := p.pushWith(t, c1, "feat/x", map[string]string{"pushrules.skip": "blocked-name,default-branch"})
	if err == nil || !strings.Contains(err.Error(), "rejected by the push rules") || strings.Contains(err.Error(), "blocked-name-hash") || strings.Contains(err.Error(), "secret detail") {
		t.Fatalf("a host-sent pushrules.skip switched the hook off: %v", err)
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("pushed past the global hook")
	}
}

func TestRemotePushHostSentAllowDefaultPushIsIgnored(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, rulesHook)
	p.cfg.RepoConfigAllow = []string{"pushrules.*"}
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	_, err := p.pushWith(t, c1, "trunk", map[string]string{"pushrules.allowDefaultPush": "true"})
	if err == nil || !strings.Contains(err.Error(), "default-branch-push") {
		t.Fatalf("a host-sent pushrules.allowDefaultPush allowed the default branch: %v", err)
	}
	if p.remoteBranch("trunk") != "" {
		t.Fatal("pushed to the default branch")
	}
}

func TestRemotePushRejectsADefaultBranchPushWithoutAnyHostConfig(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, rulesHook)
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if _, err := p.pushWith(t, c1, "trunk", nil); err == nil || !strings.Contains(err.Error(), "default-branch-push") {
		t.Fatalf("err = %v", err)
	}
}

func TestRemotePushOperatorPushConfigReachesTheHook(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, rulesHook)
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {PushConfig: map[string]string{"pushrules.allowDefaultPush": "true"}}}
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if _, err := p.pushWith(t, c1, "trunk", nil); err != nil {
		t.Fatalf("the operator's per-host push_config was not given to the hook: %v", err)
	}
	if p.remoteBranch("trunk") == "" {
		t.Fatal("not pushed")
	}
}

func TestRemotePushOperatorPushConfigWinsOverTheHost(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, rulesHook)
	p.cfg.RepoConfigAllow = []string{"pushrules.*"}
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {PushConfig: map[string]string{"pushrules.allowDefaultPush": "false"}}}
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if _, err := p.pushWith(t, c1, "trunk", map[string]string{"pushrules.allowDefaultPush": "true"}); err == nil {
		t.Fatal("the host overrode the operator's push_config")
	}
}

func TestRemotePushWithoutAnyPrePushHookIsRefused(t *testing.T) {
	p := newPushFx(t, 0)
	p.writeGlobalConfig(t, "")
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if _, err := p.pushWith(t, c1, "feat/x", nil); err == nil {
		t.Fatal("pushed without any pre-push hook on the main gatekeeper")
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("pushed without a hook")
	}
	if slices.Contains(p.subs(), "push") {
		t.Fatalf("git push ran without a hook: %v", p.subs())
	}
}

func TestRemotePushHookStderrIsRelayedBounded(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, "#!/bin/sh\ni=0; while [ $i -lt 400 ]; do echo \"line $i of a very long complaint\" >&2; i=$((i+1)); done\nexit 1\n")
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	_, err := p.pushWith(t, c1, "feat/x", nil)
	if err == nil || strings.Contains(err.Error(), "line 0 of") || len(err.Error()) > 200 {
		t.Fatalf("err = %v", err)
	}
}

func TestRemotePushHostValueOfAnOperatorKeyNeverReachesTheHook(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, "#!/bin/sh\nif git config --get-all pushrules.mode | grep -q host-says; then echo host value seen >&2; exit 1; fi\nexit 0\n")
	p.cfg.RepoConfigAllow = []string{"pushrules.*"}
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {PushConfig: map[string]string{"pushrules.mode": "operator"}}}
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if _, err := p.pushWith(t, c1, "feat/x", map[string]string{"pushrules.mode": "host-says"}); err != nil {
		t.Fatalf("the host's value reached the hook: %v", err)
	}
}

const ownAuthorHook = `#!/bin/sh
MINE=$(git config user.email)
while read lref lsha rref rsha; do
  for c in $(git rev-list "$lsha" --not --glob="refs/remotes/$1/*"); do
    [ "$(git log -1 --format=%ae "$c")" = "$MINE" ] || continue
    if git log -1 --format=%B "$c" | grep -q customer-x; then
      printf '  ERROR blocked-name-hash commit %s\n' "$c" >&2
      exit 1
    fi
  done
done
exit 0
`

func (p *pushFx) commitBy(t *testing.T, email, msg, file string) string {
	t.Helper()
	mustWrite(t, filepath.Join(p.src, file), msg+"\n", 0o644)
	sh(t, p.src, "add", "-A")
	cmd := exec.Command("git", "-C", p.src, "commit", "-q", "-m", msg)
	cmd.Env = append(gitEnv(), "GIT_AUTHOR_NAME=Host Author", "GIT_AUTHOR_EMAIL="+email, "GIT_AUTHOR_DATE="+aliceDate, "GIT_COMMITTER_DATE="+aliceDate)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("commit: %v\n%s", err, out)
	}
	return sh(t, p.src, "rev-parse", "HEAD")
}

func TestRemotePushLintsCommitsWhoseAuthorIsNotTheUser(t *testing.T) {
	for _, email := range []string{"somebody@example.org", aliceMail} {
		t.Run(email, func(t *testing.T) {
			p := newPushFx(t, 0)
			p.installPushHook(t, ownAuthorHook)
			c1 := p.commitBy(t, email, "feat: customer-x thing", "a.txt")
			p.upload(t)
			_, err := p.pushWith(t, c1, "feat/x", nil)
			if err == nil || !strings.Contains(err.Error(), "rejected by the push rules") {
				t.Fatalf("a commit of the host's choice of author skipped the rules: %v", err)
			}
			if p.remoteBranch("feat/x") != "" {
				t.Fatal("pushed past the rules")
			}
		})
	}
}

func TestRemotePushRuleRelayNamesNoCustomerRuleAndNoDetail(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, "#!/bin/sh\nprintf '  ERROR blocked-name-hash commit abc1234 (file.txt:3)\\n        Contains a known customer name\\n  ERROR signed commit abc1234\\n' >&2\nexit 1\n")
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	_, err := p.pushWith(t, c1, "feat/x", nil)
	want := msgPushFailed + ": rejected by the push rules: signed"
	if err == nil || !strings.HasSuffix(err.Error(), want) || strings.Contains(err.Error(), "customer") || strings.Contains(err.Error(), "abc1234") {
		t.Fatalf("err = %v, want suffix %q", err, want)
	}
	r := p.lastRecord(t, "git_push")
	if !strings.Contains(r.Error, "blocked-name-hash") {
		t.Fatalf("the audit record lost the hook text: %+v", r)
	}
}

func TestRemotePushRefusesTooManyAuthorsBeforeSigning(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, "#!/bin/sh\nexit 0\n")
	var tip string
	for i := range maxPushAuthors + 1 {
		tip = p.commitBy(t, "author"+string(rune('a'+i))+"@example.org", "feat: n"+string(rune('a'+i)), "f"+string(rune('a'+i))+".txt")
	}
	p.upload(t)
	_, err := p.pushWith(t, tip, "feat/x", nil)
	if err == nil || !strings.Contains(err.Error(), msgTooManyAuthors) {
		t.Fatalf("err = %v", err)
	}
	if slices.Contains(p.subs(), "commit-tree") || slices.Contains(p.subs(), "push") {
		t.Fatalf("work done before the refusal: %v", p.subs())
	}
}

func TestRemotePushDropsHostKeysOfAnOperatorKeyWhateverTheAllowPatternsAre(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, "#!/bin/sh\nif git config --get-all pushrules.mode | grep -q host-says; then exit 1; fi\nexit 0\n")
	p.cfg.RepoConfigAllow = []string{"*.mode", "pushrules.*"}
	p.cfg.RemoteHosts = map[string]policy.RemoteHost{"example-host": {PushConfig: map[string]string{"pushrules.mode": "operator"}}}
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	if _, err := p.pushWith(t, c1, "feat/x", map[string]string{"PushRules.Mode": "host-says"}); err != nil {
		t.Fatalf("the host's value reached the hook: %v", err)
	}
}

func TestRemotePushRefusesAServerMergeSubjectBeforeSigning(t *testing.T) {
	for name, msg := range map[string]string{
		"one line":      "Merge x into 'main'\n\nbody with customer-x",
		"wrapped":       "Merge x\ninto 'main'\n\nbody with customer-x",
		"lower case":    "merge x into 'main'\n\nbody with customer-x",
		"leading space": "  Merge x into 'main'\n\nbody",
	} {
		t.Run(name, func(t *testing.T) {
			p := newPushFx(t, 0)
			p.installPushHook(t, "#!/bin/sh\nexit 0\n")
			c1 := p.commitBy(t, "somebody@example.org", msg, "a.txt")
			p.upload(t)
			_, err := p.pushWith(t, c1, "feat/x", nil)
			if err == nil || !strings.Contains(err.Error(), msgServerMerge) {
				t.Fatalf("err = %v", err)
			}
			if slices.Contains(p.subs(), "commit-tree") || slices.Contains(p.subs(), "push") || p.remoteBranch("feat/x") != "" {
				t.Fatalf("work done before the refusal: %v", p.subs())
			}
		})
	}
}

func TestRemotePushAcceptsAnAuthorEmailWithAnApostrophe(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, ownAuthorHook)
	c1 := p.commitBy(t, "o'brien@example.org", "feat: fine", "a.txt")
	p.upload(t)
	if _, err := p.pushWith(t, c1, "feat/x", nil); err != nil {
		t.Fatalf("a valid author email was refused: %v", err)
	}
}

func TestRemotePushBacksOffAfterRepeatedRuleRejections(t *testing.T) {
	p := newPushFx(t, 0)
	p.installPushHook(t, "#!/bin/sh\nprintf '  ERROR blocked-name-hash x\\n' >&2\nexit 1\n")
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	for i := range maxPushRejects {
		if _, err := p.pushWith(t, c1, "feat/x", nil); err == nil || !strings.Contains(err.Error(), "rejected by the push rules") {
			t.Fatalf("attempt %d: %v", i, err)
		}
	}
	before := len(p.subs())
	_, err := p.pushWith(t, c1, "feat/x", nil)
	if err == nil || !strings.Contains(err.Error(), msgPushBackoff) {
		t.Fatalf("err = %v", err)
	}
	if len(p.subs()) != before {
		t.Fatalf("git ran during the back-off: %v", p.subs()[before:])
	}
}

func TestRemotePushHookPhaseHasATotalBudget(t *testing.T) {
	old := hookPhaseBudget
	hookPhaseBudget = 400 * time.Millisecond
	t.Cleanup(func() { hookPhaseBudget = old })
	p := newPushFx(t, 0)
	p.installPushHook(t, "#!/bin/sh\nsleep 20\n")
	c1 := p.commit(t, "feat: a", map[string]string{"a.txt": "1\n"})
	p.upload(t)
	start := time.Now()
	_, err := p.pushWith(t, c1, "feat/x", nil)
	if err == nil || time.Since(start) > 8*time.Second {
		t.Fatalf("took %s, err %v", time.Since(start), err)
	}
	if p.remoteBranch("feat/x") != "" {
		t.Fatal("pushed past a hung hook")
	}
}
