package remoteproxy

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remotegit"
)

func stripSignature(obj []byte) []byte {
	out := string(obj)
	start := strings.Index(out, "\ngpgsig ")
	end := strings.Index(out, "\n\n")
	if start < 0 || end < start {
		return obj
	}
	return []byte(out[:start] + out[end:])
}

func TestCommitRefusesAnUnsignedObjectFromTheHost(t *testing.T) {
	r := newRig(t)
	base := runGit(t, r.repo, "rev-parse", "HEAD")
	r.host.buildCommit = func(args hostproto.CommitArgs) ([]byte, error) {
		raw, err := gitCommitObject(t, r.repo, args)
		if err != nil {
			return nil, err
		}
		return stripSignature(raw), nil
	}
	r.stage("b.txt", "b\n")
	_, err := r.commit("feat: add b")
	if err == nil || !strings.Contains(err.Error(), "no signature") {
		t.Fatalf("err = %v, want a refusal for the missing signature", err)
	}
	if got := runGit(t, r.repo, "rev-parse", "refs/heads/main"); got != base {
		t.Fatalf("branch moved to %s", got)
	}
}

func TestCommitVerifiesWithAConfiguredKeyring(t *testing.T) {
	r := newRig(t)
	base := runGit(t, r.repo, "rev-parse", "HEAD")
	r.c.Verify = remotegit.Verifier{SSHAllowedSigners: filepath.Join(t.TempDir(), "missing")}
	r.stage("b.txt", "b\n")
	if _, err := r.commit("feat: add b"); err == nil {
		t.Fatal("a commit whose signature cannot be verified was adopted")
	}
	if got := runGit(t, r.repo, "rev-parse", "refs/heads/main"); got != base {
		t.Fatalf("branch moved to %s", got)
	}
}
