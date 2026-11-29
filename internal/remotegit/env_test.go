package remotegit

import (
	"context"
	"slices"
	"sync"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
)

type envRecorder struct {
	mu   sync.Mutex
	envs [][]string
}

func (e *envRecorder) Run(ctx context.Context, dir string, env []string, name string, args ...string) (gitexec.Result, error) {
	e.mu.Lock()
	e.envs = append(e.envs, slices.Clone(env))
	e.mu.Unlock()
	return gitexec.OSRunner{}.Run(ctx, dir, env, name, args...)
}

func TestRemoteSideGitIgnoresGlobalAndSystemConfig(t *testing.T) {
	dir := newRepo(t)
	commit(t, dir, "a.txt", "a\n", "base")
	stage(t, dir, "b.txt", "b\n")
	rec := &envRecorder{}
	if _, err := gitexec.RunHardened(context.Background(), rec, repoFor(t, dir), gitexec.HardenedOpts{Index: true}, "write-tree"); err != nil {
		t.Fatal(err)
	}
	if len(rec.envs) == 0 {
		t.Fatal("no git command ran")
	}
	for _, env := range rec.envs {
		if !slices.Contains(env, "GIT_CONFIG_GLOBAL=/dev/null") || !slices.Contains(env, "GIT_CONFIG_NOSYSTEM=1") {
			t.Fatalf("env lacks config isolation: %v", env)
		}
	}
}
