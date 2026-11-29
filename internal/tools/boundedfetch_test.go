package tools

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestFetchSizeWatchdogCancelsAFetchThatWritesTooMuchInTotal(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.maxScratch = 40 << 20
	lim, err := rf.repo.BeginFetch(bg(), "fork", "https://example.test/me/proj.git")
	if err != nil {
		t.Fatal(err)
	}
	defer lim.Done()
	packDir := filepath.Join(rf.repo.Dir, ".git", "objects", "pack")
	if err := os.MkdirAll(packDir, 0o755); err != nil {
		t.Fatal(err)
	}
	half := lim.FileBytes/2 + 1
	for _, name := range []string{"tmp_pack_a", "tmp_idx_a", "tmp_rev_a"} {
		f, err := os.Create(filepath.Join(packDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if err := f.Truncate(half); err != nil {
			t.Fatal(err)
		}
		_ = f.Close()
	}
	if n := lim.FetchedBytes(); n <= lim.FileBytes {
		t.Fatalf("fetched bytes %d, limit %d", n, lim.FileBytes)
	}
	old := fetchWatchInterval
	fetchWatchInterval = 10 * time.Millisecond
	t.Cleanup(func() { fetchWatchInterval = old })
	ctx, cancel := context.WithCancel(bg())
	defer cancel()
	stop := watchFetchSize(cancel, lim)
	select {
	case <-ctx.Done():
	case <-time.After(10 * time.Second):
		t.Fatal("the watchdog did not cancel")
	}
	if over := stop(); over <= lim.FileBytes {
		t.Fatalf("reported %d", over)
	}
}

func TestFetchSizeWatchdogLeavesASmallFetchAlone(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.maxScratch = 40 << 20
	lim, err := rf.repo.BeginFetch(bg(), "fork", "https://example.test/me/proj.git")
	if err != nil {
		t.Fatal(err)
	}
	defer lim.Done()
	fetchWatchInterval = 10 * time.Millisecond
	t.Cleanup(func() { fetchWatchInterval = 200 * time.Millisecond })
	ctx, cancel := context.WithCancel(bg())
	defer cancel()
	stop := watchFetchSize(cancel, lim)
	time.Sleep(60 * time.Millisecond)
	if over := stop(); over != 0 || ctx.Err() != nil {
		t.Fatalf("over %d, ctx %v", over, ctx.Err())
	}
}

func TestParallelFetchesCannotTogetherOvershootTheHostQuota(t *testing.T) {
	rf := newRemoteFixture(t, 0)
	rf.maxScratch = 40 << 20
	first, err := rf.repo.BeginFetch(bg(), "fork", "https://example.test/me/proj.git")
	if err != nil {
		t.Fatal(err)
	}
	other, err := rf.mgr.Repo("example-host", "0123456789abcdef0123456789abcdef", "https://example.test/me/other.git")
	if err != nil {
		t.Fatal(err)
	}
	var held []func()
	var failed bool
	for range 6 {
		lim, err := other.BeginFetch(bg(), "fork", "https://example.test/me/other.git")
		if err != nil {
			failed = true
			break
		}
		held = append(held, lim.Done)
	}
	for _, d := range held {
		d()
	}
	first.Done()
	if !failed {
		t.Fatal("seven parallel fetches each reserved a quarter of the quota without being refused")
	}
}
