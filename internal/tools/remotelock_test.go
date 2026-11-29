package tools

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestLockRemoteRepoWaitStopsWhenTheContextEnds(t *testing.T) {
	const dir = "/lock-test/ctx"
	unlock, err := lockRemoteRepo(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := lockRemoteRepo(ctx, dir); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v", err)
	}
	if time.Since(start) > 5*time.Second {
		t.Fatal("the wait ignored the deadline")
	}
	unlock()
	again, err := lockRemoteRepo(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	again()
	if n := remoteRepoLockCount(); n != 0 {
		t.Fatalf("%d locks leaked", n)
	}
}

func TestLockRemoteRepoSerialises(t *testing.T) {
	const dir = "/lock-test/serial"
	first, err := lockRemoteRepo(context.Background(), dir)
	if err != nil {
		t.Fatal(err)
	}
	got := make(chan func(), 1)
	go func() {
		u, err := lockRemoteRepo(context.Background(), dir)
		if err != nil {
			t.Error(err)
			got <- func() {}
			return
		}
		got <- u
	}()
	select {
	case <-got:
		t.Fatal("second lock acquired while the first is held")
	case <-time.After(100 * time.Millisecond):
	}
	first()
	select {
	case u := <-got:
		u()
	case <-time.After(5 * time.Second):
		t.Fatal("second lock never acquired")
	}
}
