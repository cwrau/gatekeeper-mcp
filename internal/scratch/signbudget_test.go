package scratch

import (
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestReserveSignatureNeverOvershootsTheLimitUnderConcurrency(t *testing.T) {
	m := mgr(t, func(string) (Config, bool) { return Config{Dir: t.TempDir()}, true })
	since := time.Now().Add(-time.Hour)
	var ok, refused atomic.Int32
	var wg sync.WaitGroup
	releases := make(chan func(), 32)
	for range 32 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			release, err := m.ReserveSignature("example-host", since, 5)
			switch {
			case err == nil:
				ok.Add(1)
				releases <- release
			case errors.Is(err, ErrSignBudget):
				refused.Add(1)
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	if ok.Load() != 5 || refused.Load() != 27 {
		t.Fatalf("granted %d, refused %d, want 5 and 27", ok.Load(), refused.Load())
	}
	close(releases)
	for r := range releases {
		r()
	}
	release, err := m.ReserveSignature("example-host", since, 5)
	if err != nil {
		t.Fatalf("a released reservation still counts: %v", err)
	}
	release()
}

func TestReserveSignatureCountsRecordedSignaturesAndOtherHostsNot(t *testing.T) {
	m := mgr(t, func(string) (Config, bool) { return Config{Dir: t.TempDir()}, true })
	since := time.Now().Add(-time.Hour)
	if _, err := m.ReserveSignature("other-host", since, 1); err != nil {
		t.Fatal(err)
	}
	if _, err := m.ReserveSignature("example-host", since, 1); err != nil {
		t.Fatalf("another host's reservation counted: %v", err)
	}
}
