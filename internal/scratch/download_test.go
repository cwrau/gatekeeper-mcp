package scratch

import (
	"errors"
	"path/filepath"
	"testing"
	"time"
)

func TestDailyDownloadCounterIsSeparateFromUploadsAndPersisted(t *testing.T) {
	state := filepath.Join(t.TempDir(), "state")
	m, clk := quotaMgr(t, Config{Dir: t.TempDir()}, state)
	if err := m.ChargeDownload("example-host", 60, 100); err != nil {
		t.Fatal(err)
	}
	if err := m.ChargeUpload("example-host", 100, 100); err != nil {
		t.Fatalf("uploads share nothing with downloads: %v", err)
	}
	if err := m.ChargeDownload("example-host", 50, 100); !errors.Is(err, ErrDailyDownloadLimit) || err.Error() != "daily download limit reached" {
		t.Fatalf("err = %v", err)
	}
	if err := m.ChargeDownload("other-host", 90, 100); err != nil {
		t.Fatal(err)
	}
	if err := m.Close(); err != nil {
		t.Fatal(err)
	}
	m2, err := NewManager(state, func(string) (Config, bool) { return Config{}, true })
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m2.Close() })
	m2.SetClock(clk.now)
	if err := m2.ChargeDownload("example-host", 50, 100); !errors.Is(err, ErrDailyDownloadLimit) {
		t.Fatalf("the counter did not survive a restart: %v", err)
	}
	clk.advance(24 * time.Hour)
	if err := m2.ChargeDownload("example-host", 100, 100); err != nil {
		t.Fatal(err)
	}
}
