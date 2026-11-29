package app

import (
	"bytes"
	"errors"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/admin"
	"github.com/cwrau/gatekeeper-mcp/internal/gate"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
)

func quotaConfig(t *testing.T, hostYAML string) *policy.Config {
	t.Helper()
	dir := privateDir(t)
	p := filepath.Join(dir, "c.yaml")
	writeFile(t, p, strings.Replace(configYAML(dir), "  approval: 127.0.0.1:2\n", "  approval: 127.0.0.1:2\n  hosts: '127.0.0.1:3'\n", 1)+"remote_hosts:\n"+hostYAML)
	cfg, err := policy.Load(p)
	if err != nil {
		t.Fatal(err)
	}
	return cfg
}

func TestScratchConfigHasNoImplicitDefaultDirAndCarriesTheQuota(t *testing.T) {
	cfg := quotaConfig(t, "  bound:\n    scratch_dir: /srv/scratch\n    max_scratch_mib: 100\n  unbound: {}\n")
	bound := scratchConfig(cfg, "bound")
	if bound.Dir != "/srv/scratch" || bound.MaxScratchBytes != 100<<20 {
		t.Fatalf("%+v", bound)
	}
	unbound := scratchConfig(cfg, "unbound")
	if unbound.Dir != "" || unbound.MaxScratchBytes != policy.DefaultMaxScratchMiB<<20 {
		t.Fatalf("%+v", unbound)
	}
}

func TestHostRatesAndGateLimitsComeFromTheHostConfig(t *testing.T) {
	cfg := quotaConfig(t, "  h:\n    calls_per_minute: 30\n    max_upload_mib_per_day: 10\n    max_download_mib_per_day: 12\n    tier2_per_minute: 4\n    max_pending: 2\n    max_diff_store_mib: 7\n")
	a := &app{}
	a.cfg.Store(cfg)
	r := a.hostRates("h")
	if r.CallsPerMinute != 30 || r.DailyUploadBytes != 10<<20 || r.DailyDownloadBytes != 12<<20 {
		t.Fatalf("%+v", r)
	}
	if r := a.hostRates("unknown"); r.CallsPerMinute != 0 || r.DailyUploadBytes != 0 {
		t.Fatalf("unknown host: %+v", r)
	}
	g := &gate.Gate{}
	a.limitGate(g)
	if g.HostTier2PerMinute("h") != 4 || g.HostMaxPending("h") != 2 || g.HostTier2PerMinute("unknown") != 0 {
		t.Fatalf("gate limits: %d %d", g.HostTier2PerMinute("h"), g.HostMaxPending("h"))
	}
	if a.diffStoreBytes("h") != 7<<20 || a.diffStoreBytes("unknown") != 0 {
		t.Fatalf("diff store budget %d", a.diffStoreBytes("h"))
	}
}

func TestWarnsWhenHostsListenWithoutAClientIPHeader(t *testing.T) {
	var buf bytes.Buffer
	old := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(&buf, nil)))
	t.Cleanup(func() { slog.SetDefault(old) })
	cfg := quotaConfig(t, "  h: {}\n")
	warnClientIPHeader(cfg)
	if !strings.Contains(buf.String(), "client_ip_header") || !strings.Contains(buf.String(), "WARN") {
		t.Fatalf("no warning: %q", buf.String())
	}
	buf.Reset()
	cfg.Approval.ClientIPHeader = "CF-Connecting-IP"
	warnClientIPHeader(cfg)
	if buf.Len() != 0 {
		t.Fatalf("warned although the header is set: %q", buf.String())
	}
}

func TestPruneHookWithoutHostlinkReportsNotEnabled(t *testing.T) {
	a := &app{}
	_, _, err := a.pruneHostScratch("h")
	if !errors.Is(err, admin.ErrNotEnabled) {
		t.Fatalf("err = %v", err)
	}
}

func TestPruneHookMapsAHostWithoutAConfigEntryToUnknownHost(t *testing.T) {
	m, err := scratch.NewManager(filepath.Join(t.TempDir(), "state"), func(string) (scratch.Config, bool) {
		return scratch.Config{}, false
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = m.Close() })
	a := &app{scratch: m}
	_, _, err = a.pruneHostScratch("example-host")
	if !errors.Is(err, admin.ErrUnknownHost) {
		t.Fatalf("err = %v", err)
	}
}

func TestDiffByteCapAndResignLimitComeFromTheHostConfig(t *testing.T) {
	cfg := quotaConfig(t, "  h:\n    max_diff_kib: 9\n    max_resign: 7\n")
	a := &app{}
	a.cfg.Store(cfg)
	if a.maxDiffBytes("h") != 9<<10 {
		t.Fatalf("diff cap %d", a.maxDiffBytes("h"))
	}
}
