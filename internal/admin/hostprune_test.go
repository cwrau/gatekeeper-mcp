package admin

import (
	"errors"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

func pruneAPI(t *testing.T, hook func(host string) (int, int, error)) (*Client, func(string)) {
	t.Helper()
	store, _ := openStore(t)
	mgr := approval.NewManager(time.Second, "https://g", nil)
	srv := httptest.NewServer((&API{Sessions: store, Approvals: mgr, PruneHostScratch: hook}).Handler())
	t.Cleanup(srv.Close)
	return &Client{Base: srv.URL, HTTP: srv.Client()}, func(name string) {
		if _, err := store.AddHost(name); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPruneHostScratch(t *testing.T) {
	var got string
	c, add := pruneAPI(t, func(host string) (int, int, error) {
		got = host
		return 3, 1, nil
	})
	add("example-host")
	res, err := c.PruneHost("example-host")
	if err != nil || res.Removed != 3 || res.Busy != 1 || got != "example-host" {
		t.Fatalf("%+v %v (hook saw %q)", res, err, got)
	}
}

func TestPruneHostScratchUnknownHostAndDisabledFeature(t *testing.T) {
	c, _ := pruneAPI(t, func(string) (int, int, error) { return 0, 0, nil })
	var apiErr *Error
	if _, err := c.PruneHost("nope"); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("unknown host: %v", err)
	}
	c, add := pruneAPI(t, nil)
	add("example-host")
	if _, err := c.PruneHost("example-host"); !errors.As(err, &apiErr) || apiErr.Status != 503 {
		t.Fatalf("remote hosts not enabled: %v", err)
	}
}

func TestPruneHostScratchFailureIsAnInternalError(t *testing.T) {
	c, add := pruneAPI(t, func(string) (int, int, error) { return 0, 0, errors.New("/secret/path: boom") })
	add("example-host")
	var apiErr *Error
	if _, err := c.PruneHost("example-host"); !errors.As(err, &apiErr) || apiErr.Status != 500 || apiErr.Message != "internal error" {
		t.Fatalf("%v", err)
	}
}

func TestPruneHostScratchOfAHostWithoutAConfigEntryIsNotFound(t *testing.T) {
	c, add := pruneAPI(t, func(string) (int, int, error) { return 0, 0, ErrUnknownHost })
	add("example-host")
	var apiErr *Error
	if _, err := c.PruneHost("example-host"); !errors.As(err, &apiErr) || apiErr.Status != 404 {
		t.Fatalf("err = %v", err)
	}
}
