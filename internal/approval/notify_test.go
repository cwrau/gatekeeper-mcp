package approval

import (
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeScript(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "n.sh")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body+"\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestExecNotifierUsesEnvNotArgv(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	script := writeScript(t, `printf '%s|%s|%s|%s|%s|%s' "$GATEKEEPER_KIND" "$GATEKEEPER_APPROVAL_ID" "$GATEKEEPER_SUMMARY" "$GATEKEEPER_TIER" "$GATEKEEPER_URL" "$#" > `+out)
	n := ExecNotifier{Argv: []string{script}}
	if err := n.Notify(context.Background(), Notification{Kind: "approval", ID: "id1", Summary: "push x", URL: "https://g/a/u", Tier: 2}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := strings.TrimSpace(string(data)); got != "approval|id1|push x|2|https://g/a/u|0" {
		t.Fatalf("got %q", got)
	}
}

func TestExecNotifierArgvCarriesNothingFromNotification(t *testing.T) {
	out := filepath.Join(t.TempDir(), "out")
	script := writeScript(t, `printf '%s|' "$#" > `+out+`; for a in "$@"; do printf '[%s]' "$a" >> `+out+`; done`)
	n := ExecNotifier{Argv: []string{script, "static1", "static2"}}
	note := Notification{Kind: "approval", ID: "ID-MARK", Summary: "SUMMARY-MARK $(touch /nonexistent/x) ; `id`", URL: "https://g/a/SECRET-MARK", Tier: 7}
	if err := n.Notify(context.Background(), note); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); got != "2|[static1][static2]" {
		t.Fatalf("argv = %q, want only the static args", got)
	}
}

func TestExecNotifierEnvIsLiteralAndOverridesInherited(t *testing.T) {
	t.Setenv("GATEKEEPER_URL", "stale-inherited")
	out := filepath.Join(t.TempDir(), "out")
	script := writeScript(t, `printf '%s|%s' "$GATEKEEPER_SUMMARY" "$GATEKEEPER_URL" > `+out)
	summary := "a $(x) `y` \"q\" 'z' ; | & * ?"
	if err := (ExecNotifier{Argv: []string{script}}).Notify(context.Background(), Notification{Summary: summary, URL: "https://g/a/real"}); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); got != summary+"|https://g/a/real" {
		t.Fatalf("got %q", got)
	}
}

func TestExecNotifierNonZeroExitIsError(t *testing.T) {
	script := writeScript(t, "echo nope >&2; exit 3")
	err := (ExecNotifier{Argv: []string{script}}).Notify(context.Background(), Notification{URL: "https://g/a/SECRET"})
	if err == nil {
		t.Fatal("expected error for exit 3")
	}
	if !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("err = %v", err)
	}
	if strings.Contains(err.Error(), "SECRET") {
		t.Fatalf("error leaks URL: %v", err)
	}
}

func TestExecNotifierHangingScriptKilledOnTimeout(t *testing.T) {
	marker := filepath.Join(t.TempDir(), "finished")
	script := writeScript(t, "exec sleep 30; touch "+marker)
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	begin := time.Now()
	err := (ExecNotifier{Argv: []string{script}}).Notify(ctx, Notification{})
	if err == nil {
		t.Fatal("expected error from killed script")
	}
	if took := time.Since(begin); took > 5*time.Second {
		t.Fatalf("hanging script not killed promptly: %v", took)
	}
	if _, statErr := os.Stat(marker); !errors.Is(statErr, fs.ErrNotExist) {
		t.Fatalf("script ran to completion: %v", statErr)
	}
}

func TestExecNotifierMissingBinaryIsError(t *testing.T) {
	missing := filepath.Join(t.TempDir(), "does-not-exist")
	err := (ExecNotifier{Argv: []string{missing}}).Notify(context.Background(), Notification{})
	if !errors.Is(err, fs.ErrNotExist) {
		t.Fatalf("err = %v, want fs.ErrNotExist", err)
	}
	err = (ExecNotifier{Argv: []string{"gatekeeper-no-such-binary-xyz"}}).Notify(context.Background(), Notification{})
	if err == nil {
		t.Fatal("expected error for binary not on PATH")
	}
}

func TestExecNotifierEmptyArgvIsNoop(t *testing.T) {
	if err := (ExecNotifier{}).Notify(context.Background(), Notification{}); err != nil {
		t.Fatal(err)
	}
	if err := (ExecNotifier{Argv: []string{}}).Notify(context.Background(), Notification{}); err != nil {
		t.Fatal(err)
	}
}

func TestExecNotifierActionEnv(t *testing.T) {
	t.Setenv("GATEKEEPER_ACTION", "stale")
	t.Setenv("GATEKEEPER_ACTION_ID", "stale")
	t.Setenv("GATEKEEPER_APPROVAL_ID", "stale")
	out := filepath.Join(t.TempDir(), "out")
	script := writeScript(t, `printf '%s|%s|%s|%s|%s|%s' "$GATEKEEPER_KIND" "$GATEKEEPER_ACTION" "$GATEKEEPER_ACTION_ID" "$GATEKEEPER_APPROVAL_ID" "$GATEKEEPER_SUMMARY" "$GATEKEEPER_URL" > `+out)
	n := ExecNotifier{Argv: []string{script}}
	note := Notification{Kind: "action", Action: "browser_login", ID: "0123456789ab", Summary: "tool needs a login", URL: "https://g/act/0123456789ab"}
	if err := n.Notify(context.Background(), note); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(out)
	if err != nil {
		t.Fatal(err)
	}
	if got := string(data); got != "action|browser_login|0123456789ab||tool needs a login|https://g/act/0123456789ab" {
		t.Fatalf("got %q", got)
	}
	if err := n.Notify(context.Background(), Notification{Kind: "approval", ID: "id1"}); err != nil {
		t.Fatal(err)
	}
	data, _ = os.ReadFile(out)
	if got := string(data); got != "approval|||id1||" {
		t.Fatalf("approval env: %q", got)
	}
}
