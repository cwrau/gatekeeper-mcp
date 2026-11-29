package hostlink

import (
	"bytes"
	"context"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

func bundleGit(t *testing.T, size int) *fakeGit {
	t.Helper()
	return &fakeGit{fetch: func(ctx context.Context, _ session.Session, _ hostproto.FetchArgs) (tools.FetchResult, error) {
		res := writeBundle(t, ctx, bytes.Repeat([]byte("d"), size))
		res.Branches = []string{"main", "feat/x"}
		return res, nil
	}}
}

func (e *env) downloadFiles() int {
	entries, _ := os.ReadDir(filepath.Join(e.downloadDir(), e.host))
	return len(entries)
}

func (e *env) serveAll(id string, chunks int) {
	e.t.Helper()
	for n := range chunks {
		if _, rec := e.getChunk(&e.signer, id, n); rec.Code != http.StatusOK {
			e.t.Fatalf("chunk %d: %d", n, rec.Code)
		}
	}
}

func TestDeleteDownloadReleasesFilesAndSlot(t *testing.T) {
	e := gitEnvWith(t, bundleGit(t, 2048), nil)
	sessID := e.newSession(&e.signer)
	var ids []string
	for range 4 {
		st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs())
		if st.State != hostproto.StateDone {
			t.Fatalf("%+v", st)
		}
		ids = append(ids, st.Output.Download.ID)
	}
	if st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs()); st.State != hostproto.StateFailed {
		t.Fatalf("fifth download accepted: %+v", st)
	}
	req, rec := e.doReq(&e.signer, "DELETE", hostproto.DownloadPath(ids[0]), nil)
	if rec.Code != http.StatusNoContent {
		t.Fatalf("delete: %d %s", rec.Code, rec.Body)
	}
	e.requireSigned(req, rec)
	if e.downloadFiles() != 3 {
		t.Fatalf("files after delete: %d", e.downloadFiles())
	}
	if _, rec := e.getChunk(&e.signer, ids[0], 0); rec.Code != http.StatusNotFound {
		t.Fatalf("deleted download served: %d", rec.Code)
	}
	if st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs()); st.State != hostproto.StateDone {
		t.Fatalf("slot not freed: %+v", st)
	}
}

func TestDeleteDownloadIsIdempotentAndUniform(t *testing.T) {
	e := gitEnvWith(t, bundleGit(t, 100), nil)
	other := e.addHost("other-host")
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	id := st.Output.Download.ID

	var ref string
	check := func(name string, code int, body string) {
		t.Helper()
		if code != http.StatusNotFound {
			t.Fatalf("%s: %d %s", name, code, body)
		}
		if ref == "" {
			ref = body
		}
		if body != ref {
			t.Fatalf("%s: body %q differs from %q", name, body, ref)
		}
	}
	for name, c := range map[string]struct {
		s  string
		id string
	}{
		"foreign host": {"other", id},
		"unknown id":   {"own", strings.Repeat("a", 32)},
		"malformed id": {"own", "not-an-id"},
	} {
		signer := &e.signer
		if c.s == "other" {
			signer = &other
		}
		req, rec := e.doReq(signer, "DELETE", hostproto.Base+"/downloads/"+c.id, nil)
		e.requireSigned(req, rec)
		check(name, rec.Code, rec.Body.String())
	}
	if e.downloadFiles() != 1 {
		t.Fatal("a refused delete removed the file")
	}
	if _, rec := e.getChunk(&e.signer, id, 0); rec.Code != http.StatusOK {
		t.Fatalf("owner lost its download to a foreign delete: %d", rec.Code)
	}

	if _, rec := e.doReq(&e.signer, "DELETE", hostproto.DownloadPath(id), nil); rec.Code != http.StatusNoContent {
		t.Fatalf("first delete: %d", rec.Code)
	}
	req, rec := e.doReq(&e.signer, "DELETE", hostproto.DownloadPath(id), nil)
	e.requireSigned(req, rec)
	check("repeat delete", rec.Code, rec.Body.String())
	if _, rec := e.doReq(nil, "DELETE", hostproto.DownloadPath(id), nil); rec.Code != http.StatusUnauthorized {
		t.Fatalf("unauthenticated delete: %d", rec.Code)
	}
}

func TestDeliveredDownloadNoLongerCountsAgainstTheSlotCap(t *testing.T) {
	e := gitEnvWith(t, bundleGit(t, 2048), nil)
	sessID := e.newSession(&e.signer)
	var ids []string
	for range 4 {
		st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs())
		if st.State != hostproto.StateDone {
			t.Fatalf("%+v", st)
		}
		ids = append(ids, st.Output.Download.ID)
	}
	e.getChunk(&e.signer, ids[0], 0)
	if st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs()); st.State != hostproto.StateFailed {
		t.Fatalf("a partly served download freed its slot: %+v", st)
	}
	e.getChunk(&e.signer, ids[0], 1)
	if st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs()); st.State != hostproto.StateDone {
		t.Fatalf("a fully served download still holds its slot: %+v", st)
	}
}

func TestDeliveredDownloadStaysForTheGraceThenItsFilesGo(t *testing.T) {
	e := gitEnvWith(t, bundleGit(t, 2048), nil)
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	id := st.Output.Download.ID
	e.serveAll(id, 2)

	e.clk.add(DefaultDeliveredGrace - time.Second)
	e.srv.sweep()
	if e.downloadFiles() != 1 {
		t.Fatal("files removed inside the grace")
	}
	if _, rec := e.getChunk(&e.signer, id, 1); rec.Code != http.StatusOK {
		t.Fatalf("chunk retry inside the grace: %d", rec.Code)
	}
	e.clk.add(2 * time.Second)
	e.srv.sweep()
	if e.downloadFiles() != 0 {
		t.Fatal("files kept after the grace")
	}
	if _, rec := e.getChunk(&e.signer, id, 0); rec.Code != http.StatusNotFound {
		t.Fatalf("download served after the grace: %d", rec.Code)
	}
}

func TestUndeliveredDownloadIsNotRemovedByTheGrace(t *testing.T) {
	e := gitEnvWith(t, bundleGit(t, 2048), nil)
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	id := st.Output.Download.ID
	e.getChunk(&e.signer, id, 0)
	e.clk.add(DefaultDeliveredGrace * 3)
	e.srv.sweep()
	if e.downloadFiles() != 1 {
		t.Fatal("a partly served download was swept before its TTL")
	}
}

func TestByteBudgetCountsOnlyFilesStillOnDisk(t *testing.T) {
	e := gitEnvWith(t, bundleGit(t, 600), func(o *Options) { o.MaxDownloadBytesPerHost = 1000 })
	sessID := e.newSession(&e.signer)
	st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs())
	if st.State != hostproto.StateDone {
		t.Fatalf("%+v", st)
	}
	e.serveAll(st.Output.Download.ID, 1)
	if st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs()); st.State != hostproto.StateFailed || !strings.Contains(st.Error, "download storage") {
		t.Fatalf("budget not held while the files exist: %+v", st)
	}
	e.clk.add(DefaultDeliveredGrace + time.Second)
	e.srv.sweep()
	if st := e.runCall(sessID, hostproto.ToolGitFetch, fetchArgs()); st.State != hostproto.StateDone {
		t.Fatalf("budget not freed once the files are gone: %+v", st)
	}
}

func TestFetchCarriesTheBranchNames(t *testing.T) {
	e := gitEnvWith(t, bundleGit(t, 100), nil)
	st := e.runCall(e.newSession(&e.signer), hostproto.ToolGitFetch, fetchArgs())
	if got := strings.Join(st.Output.Branches, ","); got != "main,feat/x" {
		t.Fatalf("branches = %q", got)
	}
	g := &fakeGit{fetch: func(context.Context, session.Session, hostproto.FetchArgs) (tools.FetchResult, error) {
		return tools.FetchResult{Empty: true, Stdout: "Already up to date.", Branches: []string{"main"}}, nil
	}}
	e2 := gitEnvWith(t, g, nil)
	st = e2.runCall(e2.newSession(&e2.signer), hostproto.ToolGitFetch, fetchArgs())
	if st.Output.Download != nil || len(st.Output.Branches) != 1 {
		t.Fatalf("%+v", st.Output)
	}
}
