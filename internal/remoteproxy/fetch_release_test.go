package remoteproxy

import (
	"bytes"
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func TestDeleteDownloadSendsSignedDelete(t *testing.T) {
	c, f := newTestClient(t)
	if err := c.DeleteDownload(context.Background(), testDownload); err != nil {
		t.Fatal(err)
	}
	if f.count("delete-download") != 1 || len(f.deleted) != 1 || f.deleted[0] != hostproto.DownloadPath(testDownload) {
		t.Fatalf("deleted = %v", f.deleted)
	}
	if f.authFailed != 0 {
		t.Fatal("bad signature on the delete")
	}
}

func TestDeleteDownloadTreatsNotFoundAsDone(t *testing.T) {
	c, f := newTestClient(t)
	f.statusFor["delete-download"] = []int{404}
	if err := c.DeleteDownload(context.Background(), testDownload); err != nil {
		t.Fatal(err)
	}
}

func TestDeleteDownloadRefusesBadIDsWithoutARequest(t *testing.T) {
	c, f := newTestClient(t)
	for _, id := range []string{"", "../../sessions/x", "ABC", strings.Repeat("a", 31), "a/b"} {
		if err := c.DeleteDownload(context.Background(), id); err == nil {
			t.Fatalf("id %q accepted", id)
		}
	}
	if f.count("delete-download") != 0 {
		t.Fatal("a request was sent")
	}
}

func TestDeleteDownloadReportsUnverifiedAndServerErrors(t *testing.T) {
	c, f := newTestClient(t)
	f.statusFor["delete-download"] = []int{500}
	if err := c.DeleteDownload(context.Background(), testDownload); err == nil {
		t.Fatal("a 500 was reported as success")
	}
}

func TestFetchChunk404ReachesTheAgentAsTheDownloadGoneText(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	info := r.host.serveDownload([]byte("PACK"), 0)
	r.answer(hostproto.CallOutput{Stdout: "x", Download: &info})
	r.host.statusFor["download"] = []int{404}
	_, err := r.c.Fetch(context.Background(), r.sess, fetchIn())
	if err == nil || err.Error() != "the download is no longer available, retry the fetch" {
		t.Fatalf("err = %v", err)
	}
}

func TestFetchReleasesTheDownloadAfterAnImport(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	info := r.host.serveDownload(bytes.Repeat([]byte("p"), 40), 0)
	r.answer(hostproto.CallOutput{Stdout: "x", Download: &info})
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err != nil {
		t.Fatal(err)
	}
	if len(r.host.deleted) != 1 || r.host.deleted[0] != hostproto.DownloadPath(testDownload) {
		t.Fatalf("deleted = %v", r.host.deleted)
	}
}

func TestFetchReleasesTheDownloadAfterAFailedImport(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	fo.importErr = errors.New("fsck failed")
	info := r.host.serveDownload([]byte("PACK"), 0)
	r.answer(hostproto.CallOutput{Stdout: "x", Download: &info})
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err == nil {
		t.Fatal("import failure not reported")
	}
	if len(r.host.deleted) != 1 {
		t.Fatalf("deleted = %v", r.host.deleted)
	}
}

func TestFetchReleasesTheDownloadAfterAFailedDownload(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	info := r.host.serveDownload(bytes.Repeat([]byte("z"), 64), 0)
	info.SHA256 = strings.Repeat("0", 64)
	r.answer(hostproto.CallOutput{Stdout: "x", Download: &info})
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err == nil {
		t.Fatal("bad digest accepted")
	}
	if len(fo.imports) != 0 || len(r.host.deleted) != 1 {
		t.Fatalf("imports=%v deleted=%v", fo.imports, r.host.deleted)
	}
}

func TestFetchWithAnInvalidDownloadIDSendsNoDelete(t *testing.T) {
	r := newRig(t)
	r.pushRig()
	info := r.host.serveDownload([]byte("PACK"), 0)
	info.ID = "../../x"
	r.answer(hostproto.CallOutput{Stdout: "x", Download: &info})
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err == nil {
		t.Fatal("bad id accepted")
	}
	if r.host.count("delete-download") != 0 {
		t.Fatal("a delete was sent for an invalid id")
	}
}

func TestAFailingDeleteNeverFailsTheFetch(t *testing.T) {
	for _, code := range []int{404, 500, 530} {
		r := newRig(t)
		fo := r.pushRig()
		info := r.host.serveDownload([]byte("PACK"), 0)
		r.answer(hostproto.CallOutput{Stdout: "done", Download: &info})
		r.host.statusFor["delete-download"] = []int{code, code, code, code}
		out, err := r.c.Fetch(context.Background(), r.sess, fetchIn())
		if err != nil || out != "done" || len(fo.imports) != 1 {
			t.Fatalf("code %d: out=%q err=%v imports=%v", code, out, err, fo.imports)
		}
	}
}

func TestFetchPrunesAfterTheImport(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	info := r.host.serveDownload([]byte("PACK"), 0)
	r.answer(hostproto.CallOutput{Stdout: "x", Download: &info, Branches: []string{"main", "feat/x"}})
	if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err != nil {
		t.Fatal(err)
	}
	if len(fo.pruned) != 1 || strings.Join(fo.pruned[0], ",") != "main,feat/x" {
		t.Fatalf("pruned = %v", fo.pruned)
	}
}

func TestFetchPrunesWhenNothingWasDownloaded(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	r.answer(hostproto.CallOutput{Stdout: "x", Branches: []string{"main"}})
	out, err := r.c.Fetch(context.Background(), r.sess, fetchIn())
	if err != nil || out != upToDateText {
		t.Fatalf("out=%q err=%v", out, err)
	}
	if len(fo.pruned) != 1 || len(fo.imports) != 0 {
		t.Fatalf("pruned=%v imports=%v", fo.pruned, fo.imports)
	}
}

func TestFetchRefusesAHostileBranchListBeforeAnyWork(t *testing.T) {
	many := make([]string, hostproto.MaxBranches+1)
	for i := range many {
		many[i] = "b" + strings.Repeat("a", i%7) + string(rune('a'+i%26)) + string(rune('a'+i/26%26)) + string(rune('a'+i/676))
	}
	for name, list := range map[string][]string{
		"traversal": {"../x"}, "dotdot": {"a..b"}, "full ref": {"refs/heads/x"}, "duplicate": {"a", "a"},
		"control": {"a\x01"}, "too many": many,
	} {
		t.Run(name, func(t *testing.T) {
			r := newRig(t)
			fo := r.pushRig()
			info := r.host.serveDownload([]byte("PACK"), 0)
			r.answer(hostproto.CallOutput{Stdout: "x", Download: &info, Branches: list})
			if _, err := r.c.Fetch(context.Background(), r.sess, fetchIn()); err == nil {
				t.Fatal("hostile list accepted")
			}
			if len(fo.pruned) != 0 || len(fo.imports) != 0 {
				t.Fatalf("pruned=%v imports=%v", fo.pruned, fo.imports)
			}
		})
	}
}

func TestFetchPruneFailureIsAFixedText(t *testing.T) {
	r := newRig(t)
	fo := r.pushRig()
	fo.pruneErr = errors.New("update-ref failed in " + r.repo)
	r.answer(hostproto.CallOutput{Stdout: "x", Branches: []string{"main"}})
	_, err := r.c.Fetch(context.Background(), r.sess, fetchIn())
	if err == nil || err.Error() != pruneFailedText {
		t.Fatalf("err = %v", err)
	}
}
