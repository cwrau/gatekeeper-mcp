package remoteproxy

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

func TestDownloadAssemblesChunksAndVerifiesTheDigest(t *testing.T) {
	c, f := newTestClient(t)
	c.ChunkSize = 10
	data := bytes.Repeat([]byte("0123456789abc"), 4)
	info := f.serveDownload(data, 10)
	dest := filepath.Join(t.TempDir(), "d.bundle")
	if err := c.Download(context.Background(), info, dest); err != nil {
		t.Fatal(err)
	}
	got, _ := os.ReadFile(dest)
	if !bytes.Equal(got, data) || f.count("download") != 6 {
		t.Fatalf("got %d bytes, %d requests", len(got), f.count("download"))
	}
	if fi, _ := os.Stat(dest); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode = %v", fi.Mode())
	}
	if f.authFailed != 0 {
		t.Fatal("bad signature on a chunk request")
	}
}

func TestDownloadRetriesTransientChunks(t *testing.T) {
	c, f := newTestClient(t)
	c.ChunkSize = 10
	info := f.serveDownload(bytes.Repeat([]byte("x"), 25), 10)
	f.statusFor["download"] = []int{524, 502}
	dest := filepath.Join(t.TempDir(), "d.bundle")
	if err := c.Download(context.Background(), info, dest); err != nil {
		t.Fatal(err)
	}
	if f.count("download") != 5 {
		t.Fatalf("requests = %d", f.count("download"))
	}
	if got, _ := os.ReadFile(dest); len(got) != 25 {
		t.Fatalf("len = %d", len(got))
	}
}

func TestDownloadGivesUpAsUnreachable(t *testing.T) {
	c, f := newTestClient(t)
	info := f.serveDownload([]byte("x"), 0)
	f.statusFor["download"] = []int{530, 530, 530}
	dest := filepath.Join(t.TempDir(), "d.bundle")
	err := c.Download(context.Background(), info, dest)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v", err)
	}
	if _, serr := os.Stat(dest); serr == nil {
		t.Fatal("partial file left behind")
	}
}

func TestDownloadRejectsAWrongDigestAndRemovesTheFile(t *testing.T) {
	c, f := newTestClient(t)
	info := f.serveDownload([]byte("payload"), 0)
	info.SHA256 = "00" + info.SHA256[2:]
	dest := filepath.Join(t.TempDir(), "d.bundle")
	if err := c.Download(context.Background(), info, dest); err == nil {
		t.Fatal("wrong digest accepted")
	}
	if _, err := os.Stat(dest); err == nil {
		t.Fatal("rejected download left behind")
	}
}

func TestDownloadRejectsOversizedAndShortChunks(t *testing.T) {
	for name, mangle := range map[string]func(int, []byte) []byte{
		"oversized": func(n int, p []byte) []byte { return append(bytes.Clone(p), 'x') },
		"short":     func(n int, p []byte) []byte { return p[:len(p)-1] },
		"empty":     func(n int, p []byte) []byte { return nil },
	} {
		t.Run(name, func(t *testing.T) {
			c, f := newTestClient(t)
			c.ChunkSize = 10
			info := f.serveDownload(bytes.Repeat([]byte("y"), 25), 10)
			f.dlMangle = mangle
			dest := filepath.Join(t.TempDir(), "d.bundle")
			if err := c.Download(context.Background(), info, dest); err == nil {
				t.Fatal("bad chunk accepted")
			}
			if _, err := os.Stat(dest); err == nil {
				t.Fatal("rejected download left behind")
			}
		})
	}
}

func TestDownloadRejectsUnsignedAndForgedChunks(t *testing.T) {
	for name, set := range map[string]func(f *fakeHost){
		"unsigned chunk":      func(f *fakeHost) { f.dlUnsigned = true },
		"missing hash header": func(f *fakeHost) { f.dlNoHash = true },
		"signed hash not of body": func(f *fakeHost) {
			f.dlMangle = func(n int, p []byte) []byte { return append(bytes.Clone(p[:len(p)-1]), '!') }
		},
		"signed hash of other chunk": func(f *fakeHost) {
			f.dlHash = func(n int, h string) string { return hostauthHash("other") }
		},
	} {
		t.Run(name, func(t *testing.T) {
			c, f := newTestClient(t)
			c.ChunkSize = 10
			info := f.serveDownload(bytes.Repeat([]byte("y"), 25), 10)
			set(f)
			dest := filepath.Join(t.TempDir(), "d.bundle")
			err := c.Download(context.Background(), info, dest)
			if err == nil {
				t.Fatal("unverified chunk accepted")
			}
			if f.count("download") != 1 {
				t.Fatalf("requests = %d, unverified chunks must not be retried", f.count("download"))
			}
			if _, serr := os.Stat(dest); serr == nil {
				t.Fatal("rejected download left behind")
			}
		})
	}
}

func TestDownloadUnsignedTransientStatusStillRetries(t *testing.T) {
	c, f := newTestClient(t)
	info := f.serveDownload([]byte("payload"), 0)
	f.statusFor["download"] = []int{503}
	dest := filepath.Join(t.TempDir(), "d.bundle")
	if err := c.Download(context.Background(), info, dest); err != nil {
		t.Fatal(err)
	}
	if f.count("download") != 2 {
		t.Fatalf("requests = %d", f.count("download"))
	}
}

func TestDownloadSignedErrorStatusIsNotRetried(t *testing.T) {
	c, f := newTestClient(t)
	info := f.serveDownload([]byte("payload"), 0)
	f.statusFor["download"] = []int{404}
	dest := filepath.Join(t.TempDir(), "d.bundle")
	err := c.Download(context.Background(), info, dest)
	var se *StatusError
	if !errors.As(err, &se) || se.Code != 404 || f.count("download") != 1 {
		t.Fatalf("err = %v, requests = %d", err, f.count("download"))
	}
}

func hostauthHash(s string) string { return hostauth.BodyHash([]byte(s)) }

func TestDownloadRejectsHostileDescriptorsBeforeAnyRequest(t *testing.T) {
	good := hostproto.DownloadInfo{ID: testDownload, Size: 20, Chunks: 2, SHA256: "aa" + string(bytes.Repeat([]byte("b"), 62))}
	cases := map[string]func(i *hostproto.DownloadInfo){
		"bad id":         func(i *hostproto.DownloadInfo) { i.ID = "../x" },
		"zero size":      func(i *hostproto.DownloadInfo) { i.Size = 0 },
		"negative size":  func(i *hostproto.DownloadInfo) { i.Size = -5 },
		"over the cap":   func(i *hostproto.DownloadInfo) { i.Size = 1 << 40; i.Chunks = 1 << 20 },
		"chunk mismatch": func(i *hostproto.DownloadInfo) { i.Chunks = 3 },
		"zero chunks":    func(i *hostproto.DownloadInfo) { i.Chunks = 0 },
		"bad digest":     func(i *hostproto.DownloadInfo) { i.SHA256 = "zz" },
		"upper digest":   func(i *hostproto.DownloadInfo) { i.SHA256 = string(bytes.Repeat([]byte("A"), 64)) },
	}
	for name, mut := range cases {
		t.Run(name, func(t *testing.T) {
			c, f := newTestClient(t)
			c.ChunkSize = 10
			c.MaxDownload = 1 << 20
			info := good
			mut(&info)
			dest := filepath.Join(t.TempDir(), "d.bundle")
			if err := c.Download(context.Background(), info, dest); err == nil {
				t.Fatal("hostile descriptor accepted")
			}
			if f.count("download") != 0 {
				t.Fatal("request sent for a rejected descriptor")
			}
			if _, err := os.Stat(dest); err == nil {
				t.Fatal("file created")
			}
		})
	}
}

func TestDownloadRefusesToOverwrite(t *testing.T) {
	c, f := newTestClient(t)
	info := f.serveDownload([]byte("x"), 0)
	dest := filepath.Join(t.TempDir(), "d.bundle")
	if err := os.WriteFile(dest, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := c.Download(context.Background(), info, dest); err == nil {
		t.Fatal("overwrote an existing file")
	}
	if got, _ := os.ReadFile(dest); string(got) != "keep" {
		t.Fatalf("file = %q", got)
	}
}
