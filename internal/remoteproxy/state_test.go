package remoteproxy

import (
	"context"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

func enrollServer(t *testing.T, status int, got *hostproto.EnrollRequest) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if serveServerKey(w, r) {
			return
		}
		if r.URL.Path != hostproto.PathEnroll || r.Method != http.MethodPost {
			http.NotFound(w, r)
			return
		}
		if r.Header.Get("X-Gk-Signature") != "" {
			t.Error("enroll must be unsigned")
		}
		if got != nil {
			if err := json.NewDecoder(r.Body).Decode(got); err != nil {
				t.Error(err)
			}
		}
		if status == http.StatusOK {
			body, _ := json.Marshal(hostauth.EnrollResponse{ServerKey: base64.StdEncoding.EncodeToString(testServerPub)})
			signedReply(w, r, testServerPriv, status, body)
			return
		}
		w.WriteHeader(status)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestEnrollWritesPrivateIdentity(t *testing.T) {
	var got hostproto.EnrollRequest
	srv := enrollServer(t, 200, &got)
	dir := filepath.Join(t.TempDir(), "state")
	res, err := Enroll(context.Background(), nil, srv.URL, "tok", testHost, dir, testFingerprint)
	if err != nil {
		t.Fatal(err)
	}
	if got.Host != testHost || got.Token != "tok" || got.PubKey != res.PublicKey {
		t.Fatalf("server saw %+v, result %+v", got, res)
	}
	assertMode(t, dir, 0o700)
	assertMode(t, filepath.Join(dir, KeyFile), 0o600)
	assertMode(t, filepath.Join(dir, IdentityFile), 0o600)
	id, err := LoadIdentity(dir)
	if err != nil {
		t.Fatal(err)
	}
	pub, _ := base64.StdEncoding.DecodeString(res.PublicKey)
	if id.Host != testHost || id.URL != srv.URL || !id.Key.Public().(ed25519.PublicKey).Equal(ed25519.PublicKey(pub)) {
		t.Fatalf("identity %+v does not match", id)
	}
	if strings.Contains(mustJSON(t, res), "tok") {
		t.Fatal("result must not echo the token")
	}
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func assertMode(t *testing.T, path string, want os.FileMode) {
	t.Helper()
	fi, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != want {
		t.Fatalf("%s mode %v, want %v", path, fi.Mode().Perm(), want)
	}
}

func TestEnrollRefusesToOverwrite(t *testing.T) {
	srv := enrollServer(t, 200, nil)
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := Enroll(context.Background(), nil, srv.URL, "tok", testHost, dir, testFingerprint); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(filepath.Join(dir, KeyFile))
	_, err := Enroll(context.Background(), nil, srv.URL, "tok2", "other-host", dir, testFingerprint)
	if !errors.Is(err, ErrExists) {
		t.Fatalf("err = %v", err)
	}
	after, _ := os.ReadFile(filepath.Join(dir, KeyFile))
	if string(before) != string(after) {
		t.Fatal("key was overwritten")
	}
}

func TestEnrollFailureRemovesKey(t *testing.T) {
	srv := enrollServer(t, 403, nil)
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := Enroll(context.Background(), nil, srv.URL, "tok", testHost, dir, testFingerprint); err == nil {
		t.Fatal("expected failure")
	}
	if _, err := LoadIdentity(dir); !errors.Is(err, ErrNotEnrolled) {
		t.Fatalf("identity left behind: %v", err)
	}
}

func TestEnrollUnreachableRemovesKey(t *testing.T) {
	srv := enrollServer(t, 200, nil)
	url := srv.URL
	srv.Close()
	dir := filepath.Join(t.TempDir(), "state")
	_, err := Enroll(context.Background(), nil, url, "tok", testHost, dir, testFingerprint)
	if !errors.Is(err, ErrUnreachable) {
		t.Fatalf("err = %v", err)
	}
	if _, err := LoadIdentity(dir); !errors.Is(err, ErrNotEnrolled) {
		t.Fatal("identity left behind")
	}
}

func TestValidateURL(t *testing.T) {
	ok := map[string]string{
		"https://gk.example.com":       "https://gk.example.com",
		"https://gk.example.com/":      "https://gk.example.com",
		"http://127.0.0.1:8789":        "http://127.0.0.1:8789",
		"http://localhost:1":           "http://localhost:1",
		"http://[::1]:9":               "http://[::1]:9",
		"https://gk.example.com/p/rx/": "https://gk.example.com/p/rx",
	}
	for in, want := range ok {
		if got, err := ValidateURL(in); err != nil || got != want {
			t.Errorf("%q: got %q %v", in, got, err)
		}
	}
	for _, in := range []string{
		"http://gk.example.com", "http://10.0.0.1:80", "ftp://x", "gk.example.com", "https://",
		"https://u:p@gk.example.com", "https://gk.example.com?x=1", "https://gk.example.com#f", "",
	} {
		if _, err := ValidateURL(in); err == nil {
			t.Errorf("%q accepted", in)
		}
	}
}

func TestEnrollRejectsPlainHTTPToRemoteHost(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := Enroll(context.Background(), nil, "http://gk.example.com", "tok", testHost, dir, testFingerprint); err == nil {
		t.Fatal("plain http accepted")
	}
	if _, err := os.Stat(dir); err == nil {
		t.Fatal("state dir created before validation")
	}
}

func TestEnrollRejectsBadHostAndToken(t *testing.T) {
	srv := enrollServer(t, 200, nil)
	dir := filepath.Join(t.TempDir(), "state")
	for _, host := range []string{"", "Bad", "a/b", strings.Repeat("a", 40)} {
		if _, err := Enroll(context.Background(), nil, srv.URL, "tok", host, dir, testFingerprint); err == nil {
			t.Errorf("host %q accepted", host)
		}
	}
	if _, err := Enroll(context.Background(), nil, srv.URL, "", testHost, dir, testFingerprint); err == nil {
		t.Error("empty token accepted")
	}
}

func TestEnrollRefusesLooseStateDir(t *testing.T) {
	srv := enrollServer(t, 200, nil)
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := Enroll(context.Background(), nil, srv.URL, "tok", testHost, dir, testFingerprint); err == nil {
		t.Fatal("loose state dir accepted")
	}
}

func TestLoadIdentityRefusesLooseKey(t *testing.T) {
	srv := enrollServer(t, 200, nil)
	dir := filepath.Join(t.TempDir(), "state")
	if _, err := Enroll(context.Background(), nil, srv.URL, "tok", testHost, dir, testFingerprint); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, KeyFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadIdentity(dir); err == nil {
		t.Fatal("loose key accepted")
	}
}

func TestStateDir(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	cases := []struct {
		flag string
		env  map[string]string
		want string
		bad  bool
	}{
		{flag: "/x/y", want: "/x/y"},
		{env: map[string]string{"XDG_STATE_HOME": "/s", "HOME": "/h"}, want: "/s/gatekeeper-remote"},
		{env: map[string]string{"HOME": "/h"}, want: "/h/.local/state/gatekeeper-remote"},
		{flag: "rel", bad: true},
		{bad: true},
	}
	for _, c := range cases {
		got, err := StateDir(c.flag, env(c.env))
		if c.bad != (err != nil) || got != c.want {
			t.Errorf("%+v: got %q %v", c, got, err)
		}
	}
}

func TestStoreRegisterLookupRevoke(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	st := OpenStore(dir)
	tok, _ := NewToken()
	id, _ := NewID()
	pm := []session.PathPair{{Container: "/workspace", Host: "/tmp"}}
	exp := time.Now().Add(time.Hour)
	if err := st.Add(Session{ID: id, Label: "l", PathMap: pm, RemoteID: "rs-1", TokenHash: HashToken(tok), ExpiresAt: &exp}); err != nil {
		t.Fatal(err)
	}
	assertMode(t, filepath.Join(dir, SessionsFile), 0o600)
	raw, _ := os.ReadFile(filepath.Join(dir, SessionsFile))
	if strings.Contains(string(raw), tok) {
		t.Fatal("token stored in clear")
	}
	got, ok := st.Lookup(tok)
	if !ok || got.RemoteID != "rs-1" || got.PathMap[0].Container != "/workspace" {
		t.Fatalf("lookup = %+v %v", got, ok)
	}
	if _, ok := st.Lookup(tok + "x"); ok {
		t.Fatal("wrong token accepted")
	}
	if _, ok := st.Lookup(""); ok {
		t.Fatal("empty token accepted")
	}
	if _, err := st.Remove(id); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Lookup(tok); ok {
		t.Fatal("revoked token still works")
	}
	if _, err := st.Remove(id); !errors.Is(err, ErrNoSession) {
		t.Fatalf("second remove: %v", err)
	}
}

func TestStoreExpiry(t *testing.T) {
	st := OpenStore(filepath.Join(t.TempDir(), "state"))
	now := time.Unix(1_700_000_000, 0)
	st.Now = func() time.Time { return now }
	tok, _ := NewToken()
	exp := now.Add(time.Minute)
	if err := st.Add(Session{ID: "a", TokenHash: HashToken(tok), ExpiresAt: &exp}); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Lookup(tok); !ok {
		t.Fatal("not yet expired")
	}
	now = now.Add(time.Minute)
	if _, ok := st.Lookup(tok); ok {
		t.Fatal("expired session accepted")
	}
}

func TestStoreSeesAnotherProcessesWrites(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	a, b := OpenStore(dir), OpenStore(dir)
	tok, _ := NewToken()
	if err := a.Add(Session{ID: "a", TokenHash: HashToken(tok)}); err != nil {
		t.Fatal(err)
	}
	if _, ok := b.Lookup(tok); !ok {
		t.Fatal("second store does not see the new session")
	}
}

func TestStoreRefusesLooseFile(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	st := OpenStore(dir)
	tok, _ := NewToken()
	if err := st.Add(Session{ID: "a", TokenHash: HashToken(tok)}); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(filepath.Join(dir, SessionsFile), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, ok := st.Lookup(tok); ok {
		t.Fatal("loose sessions file accepted")
	}
}

func TestStoreRejectsDuplicates(t *testing.T) {
	st := OpenStore(filepath.Join(t.TempDir(), "state"))
	if err := st.Add(Session{ID: "a", TokenHash: "h"}); err != nil {
		t.Fatal(err)
	}
	if err := st.Add(Session{ID: "a", TokenHash: "h2"}); err == nil {
		t.Fatal("duplicate id accepted")
	}
	if err := st.Add(Session{ID: "b", TokenHash: "h"}); err == nil {
		t.Fatal("duplicate token accepted")
	}
}

func resolvedTemp(t *testing.T) string {
	t.Helper()
	r, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestValidatePathMap(t *testing.T) {
	root := resolvedTemp(t)
	home := filepath.Join(root, "home")
	state := filepath.Join(home, ".local", "state", "gatekeeper-remote")
	proj := filepath.Join(home, "proj")
	for _, d := range []string{proj, state, filepath.Join(home, ".ssh"), filepath.Join(home, ".config", "gh"),
		filepath.Join(home, ".config", "glab-cli"), filepath.Join(home, ".config", "git"), filepath.Join(home, "proj", "sub")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{".gitconfig", "file"} {
		if err := os.WriteFile(filepath.Join(home, f), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.Symlink(proj, filepath.Join(root, "link")); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(home, ".ssh"), filepath.Join(root, "sshlink")); err != nil {
		t.Fatal(err)
	}
	forb := DefaultForbidden(state, home)

	good, err := ValidatePathMap([]session.PathPair{{Container: "/workspace", Host: filepath.Join(root, "link")}}, forb)
	if err != nil || good[0].Host != proj {
		t.Fatalf("good: %v %v", good, err)
	}
	if _, err := ValidatePathMap([]session.PathPair{{Container: "/w", Host: filepath.Join(proj, "sub")}, {Container: "/v", Host: proj}}, forb); err != nil {
		t.Fatalf("nested roots: %v", err)
	}

	bad := map[string]session.PathPair{
		"root":              {Container: "/w", Host: "/"},
		"relative host":     {Container: "/w", Host: "proj"},
		"relative cont":     {Container: "w", Host: proj},
		"unclean host":      {Container: "/w", Host: proj + "/../home/proj"},
		"unclean cont":      {Container: "/w/../x", Host: proj},
		"missing":           {Container: "/w", Host: filepath.Join(home, "nope")},
		"file":              {Container: "/w", Host: filepath.Join(home, "file")},
		"state dir":         {Container: "/w", Host: state},
		"inside state dir":  {Container: "/w", Host: filepath.Join(state, "x")},
		"contains state":    {Container: "/w", Host: filepath.Join(home, ".local")},
		"home":              {Container: "/w", Host: home},
		"ssh":               {Container: "/w", Host: filepath.Join(home, ".ssh")},
		"symlink to ssh":    {Container: "/w", Host: filepath.Join(root, "sshlink")},
		"gh":                {Container: "/w", Host: filepath.Join(home, ".config", "gh")},
		"glab":              {Container: "/w", Host: filepath.Join(home, ".config", "glab-cli")},
		"git config dir":    {Container: "/w", Host: filepath.Join(home, ".config", "git")},
		"contains .config":  {Container: "/w", Host: filepath.Join(home, ".config")},
		"control in cont":   {Container: "/w\n", Host: proj},
		"control in host":   {Container: "/w", Host: proj + "\x01"},
		"container too big": {Container: "/" + strings.Repeat("a", 5000), Host: proj},
	}
	for name, p := range bad {
		if _, err := ValidatePathMap([]session.PathPair{p}, forb); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	if _, err := ValidatePathMap([]session.PathPair{{Container: "/w", Host: proj}, {Container: "/w", Host: filepath.Join(proj, "sub")}}, forb); err == nil {
		t.Error("duplicate container accepted")
	}
	if _, err := ValidatePathMap(nil, forb); err == nil {
		t.Error("empty map accepted")
	}
}

func TestScrubMapsAndHidesHostPaths(t *testing.T) {
	root := resolvedTemp(t)
	proj := filepath.Join(root, "proj")
	if err := os.MkdirAll(proj, 0o755); err != nil {
		t.Fatal(err)
	}
	pm := []session.PathPair{{Container: "/workspace", Host: proj}}
	got := Scrub(pm, proj, "fatal: "+proj+"/a/b failed; also /etc/passwd and ~/.ssh/id and <worktree>/x https://example.com/p")
	for _, bad := range []string{root, "/etc", ".ssh"} {
		if strings.Contains(got, bad) {
			t.Errorf("leaks %q: %s", bad, got)
		}
	}
	for _, want := range []string{"/workspace/a/b", "<host path>", "/workspace/x", "https://example.com/p"} {
		if !strings.Contains(got, want) {
			t.Errorf("missing %q: %s", want, got)
		}
	}
}

func TestStoreSerializesWritersAcrossInstances(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "state")
	if err := ensureDir(dir); err != nil {
		t.Fatal(err)
	}
	const per = 25
	var wg sync.WaitGroup
	for w := range 2 {
		wg.Go(func() {
			st := OpenStore(dir)
			for i := range per {
				id := fmt.Sprintf("%d-%d", w, i)
				if err := st.Add(Session{ID: id, TokenHash: HashToken(id), Label: "x"}); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	list, err := OpenStore(dir).List()
	if err != nil || len(list) != 2*per {
		t.Fatalf("%d sessions after concurrent adds from two stores, want %d (%v)", len(list), 2*per, err)
	}
	for w := range 2 {
		wg.Go(func() {
			st := OpenStore(dir)
			for i := range per {
				if _, err := st.Remove(fmt.Sprintf("%d-%d", w, i)); err != nil {
					t.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	if list, err := OpenStore(dir).List(); err != nil || len(list) != 0 {
		t.Fatalf("%d sessions left after concurrent removes (%v)", len(list), err)
	}
}
