package gitexec

import (
	"context"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/cgi"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

var testHTTPS = map[string]string{"github.com": HTTPSHelperGH, "gitlab.example.com": HTTPSHelperGlab}

// fakeForgeCLIs makes lookPath find a fake gh and glab in a temp dir. Each logs its arguments and
// stdin to <dir>/<name>.log and answers a get with a fixed token.
func fakeForgeCLIs(t *testing.T) string {
	t.Helper()
	dir := resolved(t, t.TempDir())
	for _, name := range []string{"gh", "glab"} {
		script(t, dir, name, `log="$(dirname "$0")/$(basename "$0").log"
echo "args: $*" >> "$log"
cat >> "$log"
[ "$1 $2 $3" = "auth git-credential get" ] && printf 'username=x-access-token\npassword=s3cret\n'
exit 0`)
	}
	orig := lookPath
	lookPath = func(name string) (string, error) {
		p := filepath.Join(dir, name)
		if _, err := os.Stat(p); err != nil {
			return "", exec.ErrNotFound
		}
		return p, nil
	}
	t.Cleanup(func() { lookPath = orig })
	return dir
}

func TestHTTPSRouteURLs(t *testing.T) {
	dir := fakeForgeCLIs(t)
	repo := Repo{HTTPS: testHTTPS}
	for _, tc := range []struct{ in, want, helper string }{
		{"git@github.com:Owner/Repo.git", "https://github.com/Owner/Repo.git", "gh"},
		{"ssh://git@github.com/Owner/Repo", "https://github.com/Owner/Repo", "gh"},
		{"ssh://git@github.com:22/o/r.git", "https://github.com/o/r.git", "gh"},
		{"GIT@GitHub.com:o/r", "https://github.com/o/r", "gh"},
		{"github.com:o/r.git", "https://github.com/o/r.git", "gh"},
		{"https://github.com/o/r.git", "https://github.com/o/r.git", "gh"},
		{"https://user@github.com/o/r.git", "https://github.com/o/r.git", "gh"},
		{"https://github.com:443/o/r", "https://github.com/o/r", "gh"},
		{"git@gitlab.example.com:group/Sub/r.git", "https://gitlab.example.com/group/Sub/r.git", "glab"},
		{"git@other.example.com:o/r", "git@other.example.com:o/r", ""},
		{"https://other.example.com/o/r", "https://other.example.com/o/r", ""},
		{"ssh://git@other.example.com:2222/o/r", "ssh://git@other.example.com:2222/o/r", ""},
	} {
		t.Run(tc.in, func(t *testing.T) {
			got, route, err := repo.routeURL(tc.in)
			if err != nil {
				t.Fatal(err)
			}
			if got != tc.want {
				t.Fatalf("url = %q, want %q", got, tc.want)
			}
			if tc.helper == "" {
				if route != nil {
					t.Fatalf("routed over https: %+v", route)
				}
				return
			}
			if route == nil || route.helper != filepath.Join(dir, tc.helper) {
				t.Fatalf("route = %+v, want helper %s", route, tc.helper)
			}
		})
	}
	for _, in := range []string{
		"ssh://git@gitlab.example.com:2222/g/r.git",
		"https://github.com:8443/o/r",
		"/local/path/r.git",
		"file:///srv/r.git",
		"ext::sh -c x",
	} {
		if got, route, err := repo.routeURL(in); !errors.Is(err, ErrInvalidArgument) || route != nil {
			t.Errorf("%s: got %q %+v %v, want ErrInvalidArgument", in, got, route, err)
		}
	}
	portKey := Repo{HTTPS: map[string]string{"git.example.com:2222": HTTPSHelperGH}}
	if _, route, err := portKey.routeURL("ssh://git@git.example.com:2222/o/r"); !errors.Is(err, ErrInvalidArgument) || route != nil {
		t.Errorf("ssh with port under a port key: %+v %v", route, err)
	}
	for _, in := range []string{"git@github.com:o/r", "/local/path/r.git"} {
		got, route, err := Repo{}.routeURL(in)
		if err != nil || route != nil || got != in {
			t.Fatalf("no git_https: %q %+v %v", got, route, err)
		}
	}
}

func TestHTTPSGuardPaths(t *testing.T) {
	dir := fakeForgeCLIs(t)
	if got := HTTPSGuardPaths(); !slices.Equal(got, []string{dir}) {
		t.Fatalf("guard paths = %q, want [%s]", got, dir)
	}
	_ = os.Remove(filepath.Join(dir, "gh"))
	_ = os.Remove(filepath.Join(dir, "glab"))
	if got := HTTPSGuardPaths(); len(got) != 0 {
		t.Fatalf("guard paths without any CLI = %q", got)
	}
}

func TestHTTPSHelperProblemsRefusedBeforeExec(t *testing.T) {
	isolateHome(t, "")
	dir := fakeForgeCLIs(t)
	repo := plainRepo(t)
	for _, tc := range []struct {
		name  string
		https map[string]string
		setup func()
	}{
		{"unknown helper", map[string]string{"github.com": "sh"}, func() {}},
		{"cli missing", testHTTPS, func() { _ = os.Remove(filepath.Join(dir, "gh")) }},
		{"unsafe path", testHTTPS, func() {
			orig := lookPath
			lookPath = func(string) (string, error) { return "/x y/gh;touch /tmp/p", nil }
			t.Cleanup(func() { lookPath = orig })
		}},
		{"relative path", testHTTPS, func() {
			orig := lookPath
			lookPath = func(string) (string, error) { return "gh", nil }
			t.Cleanup(func() { lookPath = orig })
		}},
		{"inside the mapped root", testHTTPS, func() {
			p := script(t, filepath.Join(repo.WorkTree, "bin"), "gh", "exit 0")
			orig := lookPath
			lookPath = func(string) (string, error) { return p, nil }
			t.Cleanup(func() { lookPath = orig })
		}},
		{"group-writable", testHTTPS, func() {
			gw := filepath.Join(resolved(t, t.TempDir()), "gw")
			p := script(t, gw, "gh", "exit 0")
			if err := os.Chmod(gw, 0o775); err != nil {
				t.Fatal(err)
			}
			orig := lookPath
			lookPath = func(string) (string, error) { return p, nil }
			t.Cleanup(func() { lookPath = orig })
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tc.setup()
			repo.HTTPS = tc.https
			f := &fakeRunner{}
			_, err := Push(ctx(t), f, repo, "git@github.com:o/r.git", "main", fakeSHA, nil)
			if !errors.Is(err, ErrHTTPSHelper) {
				t.Fatalf("err = %v, want ErrHTTPSHelper", err)
			}
			if f.count() != 0 {
				t.Fatal("git ran")
			}
			if tc.name != "group-writable" {
				assertPathFree(t, err.Error())
			}
		})
	}
}

func TestHTTPSArgvEnvAndShadowConfig(t *testing.T) {
	isolateHome(t, "")
	productionProtocols(t)
	dir := fakeForgeCLIs(t)
	repo := plainRepo(t)
	commitFile(t, repo.WorkTree, "a", "1", "one")
	repo.HTTPS = testHTTPS
	t.Setenv("SSH_AUTH_SOCK", "/run/agent.sock")

	calls := map[string]func(r Runner, url string) error{
		"push": func(r Runner, url string) error {
			_, err := Push(ctx(t), r, repo, url, "feat/x", fakeSHA, nil)
			return err
		},
		"push-lease": func(r Runner, url string) error {
			_, err := Push(ctx(t), r, repo, url, "feat/x", fakeSHA, &Lease{Expected: otherSHA})
			return err
		},
		"ls-remote": func(r Runner, url string) error {
			_, err := RemoteTip(ctx(t), r, repo, url, "feat/x")
			return err
		},
		"fetch": func(r Runner, url string) error {
			_, err := Fetch(ctx(t), r, repo, url, "fork")
			return err
		},
		"fetch-branches": func(r Runner, url string) error {
			_, err := FetchBranches(ctx(t), r, repo, url, "fork", []string{"main"})
			return err
		},
		"fetch-pruned": func(r Runner, url string) error {
			_, err := FetchPruned(ctx(t), r, repo, url, "fork")
			return err
		},
		"default-branch": func(r Runner, url string) error {
			_, err := RemoteDefaultBranch(ctx(t), r, repo, url)
			return err
		},
	}
	for name, call := range calls {
		for _, tc := range []struct {
			in, want, host, helper string
		}{
			{"git@github.com:o/R.git", "https://github.com/o/R.git", "github.com", "gh"},
			{"ssh://git@gitlab.example.com/g/r.git", "https://gitlab.example.com/g/r.git", "gitlab.example.com", "glab"},
			{"git@other.example.com:o/r.git", "git@other.example.com:o/r.git", "", ""},
		} {
			t.Run(name+"/"+tc.in, func(t *testing.T) {
				var cfg string
				f := &fakeRunner{inspect: func(c fakeCall) {
					shadow := envOne(t, c.env, "GIT_DIR")
					cfg = runGit(t, shadow, "config", "--file", filepath.Join(shadow, "config"), "--list")
				}}
				if err := call(f, tc.in); err != nil {
					t.Fatal(err)
				}
				if f.count() != 1 {
					t.Fatalf("calls = %d", f.count())
				}
				c := f.calls[0]
				if !slices.Contains(c.args, tc.want) || slices.Contains(c.args, tc.in) && tc.in != tc.want {
					t.Fatalf("args %q lack %q", c.args, tc.want)
				}
				if !slices.Equal(c.args[:len(wantPrefix)], wantPrefix) {
					t.Fatalf("args prefix = %q", c.args[:len(wantPrefix)])
				}
				sshNever := slices.Contains(c.args, "protocol.ssh.allow=never")
				sock := envValues(c.env, "SSH_AUTH_SOCK")
				creds := strings.Contains(cfg, "credential.")
				if tc.host == "" {
					if sshNever || len(sock) != 1 || creds {
						t.Fatalf("unrouted call changed: ssh never=%v sock=%q config:\n%s", sshNever, sock, cfg)
					}
					return
				}
				rest := c.args[len(wantPrefix):]
				if !slices.Equal(rest[:2], []string{"-c", "protocol.ssh.allow=never"}) {
					t.Fatalf("protocol.ssh.allow=never must follow the prefix: %q", rest)
				}
				if len(sock) != 0 {
					t.Fatalf("SSH_AUTH_SOCK passed to an https call: %q", sock)
				}
				wantCfg := "core.repositoryformatversion=0\ncore.bare=false\ncore.filemode=true\n" +
					"credential.helper=\n" +
					"credential.https://" + tc.host + ".helper=\n" +
					"credential.https://" + tc.host + ".helper=!" + filepath.Join(dir, tc.helper) + " auth git-credential"
				if cfg != wantCfg {
					t.Fatalf("shadow config:\n%s\nwant:\n%s", cfg, wantCfg)
				}
			})
		}
	}
}

// gitHTTPServer serves the bare repos under root over TLS through git http-backend and accepts
// only the fake CLIs' token. It returns the server and the CA file git must trust.
func gitHTTPServer(t *testing.T, root string) (*httptest.Server, string) {
	t.Helper()
	gitPath, err := exec.LookPath("git")
	if err != nil {
		t.Fatal(err)
	}
	backend := &cgi.Handler{
		Path:       gitPath,
		Args:       []string{"http-backend"},
		Env:        []string{"GIT_PROJECT_ROOT=" + root, "GIT_HTTP_EXPORT_ALL=1", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null"},
		InheritEnv: []string{"PATH"},
	}
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != "x-access-token" || p != "s3cret" {
			w.Header().Set("WWW-Authenticate", `Basic realm="git"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		backend.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	ca := filepath.Join(resolved(t, t.TempDir()), "ca.pem")
	mustWrite(t, ca, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: srv.Certificate().Raw})), 0o644)
	orig := testProtocolArgs
	testProtocolArgs = append(slices.Clone(orig), "-c", "http.sslCAInfo="+ca)
	t.Cleanup(func() { testProtocolArgs = orig })
	return srv, ca
}

type envRecorder struct {
	Runner
	env *[]string
}

func (e envRecorder) Run(ctx2 context.Context, dir string, env []string, name string, args ...string) (Result, error) {
	*e.env = slices.Clone(env)
	return e.Runner.Run(ctx2, dir, env, name, args...)
}

func TestHTTPSPushRealGitUsesOnlyForgeCLI(t *testing.T) {
	w := newHooksWorld(t, "")
	dir := fakeForgeCLIs(t)
	root := resolved(t, t.TempDir())
	bare := filepath.Join(root, "o", "r.git")
	runGit(t, root, "init", "-q", "--bare", "-b", "main", bare)
	runGit(t, bare, "config", "http.receivepack", "true")
	srv, _ := gitHTTPServer(t, root)
	host := strings.TrimPrefix(srv.URL, "https://")
	storeFile := filepath.Join(w.tools, "git-credentials")
	marker := filepath.Join(w.tools, "global-helper-ran")
	mustAppend(t, filepath.Join(w.home, ".gitconfig"),
		"[credential]\n\thelper = store --file "+storeFile+"\n"+
			"[credential \"https://"+host+"\"]\n\thelper = !touch "+marker+"\n")

	repo := plainRepo(t)
	tip := commitFile(t, repo.WorkTree, "a", "1", "one")
	repo.HTTPS = map[string]string{host: HTTPSHelperGH}
	t.Setenv("SSH_AUTH_SOCK", "/run/agent.sock")
	var env []string
	url := srv.URL + "/o/r.git"
	res, err := Push(ctx(t), envRecorder{OSRunner{}, &env}, repo, url, "feat/x", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Push: %v %+v", err, res)
	}
	if got := runGit(t, bare, "rev-parse", "refs/heads/feat/x"); got != tip {
		t.Fatalf("remote feat/x = %q, want %s", got, tip)
	}
	if len(envValues(env, "SSH_AUTH_SOCK")) != 0 {
		t.Fatal("SSH_AUTH_SOCK reached git")
	}
	assertNotExist(t, storeFile)
	assertNotExist(t, marker)
	log, err := os.ReadFile(filepath.Join(dir, "gh.log"))
	if err != nil {
		t.Fatalf("gh never asked: %v", err)
	}
	if !strings.Contains(string(log), "args: auth git-credential get") || !strings.Contains(string(log), "host="+host) {
		t.Fatalf("gh log:\n%s", log)
	}
	assertNotExist(t, filepath.Join(dir, "glab.log"))

	tipRemote, err := RemoteTip(ctx(t), OSRunner{}, repo, url, "feat/x")
	if err != nil || tipRemote != tip {
		t.Fatalf("RemoteTip = %q %v", tipRemote, err)
	}
	res, err = Fetch(ctx(t), OSRunner{}, repo, url, "fork")
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("Fetch: %v %+v", err, res)
	}
	assertNotExist(t, storeFile)
	assertNotExist(t, marker)
	assertNoShadows(t, repo.ShadowBase)
}

func TestHTTPSGlobalRewriteToSSHFailsClosed(t *testing.T) {
	w := newHooksWorld(t, "")
	fakeForgeCLIs(t)
	marker := filepath.Join(w.tools, "ssh-ran")
	script(t, w.tools, "ssh", "touch "+marker+"; exit 1")
	mustAppend(t, filepath.Join(w.home, ".gitconfig"),
		"[url \"ssh://git@github.com/\"]\n\tinsteadOf = https://github.com/\n\tpushInsteadOf = https://github.com/\n"+
			"[core]\n\tsshCommand = "+filepath.Join(w.tools, "ssh")+"\n")
	productionProtocols(t)
	repo := plainRepo(t)
	tip := commitFile(t, repo.WorkTree, "a", "1", "one")
	repo.HTTPS = testHTTPS
	res, err := Push(ctx(t), OSRunner{}, repo, "git@github.com:o/r.git", "feat/x", tip, nil)
	if err != nil {
		t.Fatal(err)
	}
	if res.ExitCode == 0 {
		t.Fatalf("push over a host rewrite to ssh succeeded: %+v", res)
	}
	assertNotExist(t, marker)
}

func TestHTTPSHookSeesHTTPSURLAndNoAgent(t *testing.T) {
	w := newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = %TOOLS%/bin/hook.sh\n")
	script(t, filepath.Join(w.tools, "bin"), "hook.sh", `echo "remote=$1 url=$2 sock=${SSH_AUTH_SOCK-unset}" >> `+w.log)
	fakeForgeCLIs(t)
	root := resolved(t, t.TempDir())
	bare := filepath.Join(root, "o", "r.git")
	runGit(t, root, "init", "-q", "--bare", "-b", "main", bare)
	runGit(t, bare, "config", "http.receivepack", "true")
	srv, _ := gitHTTPServer(t, root)
	host := strings.TrimPrefix(srv.URL, "https://")
	t.Setenv("SSH_AUTH_SOCK", "/run/agent.sock")
	repo, tip, _ := hookedRepo(t)
	repo.HTTPS = map[string]string{host: HTTPSHelperGlab}
	url := srv.URL + "/o/r.git"
	res, err := PushRemote(ctx(t), OSRunner{}, repo, "origin", url, "feat/x", tip, nil)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("PushRemote: %v %+v", err, res)
	}
	if got, want := strings.TrimSpace(w.logged(t)), "remote=origin url="+url+" sock=unset"; got != want {
		t.Fatalf("hook saw %q, want %q", got, want)
	}
}

func TestHTTPSByNameAndPrePushAsUseTheHTTPSURL(t *testing.T) {
	newHooksWorld(t, "[hook \"test\"]\n\tevent = pre-push\n\tcommand = /bin/true\n")
	dir := fakeForgeCLIs(t)
	t.Setenv("SSH_AUTH_SOCK", "/run/agent.sock")
	repo, tip, _ := hookedRepo(t)
	repo.HTTPS = testHTTPS
	const in, want = "git@github.com:o/R.git", "https://github.com/o/R.git"
	for name, call := range map[string]func(Runner) error{
		"push-remote": func(r Runner) error {
			_, err := PushRemote(ctx(t), r, repo, "origin", in, "feat/x", tip, nil)
			return err
		},
		"pre-push-as": func(r Runner) error {
			_, err := PrePushAs(ctx(t), r, repo, "origin", in, "feat/x", tip, "", "me@example.com")
			return err
		},
	} {
		t.Run(name, func(t *testing.T) {
			var cfg string
			f := &fakeRunner{inspect: func(c fakeCall) {
				shadow := envOne(t, c.env, "GIT_DIR")
				cfg = runGit(t, shadow, "config", "--file", filepath.Join(shadow, "config"), "--list")
			}}
			if err := call(f); err != nil {
				t.Fatal(err)
			}
			c := f.calls[0]
			if slices.Contains(c.args, in) || !slices.Contains(c.args, "origin") || !slices.Contains(c.args, "protocol.ssh.allow=never") {
				t.Fatalf("args = %q", c.args)
			}
			if name == "pre-push-as" && c.args[len(c.args)-1] != want {
				t.Fatalf("hook $2 = %q, want %q", c.args[len(c.args)-1], want)
			}
			if len(envValues(c.env, "SSH_AUTH_SOCK")) != 0 {
				t.Fatal("SSH_AUTH_SOCK passed")
			}
			for _, line := range []string{
				"remote.origin.url=" + want,
				"credential.helper=",
				"credential.https://github.com.helper=!" + filepath.Join(dir, "gh") + " auth git-credential",
			} {
				if !slices.Contains(strings.Split(cfg, "\n"), line) {
					t.Fatalf("shadow config lacks %q:\n%s", line, cfg)
				}
			}
		})
	}
}
