package remote

import "testing"

func TestParseOK(t *testing.T) {
	cases := map[string]Info{
		"https://github.com/cwrau/proj.git":                             {"github.com", "cwrau/proj"},
		"https://user:pw@GitHub.com/Cwrau/Proj":                         {"github.com", "cwrau/proj"},
		"git@github.com:cwrau/proj.git":                                 {"github.com", "cwrau/proj"},
		"ssh://git@gitlab.example.com:2222/a/b/c.git":                   {"gitlab.example.com:2222", "a/b/c"},
		"https://gitlab.example.com/example-group/example-project.git/": {"gitlab.example.com", "example-group/example-project"},
		"https://github.com:443/o/r":                                    {"github.com", "o/r"},
		"ssh://git@host:22/o/r":                                         {"host", "o/r"},
		"git@host:o/r":                                                  {"host", "o/r"},
		"https://github.com@evil.com/o/r":                               {"evil.com", "o/r"},
		"git@host:/o/r":                                                 {"host", "o/r"},
		"https://github.com/o/r.git.git":                                {"github.com", "o/r.git"},
	}
	for in, want := range cases {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v %v, want %+v", in, got, err, want)
		}
	}
}

func TestParseRejects(t *testing.T) {
	for _, in := range []string{
		"", "/srv/git/repo.git", "./repo", "file:///srv/repo.git", "ext::sh -c id",
		"-oProxyCommand=x", "https://github.com/onlyowner", "git@host", "a b@host:o/r",
		"http://github.com/o/r", "ftp://h/o/r", "https:///o/r",
	} {
		if got, err := Parse(in); err == nil {
			t.Errorf("%q accepted as %+v", in, got)
		}
	}
}

func TestParseSecurityEdgeCases(t *testing.T) {
	cases := []struct {
		in   string
		desc string
	}{
		// Path traversal attempts
		{"git@host:../proj", "path traversal with .."},
		{"git@host:a/../b", "path traversal with .. in middle"},
		{"https://host/a/../b", "https path traversal with .."},
		{"https://host/./a", "path with . segment"},
		{"git@host:./a/b", "scp with . segment"},

		// Backslashes and unusual characters
		{"git@host:a\\b/c", "backslash in scp path"},
		{"https://host/a\\b/c", "backslash in https path"},

		// Double slashes (genuine empty path components, not trailing)
		{"https://host//owner/repo", "double slashes in path"},
		{"git@host://owner/repo", "double slashes after colon"},

		// Percent-encoding (should be rejected as control chars or handled conservatively)
		{"https://host/a%00b/c", "null byte encoded"},

		// Port in scp form (should have proper handling)
		{"git@host:22:owner/repo", "multiple colons in scp"},

		// Empty components
		{"git@host:/repo", "empty owner in scp"},

		// Newlines and tabs
		{"https://host/owner/repo\n", "trailing newline"},
		{"https://host/owner/repo\t", "trailing tab"},
	}

	for _, tc := range cases {
		got, err := Parse(tc.in)
		if err == nil {
			t.Errorf("%s: %q accepted as %+v", tc.desc, tc.in, got)
		}
	}
}

func TestParsePath(t *testing.T) {
	cases := map[string]Info{
		"https://github.com/a/b/c":                       {"github.com", "a/b/c"},
		"https://gitlab.example.com/group/subgroup/repo": {"gitlab.example.com", "group/subgroup/repo"},
		"git@gitlab.example.com:x/y/z":                   {"gitlab.example.com", "x/y/z"},
		"ssh://git@gitlab.example.com:2222/x/y":          {"gitlab.example.com:2222", "x/y"},
	}

	for in, want := range cases {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v %v, want %+v", in, got, err, want)
		}
	}
}

func TestParseNormalization(t *testing.T) {
	cases := map[string]Info{
		"git@GITHUB.COM:OWNER/REPO.git":         {"github.com", "owner/repo"},
		"https://github.com/Owner/Repo.git///":  {"github.com", "owner/repo"},
		"https://GitHub.COM/owner/repo.git.git": {"github.com", "owner/repo.git"},
	}

	for in, want := range cases {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v %v, want %+v", in, got, err, want)
		}
	}
}

func TestParseUnicodeBypass(t *testing.T) {
	cases := []string{
		"https://GİTHUB.com/o/r",
		"git@GİTHUB.com:o/r",
		"https://github.com/K8s/r",
		"ssh://git@gİthub.com/o/r",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("unicode bypass %q accepted as %+v", in, got)
		}
	}
}

func TestParseQueryFragment(t *testing.T) {
	cases := []string{
		"https://github.com/o/r?x=1",
		"ssh://git@github.com/o/r#x",
		"ssh://git@github.com/o/r?x",
		"https://github.com/o/r#",
		"git@host:o/r?x",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("query/fragment %q accepted as %+v", in, got)
		}
	}
}

func TestParseMultipleAt(t *testing.T) {
	cases := []string{
		"https://user@github.com@evil.com/o/r",
		"git@user@host:o/r",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("multiple @ %q accepted as %+v", in, got)
		}
	}
}

func TestParseSchemeCase(t *testing.T) {
	cases := []string{
		"HTTPS://github.com/o/r",
		"Https://github.com/o/r",
		"SSH://git@host/o/r",
		"Ssh://git@host/o/r",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("mixed-case scheme %q accepted as %+v", in, got)
		}
	}
}

func TestParseTrailingDot(t *testing.T) {
	cases := []string{
		"https://github.com./o/r",
		"git@host.:o/r",
		"ssh://user@host./o/r",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("trailing dot host %q accepted as %+v", in, got)
		}
	}
}

func TestParseProxyCommand(t *testing.T) {
	cases := []string{
		"git@-oProxyCommand=x:o/r",
		"ssh://-oProxyCommand=x/o/r",
		"git@host-oProxyCommand=x:o/r",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("proxy command injection %q accepted as %+v", in, got)
		}
	}
}

func TestParsePorts(t *testing.T) {
	cases := map[string]Info{
		"https://github.com:443/o/r":  {"github.com", "o/r"},
		"https://github.com:8443/o/r": {"github.com:8443", "o/r"},
		"ssh://git@host:22/o/r":       {"host", "o/r"},
		"ssh://git@host:2222/o/r":     {"host:2222", "o/r"},
	}
	for in, want := range cases {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("port %q: got %+v %v, want %+v", in, got, err, want)
		}
	}
}

func TestParseInvalidPorts(t *testing.T) {
	cases := []string{
		"https://github.com:65536/o/r",
		"https://github.com:0/o/r",
		"https://github.com:abc/o/r",
		"ssh://git@host:99999/o/r",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("invalid port %q accepted as %+v", in, got)
		}
	}
}

func TestParsePathSegments(t *testing.T) {
	cases := map[string]Info{
		"https://github.com/a/b/c":   {"github.com", "a/b/c"},
		"https://github.com/a_b/c-d": {"github.com", "a_b/c-d"},
		"https://github.com/a.b/c":   {"github.com", "a.b/c"},
	}
	for in, want := range cases {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v %v, want %+v", in, got, err, want)
		}
	}
}

func TestParseInvalidPathSegments(t *testing.T) {
	cases := []string{
		"https://github.com/a@b/c",
		"https://github.com/a:b/c",
		"https://github.com/a b/c",
		"https://github.com/a/b#c",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("invalid segment %q accepted as %+v", in, got)
		}
	}
}

func TestParseBackslash(t *testing.T) {
	cases := []string{
		"https://github.com\\evil.com/o/r",
		"git@host\\o/r",
		"https://evil.com\\@github.com/o/r",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("backslash %q accepted as %+v", in, got)
		}
	}
}

func TestParseSlashInUserinfo(t *testing.T) {
	cases := []string{
		"a/b@host:o/r",
		"./x@host:o/r",
		"../x@host:o/r",
		"-oProxyCommand=x@host:o/r",
		"ssh://-oProxyCommand=x@host/o/r",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("slash/dash in userinfo %q accepted as %+v", in, got)
		}
	}
}

func TestParseColonInHostname(t *testing.T) {
	cases := []string{
		"ssh://host:22:22/o/r",
		"https://a..b/o/r",
		"https://github.com:/o/r",
	}
	for _, in := range cases {
		if got, err := Parse(in); err == nil {
			t.Errorf("colon/empty-label in hostname %q accepted as %+v", in, got)
		}
	}
}

func TestParseKelvinSignHost(t *testing.T) {
	if got, err := Parse("ssh://github.comK/o/r"); err == nil {
		t.Errorf("Kelvin sign in host accepted as %+v", got)
	}
}

func TestParseKelvinSignPath(t *testing.T) {
	if got, err := Parse("https://github.com/owner/K8s"); err == nil {
		t.Errorf("Kelvin sign in path accepted as %+v", got)
	}
}

func TestParseSCPAbsolutePath(t *testing.T) {
	got, err := Parse("git@github.com:/abs/path")
	if err != nil {
		t.Errorf("scp absolute path rejected: %v", err)
	}
	want := Info{"github.com", "abs/path"}
	if got != want {
		t.Errorf("scp absolute path: got %+v, want %+v", got, want)
	}
}

func TestParseNonDefaultPort(t *testing.T) {
	cases := map[string]Info{
		"ssh://github.com:443/o/r": {"github.com:443", "o/r"},
	}
	for in, want := range cases {
		got, err := Parse(in)
		if err != nil || got != want {
			t.Errorf("%q: got %+v %v, want %+v", in, got, err, want)
		}
	}
}
