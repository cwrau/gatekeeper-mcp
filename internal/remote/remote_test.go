package remote

import "testing"

func TestParseOK(t *testing.T) {
	cases := map[string]Info{
		"https://github.com/cwrau/proj.git":                             {"github.com", "cwrau/proj"},
		"https://user:pw@GitHub.com/Cwrau/Proj":                         {"github.com", "cwrau/proj"},
		"git@github.com:cwrau/proj.git":                                 {"github.com", "cwrau/proj"},
		"ssh://git@gitlab.example.com:2222/a/b/c.git":                   {"gitlab.example.com", "a/b/c"},
		"https://gitlab.example.com/example-group/example-project.git/": {"gitlab.example.com", "example-group/example-project"},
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
		"ssh://git@gitlab.example.com:2222/x/y":          {"gitlab.example.com", "x/y"},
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
		"HTTPS://GITHUB.COM/OWNER/REPO":         {"github.com", "owner/repo"},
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
