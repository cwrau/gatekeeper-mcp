package actions

import (
	"strings"
	"testing"
)

func TestNameForAlwaysGivesAValidActionName(t *testing.T) {
	for in, want := range map[string]string{
		"example/repo":                       "example/repo",
		"/home/u/projects/example-repo":      "example-repo",
		"/home/u/projects/example-repo/":     "example-repo",
		"/home/u/my repo (old)":              "my-repo--old-",
		"https://example.com/owner/repo.git": "repo.git",
		"/srv/ünï":                           "-n-",
		"/" + strings.Repeat("a", 200):       strings.Repeat("a", 64),
		"":                                   "commit",
		"/":                                  "commit",
		"//":                                 "commit",
		"/home/u/\x1b[31m":                   "--31m",
	} {
		got := NameFor(in, "commit")
		if got != want || !validName(got) {
			t.Errorf("NameFor(%q) = %q, want %q", in, got, want)
		}
	}
}
