package remote

import (
	"strings"
	"testing"
)

func TestRedactStripsUserinfo(t *testing.T) {
	cases := map[string]string{
		"https://user:TOKEN@github.com/o/r.git":      "https://github.com/o/r.git",
		"https://TOKEN@github.com/o/r":               "https://github.com/o/r",
		"https://github.com/o/r":                     "https://github.com/o/r",
		"ssh://git@host:2222/o/r.git":                "ssh://host:2222/o/r.git",
		"ssh://git:secret@host/o/r":                  "ssh://host/o/r",
		"git@host:o/r.git":                           "host:o/r.git",
		"host:o/r":                                   "host:o/r",
		"x:TOKEN@host:o/r":                           "host:o/r",
		"https://a@b@github.com/o/r":                 "https://github.com/o/r",
		"https://user:pa/ss@github.com/o/r":          "https://user:pa/ss@github.com/o/r",
		"":                                           "",
		"https://github.com/o/r@v1":                  "https://github.com/o/r@v1",
		"https://u:p@github.com:8443/o/r?x=a@b#frag": "https://github.com:8443/o/r?x=a@b#frag",
	}
	for in, want := range cases {
		if got := Redact(in); got != want {
			t.Errorf("Redact(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestCheckUserinfo(t *testing.T) {
	ok := []string{
		"https://github.com/o/r", "git@github.com:o/r.git", "ssh://git@host/o/r", "ssh://git@host:2222/o/r",
		"host:o/r", "ssh://deploy.bot-1@host/o/r",
	}
	for _, u := range ok {
		if err := CheckUserinfo(u); err != nil {
			t.Errorf("%q refused: %v", u, err)
		}
	}
	bad := []string{
		"https://user:TOKEN@github.com/o/r", "https://TOKEN@github.com/o/r", "https://git@github.com/o/r",
		"ssh://git:secret@host/o/r", "ssh://ghp_0123456789abcdef0123456789abcdef0123@host/o/r",
		"ssh://git:@host/o/r", "x:TOKEN@host:o/r", "ghp_0123456789abcdef0123456789abcdef0123@host:o/r",
		"https://a@b@github.com/o/r",
	}
	for _, u := range bad {
		if err := CheckUserinfo(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestCheckUserinfoIsSchemeCaseInsensitive(t *testing.T) {
	for _, u := range []string{"HTTPS://glpat-s3cret@gitlab.com/o/r", "Http://u:s3cret@host/o/r", "hTTps://s3cret@host/o/r"} {
		if err := CheckUserinfo(u); err == nil {
			t.Errorf("%q accepted", u)
		}
	}
}

func TestDisplayNeverReturnsAnUnparseableURL(t *testing.T) {
	bs := strings.NewReplacer("~", `\`)
	for _, in := range []string{
		"HTTPS://glpat-s3cret@gitlab.com/o/r", bs.Replace("https:/~u:s3cret@host/o/r"),
		"https://u:s3%40cret@host/o/r", "https://host/o/r s3cret@x", "ssh://git@host/o/r?s3cret@x", "x:s3cret@host:o/@r",
		"https://u:s3cret@host/o/r\n", "-s3cret@host:o/r", "file:///s3cret@x",
	} {
		got := Display(in)
		if got != UnparseableURL || strings.Contains(got, "s3cret") {
			t.Errorf("Display(%q) = %q", in, got)
		}
	}
	for in, want := range map[string]string{
		"":                               "",
		"https://github.com/o/r":         "https://github.com/o/r",
		"ssh://git@example.test/o/r.git": "ssh://example.test/o/r.git",
		"git@github.com:o/r.git":         "github.com:o/r.git",
	} {
		if got := Display(in); got != want {
			t.Errorf("Display(%q) = %q, want %q", in, got, want)
		}
	}
}
