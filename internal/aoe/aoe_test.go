package aoe

import (
	"strings"
	"testing"
)

const id = "0f826efecdbc4eb4"

func TestFindKnowsLabelsAndSSHCallers(t *testing.T) {
	s := &Sessions{Origin: "https://aoe.example.com", Title: func(got string) string {
		if got != id {
			t.Fatalf("title asked for %q", got)
		}
		return "Fix\u202e the build"
	}}
	want := Session{ID: id, Title: "Fix the build", URL: "https://aoe.example.com/session/" + id}
	for _, name := range []string{"aoe:" + id, "aoe session " + id} {
		if got := s.Find(name); got == nil || *got != want {
			t.Errorf("%q: %+v", name, got)
		}
	}
	for _, name := range []string{"", "demo", id, "aoe:", "aoe:../../x", "aoe:" + id + "/x", "aoe:" + strings.ToUpper(id), "host/aoe:" + id, "aoe session " + id + ".service", "ssh.service"} {
		if got := s.Find(name); got != nil {
			t.Errorf("%q: %+v", name, got)
		}
	}
}

func TestFindWithoutOriginOrTitle(t *testing.T) {
	if got := (*Sessions)(nil).Find("aoe:" + id); got != nil {
		t.Fatalf("%+v", got)
	}
	got := (&Sessions{}).Find("aoe:" + id)
	if got == nil || *got != (Session{ID: id}) || got.Name() != id {
		t.Fatalf("%+v", got)
	}
}

func TestCleanTitle(t *testing.T) {
	for in, want := range map[string]string{
		"  a \n\t b  ":                  "a b",
		"x\u200b\u202e\u2066y \u200b z": "x\u0079 z",
		"\u202e":                        "",
		"bad\xffutf8":                   "badutf8",
		"Grüße 👋":                       "Grüße 👋",
		strings.Repeat("ä", 200):        strings.Repeat("ä", MaxTitleChars),
		strings.Repeat("a", 127) + " b": strings.Repeat("a", 127),
	} {
		if got := CleanTitle(in); got != want {
			t.Errorf("%q: got %q, want %q", in, got, want)
		}
	}
}
