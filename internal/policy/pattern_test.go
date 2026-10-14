package policy

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func TestPatternIsFullMatch(t *testing.T) {
	cases := []struct {
		pat, val string
		want     bool
	}{
		{"main", "main", true},
		{"main", "mainx", false},
		{"main", "xmain", false},
		{"main", "main\n", false}, // anchored: a trailing newline is not "main"
		{"feature/.*", "feature/a/b", true},
		{"feature/.*", "feature/a\nb", true}, // (?s): . matches a newline
		{"a|b", "ab", false},                 // alternation stays inside the anchors
		{"a|b", "b", true},
		{"(?i)main", "MAIN", true},
		{`github\.com/cwrau/[^/]+`, "github.com/cwrau/cwrau", true},
		{`github\.com/cwrau/[^/]+`, "github.com/cwrau/a/b", false},
		{`github\.com/cwrau/[^/]+`, "githubXcom/cwrau/cwrau", false},
	}
	for _, c := range cases {
		p, err := CompilePattern(c.pat)
		if err != nil {
			t.Fatalf("CompilePattern(%q): %v", c.pat, err)
		}
		if got := p.Match(c.val); got != c.want {
			t.Errorf("%q against %q = %v, want %v", c.pat, c.val, got, c.want)
		}
	}
}

func TestPatternCannotEscapeItsAnchors(t *testing.T) {
	// Wrapped naively as ^(?:a)|(b)$ this would be valid and match "anything-with-a-prefix".
	for _, src := range []string{"a)|(b", ")(", "(", "a)"} {
		if _, err := CompilePattern(src); err == nil {
			t.Errorf("CompilePattern(%q) succeeded, want an error", src)
		}
	}
}

func TestCompilePatternRejects(t *testing.T) {
	for name, src := range map[string]string{
		"empty":         "",
		"too long":      strings.Repeat("a", maxPatternBytes+1),
		"invalid utf-8": "a\xffb",
		"bad regex":     "a[",
		"bad repeat":    "a{1,100000}",
	} {
		if _, err := CompilePattern(src); err == nil {
			t.Errorf("%s: CompilePattern accepted %q", name, src)
		}
	}
}

func decodeSet(t *testing.T, y string) (PatternSet, error) {
	t.Helper()
	var v struct {
		V PatternSet `yaml:"v"`
	}
	err := yaml.Unmarshal([]byte(y), &v)
	return v.V, err
}

func TestPatternSetYAML(t *testing.T) {
	ok := []struct {
		y    string
		in   string
		want bool
	}{
		{"v: main", "main", true},
		{"v: main", "other", false},
		{"v: [feature/.*, fix/.*]", "fix/x", true},
		{"v: [feature/.*, fix/.*]", "chore/x", false},
		{"v: true", "true", true},
		{"v: true", "false", false},
		{"v: false", "false", true},
		{"v: 42", "42", true},
		{"v: 42", "420", false},
		{"v: ['1.5']", "1.5", true},
		{"v: ['1.5']", "1x5", true}, // quoted: it is a regex, the dot is a wildcard
		{"v: 'a.c'", "abc", true},
	}
	for _, c := range ok {
		set, err := decodeSet(t, c.y)
		if err != nil {
			t.Fatalf("%q: %v", c.y, err)
		}
		if got := set.Match(c.in); got != c.want {
			t.Errorf("%q against %q = %v, want %v", c.y, c.in, got, c.want)
		}
	}
}

// A null set ("v: ~") is not rejected here: yaml.v3 never calls UnmarshalYAML
// for a null node, so the field stays empty. Task 3's compileSets rejects an
// empty set (len(set)==0 -> "needs at least one pattern").
func TestPatternSetYAMLRejects(t *testing.T) {
	for name, y := range map[string]string{
		"float":        "v: 1.5",
		"empty list":   "v: []",
		"map":          "v: {a: b}",
		"nested list":  "v: [[a]]",
		"null in list": "v: [a, ~]",
		"bad regex":    "v: 'a['",
		"too many":     "v: [" + strings.TrimSuffix(strings.Repeat("a, ", maxPatternsPerSet+1), ", ") + "]",
	} {
		if _, err := decodeSet(t, y); err == nil {
			t.Errorf("%s: %q was accepted", name, y)
		}
	}
}

func FuzzCompilePattern(f *testing.F) {
	for _, s := range []string{"main", "a)|(b", "(?i)x", "[a-z]+", "\\"} {
		f.Add(s, "main")
	}
	f.Fuzz(func(t *testing.T, src, val string) {
		p, err := CompilePattern(src)
		if err != nil {
			return
		}
		_ = p.Match(val) // must not panic
	})
}
