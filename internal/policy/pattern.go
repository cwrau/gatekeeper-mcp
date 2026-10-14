package policy

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode/utf8"

	"gopkg.in/yaml.v3"
)

const (
	maxPatternBytes   = 512
	maxPatternsPerSet = 32
)

// Pattern is an RE2 expression that must match a whole value. It is compiled
// as (?s)^(?:src)$: "." also matches a newline and the match fails on a
// trailing newline. Go's regexp is RE2, so there is no backtracking.
type Pattern struct {
	src string
	re  *regexp.Regexp
}

// CompilePattern compiles src. The bare source is compiled first: an
// unbalanced source such as "a)|(b" would otherwise form a valid regexp inside
// the wrapper and escape the anchors.
func CompilePattern(src string) (Pattern, error) {
	switch {
	case src == "":
		return Pattern{}, errors.New("empty pattern")
	case len(src) > maxPatternBytes:
		return Pattern{}, fmt.Errorf("pattern is longer than %d bytes", maxPatternBytes)
	case !utf8.ValidString(src):
		return Pattern{}, errors.New("pattern is not valid UTF-8")
	}
	if _, err := regexp.Compile(src); err != nil {
		return Pattern{}, fmt.Errorf("invalid pattern %q: %v", src, err)
	}
	re, err := regexp.Compile("(?s)^(?:" + src + ")$")
	if err != nil {
		return Pattern{}, fmt.Errorf("invalid pattern %q: %v", src, err)
	}
	return Pattern{src: src, re: re}, nil
}

func (p Pattern) Match(s string) bool { return p.re != nil && p.re.MatchString(s) }
func (p Pattern) String() string      { return p.src }

// PatternSet is one or more patterns; a value matches when any of them does.
type PatternSet []Pattern

func (s PatternSet) Match(v string) bool {
	for _, p := range s {
		if p.Match(v) {
			return true
		}
	}
	return false
}

// UnmarshalYAML accepts a single scalar or a list of scalars. A plain true,
// false or decimal integer is taken literally (force: true); everything else
// must be a string, and floats and null are rejected so a pattern is never
// silently reinterpreted.
func (s *PatternSet) UnmarshalYAML(n *yaml.Node) error {
	var nodes []*yaml.Node
	switch n.Kind {
	case yaml.ScalarNode:
		nodes = []*yaml.Node{n}
	case yaml.SequenceNode:
		nodes = n.Content
	default:
		return fmt.Errorf("line %d: expected a pattern or a list of patterns", n.Line)
	}
	if len(nodes) == 0 {
		return fmt.Errorf("line %d: needs at least one pattern", n.Line)
	}
	if len(nodes) > maxPatternsPerSet {
		return fmt.Errorf("line %d: at most %d patterns per list", n.Line, maxPatternsPerSet)
	}
	out := make(PatternSet, 0, len(nodes))
	for _, el := range nodes {
		src, err := patternSource(el)
		if err != nil {
			return err
		}
		p, err := CompilePattern(src)
		if err != nil {
			return fmt.Errorf("line %d: %w", el.Line, err)
		}
		out = append(out, p)
	}
	*s = out
	return nil
}

var plainInt = regexp.MustCompile(`^-?[0-9]+$`)

func patternSource(n *yaml.Node) (string, error) {
	if n.Kind != yaml.ScalarNode {
		return "", fmt.Errorf("line %d: list entries must be scalars", n.Line)
	}
	switch n.ShortTag() {
	case "!!str":
		return n.Value, nil
	case "!!bool":
		if n.Value == "true" || n.Value == "false" {
			return n.Value, nil
		}
	case "!!int":
		if plainInt.MatchString(n.Value) {
			return regexp.QuoteMeta(strings.TrimPrefix(n.Value, "+")), nil
		}
	}
	return "", fmt.Errorf("line %d: %q is not a string: quote it to use it as a regular expression", n.Line, n.Value)
}
