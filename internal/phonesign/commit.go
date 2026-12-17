package phonesign

import (
	"bytes"
	"errors"
	"fmt"
	"slices"
	"strings"
)

var ErrBadCommit = errors.New("not a commit object gatekeeper can show")

type Commit struct {
	Tree      string   `json:"tree"`
	Parents   []string `json:"parents"`
	Author    string   `json:"author"`
	Committer string   `json:"committer"`
	Extra     []string `json:"extra,omitempty"`
	Message   string   `json:"message"`
}

type Parent struct {
	SHA   string `json:"sha,omitempty"`
	Entry *int   `json:"entry,omitempty"`
}

type FileChange struct {
	Path    string `json:"path"`
	Added   int    `json:"added"`
	Removed int    `json:"removed"`
	Binary  bool   `json:"binary,omitempty"`
}

type Changes struct {
	Files     []FileChange `json:"files"`
	FileCount int          `json:"file_count"`
	Added     int          `json:"added"`
	Removed   int          `json:"removed"`
	Truncated bool         `json:"truncated,omitempty"`
}

type Entry struct {
	Tree    string   `json:"tree"`
	Parents []Parent `json:"parents"`
	Author  string   `json:"author"`
	Message string   `json:"message"`
	Changes *Changes `json:"changes,omitempty"`
}

func objectID(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func bad(format string, a ...any) error {
	return fmt.Errorf("%w: "+format, append([]any{ErrBadCommit}, a...)...)
}

func ParseCommit(p []byte) (Commit, error) {
	if bytes.IndexByte(p, 0) >= 0 {
		return Commit{}, bad("NUL byte")
	}
	head, msg, ok := strings.Cut(string(p), "\n\n")
	if !ok {
		return Commit{}, bad("no message separator")
	}
	c := Commit{Message: msg}
	const (
		wantTree = iota
		wantParentOrAuthor
		wantCommitter
		extras
	)
	state := wantTree
	for l := range strings.SplitSeq(head, "\n") {
		key, val, _ := strings.Cut(l, " ")
		switch {
		case state == wantTree:
			if key != "tree" || !objectID(val) {
				return Commit{}, bad("the first line must name the tree")
			}
			c.Tree, state = val, wantParentOrAuthor
		case state == wantParentOrAuthor && key == "parent":
			if !objectID(val) {
				return Commit{}, bad("invalid parent")
			}
			c.Parents = append(c.Parents, val)
		case state == wantParentOrAuthor && key == "author" && val != "":
			c.Author, state = val, wantCommitter
		case state == wantCommitter && key == "committer" && val != "":
			c.Committer, state = val, extras
		case state == extras && strings.HasPrefix(l, " ") && len(c.Extra) > 0:
			c.Extra[len(c.Extra)-1] += "\n" + l
		case state == extras && key != "" && !slices.Contains([]string{"tree", "parent", "author", "committer", "gpgsig", "gpgsig-sha256"}, key):
			c.Extra = append(c.Extra, l)
		default:
			return Commit{}, bad("unexpected header line %q", truncate(l))
		}
	}
	if state != extras {
		return Commit{}, bad("author or committer missing")
	}
	return c, nil
}

func truncate(s string) string {
	if len(s) > 40 {
		return s[:40] + "…"
	}
	return s
}

func (e Entry) Match(c Commit, signed map[int]string) error {
	if c.Tree != e.Tree || c.Author != e.Author || c.Message != e.Message || len(c.Extra) != 0 {
		return errors.New("the commit differs from the confirmed entry in tree, author, message or headers")
	}
	if len(c.Parents) != len(e.Parents) {
		return errors.New("the commit has other parents than the confirmed entry")
	}
	for i, p := range e.Parents {
		want := p.SHA
		switch {
		case p.Entry != nil && p.SHA != "":
			return errors.New("invalid parent in the confirmed entry")
		case p.Entry != nil:
			id, ok := signed[*p.Entry]
			if !ok {
				return errors.New("a parent entry has not been signed yet")
			}
			want = id
		}
		if c.Parents[i] != want {
			return errors.New("the commit has other parents than the confirmed entry")
		}
	}
	return nil
}
