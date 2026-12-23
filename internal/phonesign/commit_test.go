package phonesign

import (
	"errors"
	"slices"
	"testing"
)

const (
	treeA   = "4b825dc642cb6eb9a060e54bf8d69288fbee4904"
	parentA = "1111111111111111111111111111111111111111"
	parentB = "2222222222222222222222222222222222222222"
	treeB   = "3333333333333333333333333333333333333333"
	author  = "A U Thor <a@example.com> 1797465600 +0100"
	commitr = "C O Mitter <c@example.com> 1797465700 +0100"
)

func payload(tree string, parents []string, extra, msg string) []byte {
	s := "tree " + tree + "\n"
	for _, p := range parents {
		s += "parent " + p + "\n"
	}
	return []byte(s + "author " + author + "\ncommitter " + commitr + "\n" + extra + "\n" + msg)
}

func TestParseCommit(t *testing.T) {
	c, err := ParseCommit(payload(treeA, []string{parentA, parentB}, "encoding ISO-8859-1\n", "subject\n\nbody\n"))
	if err != nil {
		t.Fatal(err)
	}
	if c.Tree != treeA || !slices.Equal(c.Parents, []string{parentA, parentB}) || c.Author != author || c.Committer != commitr ||
		!slices.Equal(c.Extra, []string{"encoding ISO-8859-1"}) || c.Message != "subject\n\nbody\n" {
		t.Fatalf("commit %+v", c)
	}
	root, err := ParseCommit(payload(treeA, nil, "", "m\n"))
	if err != nil || len(root.Parents) != 0 {
		t.Fatalf("root commit %+v, %v", root, err)
	}
}

func TestParseCommitRefusals(t *testing.T) {
	for name, p := range map[string]string{
		"no separator":      "tree " + treeA + "\nauthor " + author + "\ncommitter " + commitr + "\n",
		"short tree":        "tree abc\nauthor " + author + "\ncommitter " + commitr + "\n\nm",
		"upper tree":        "tree 4B825DC642CB6EB9A060E54BF8D69288FBEE4904\nauthor " + author + "\ncommitter " + commitr + "\n\nm",
		"tree not first":    "author " + author + "\ntree " + treeA + "\ncommitter " + commitr + "\n\nm",
		"parent after":      "tree " + treeA + "\nauthor " + author + "\nparent " + parentA + "\ncommitter " + commitr + "\n\nm",
		"no committer":      "tree " + treeA + "\nauthor " + author + "\n\nm",
		"two authors":       "tree " + treeA + "\nauthor " + author + "\nauthor " + author + "\ncommitter " + commitr + "\n\nm",
		"already signed":    "tree " + treeA + "\nauthor " + author + "\ncommitter " + commitr + "\ngpgsig x\n\nm",
		"nul byte":          "tree " + treeA + "\nauthor " + author + "\ncommitter " + commitr + "\n\nm\x00",
		"lone continuation": "tree " + treeA + "\n x\nauthor " + author + "\ncommitter " + commitr + "\n\nm",
	} {
		if _, err := ParseCommit([]byte(p)); !errors.Is(err, ErrBadCommit) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestEntryMatches(t *testing.T) {
	zero := 0
	e := Entry{Tree: treeA, Parents: []Parent{{SHA: parentA}, {Entry: &zero}}, Author: author, Message: "m\n"}
	signed := map[int]string{0: parentB}
	c, _ := ParseCommit(payload(treeA, []string{parentA, parentB}, "", "m\n"))
	if err := e.Match(c, signed); err != nil {
		t.Fatalf("match: %v", err)
	}
	for name, tc := range map[string]struct {
		c      []byte
		e      Entry
		signed map[int]string
	}{
		"other tree":          {payload(parentA, []string{parentA, parentB}, "", "m\n"), e, signed},
		"other message":       {payload(treeA, []string{parentA, parentB}, "", "n\n"), e, signed},
		"parents swapped":     {payload(treeA, []string{parentB, parentA}, "", "m\n"), e, signed},
		"missing parent":      {payload(treeA, []string{parentA}, "", "m\n"), e, signed},
		"entry not signed":    {payload(treeA, []string{parentA, parentB}, "", "m\n"), e, map[int]string{}},
		"extra header":        {payload(treeA, []string{parentA, parentB}, "encoding x\n", "m\n"), e, signed},
		"other author":        {[]byte("tree " + treeA + "\nparent " + parentA + "\nparent " + parentB + "\nauthor B <b@example.com> 1 +0000\ncommitter " + commitr + "\n\nm\n"), e, signed},
		"invalid parent spec": {payload(treeA, []string{parentA, parentB}, "", "m\n"), Entry{Tree: treeA, Parents: []Parent{{SHA: parentA, Entry: &zero}, {Entry: &zero}}, Author: author, Message: "m\n"}, signed},
	} {
		c, err := ParseCommit(tc.c)
		if err != nil {
			t.Fatalf("%s: parse: %v", name, err)
		}
		if err := tc.e.Match(c, tc.signed); err == nil {
			t.Errorf("%s matched", name)
		}
	}
}

const taggerr = "T A Gger <t@example.com> 1797465800 +0100"

func tagPayload(object, typ, name, tagger, msg string) []byte {
	return []byte("object " + object + "\ntype " + typ + "\ntag " + name + "\ntagger " + tagger + "\n\n" + msg)
}

func TestParseTag(t *testing.T) {
	tg, err := ParseTag(tagPayload(parentA, "commit", "v1.2.3", taggerr, "release\n\nnotes\n"))
	if err != nil {
		t.Fatal(err)
	}
	if tg.Object != parentA || tg.Type != "commit" || tg.Name != "v1.2.3" || tg.Tagger != taggerr || tg.Message != "release\n\nnotes\n" {
		t.Fatalf("tag %+v", tg)
	}
	if _, err := ParseTag(tagPayload(parentA, "commit", "v1", taggerr, "")); err != nil {
		t.Fatalf("empty message: %v", err)
	}
}

func TestParseTagRefusals(t *testing.T) {
	for name, p := range map[string]string{
		"no separator":     "object " + parentA + "\ntype commit\ntag v1\ntagger " + taggerr + "\n",
		"short object":     "object abc\ntype commit\ntag v1\ntagger " + taggerr + "\n\nm",
		"unknown type":     "object " + parentA + "\ntype ref\ntag v1\ntagger " + taggerr + "\n\nm",
		"empty name":       "object " + parentA + "\ntype commit\ntag \ntagger " + taggerr + "\n\nm",
		"control in name":  "object " + parentA + "\ntype commit\ntag v\x011\ntagger " + taggerr + "\n\nm",
		"no tagger":        "object " + parentA + "\ntype commit\ntag v1\n\nm",
		"wrong order":      "type commit\nobject " + parentA + "\ntag v1\ntagger " + taggerr + "\n\nm",
		"extra header":     "object " + parentA + "\ntype commit\ntag v1\ntagger " + taggerr + "\nencoding x\n\nm",
		"already signed":   "object " + parentA + "\ntype commit\ntag v1\ntagger " + taggerr + "\ngpgsig x\n\nm",
		"nul byte":         "object " + parentA + "\ntype commit\ntag v1\ntagger " + taggerr + "\n\nm\x00",
		"a commit":         string(payload(treeA, nil, "", "m")),
		"empty tagger":     "object " + parentA + "\ntype commit\ntag v1\ntagger \n\nm",
		"newline in names": "object " + parentA + "\ntype commit\ntag v1\ntag v2\ntagger " + taggerr + "\n\nm",
	} {
		if _, err := ParseTag([]byte(p)); !errors.Is(err, ErrBadCommit) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
}

func TestACommitIsNoTagAndATagIsNoCommit(t *testing.T) {
	if _, err := ParseCommit(tagPayload(parentA, "commit", "v1", taggerr, "m")); !errors.Is(err, ErrBadCommit) {
		t.Fatalf("tag as commit: %v", err)
	}
	if _, _, err := ParsePayload(payload(treeA, nil, "", "m")); err != nil {
		t.Fatal(err)
	}
	_, e, err := ParsePayload(tagPayload(parentA, "commit", "v1", taggerr, "m"))
	if err != nil || e.Kind != KindTag || e.Object != parentA || e.ObjectType != "commit" || e.Tag != "v1" || e.Author != taggerr || e.Message != "m" || e.Parents == nil || e.Tree != "" {
		t.Fatalf("entry %+v, %v", e, err)
	}
	if e.Match(Commit{Tree: treeA}, nil) == nil {
		t.Fatal("a tag entry matched a commit")
	}
}
