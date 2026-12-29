package aoe

import (
	"regexp"
	"strings"
	"unicode"
)

const (
	LabelPrefix   = "aoe:"
	CallerPrefix  = "aoe session "
	MaxTitleChars = 128
)

var validID = regexp.MustCompile(`^[0-9a-f]{16}$`)

func ValidID(id string) bool { return validID.MatchString(id) }

type Session struct {
	ID    string `json:"id"`
	Title string `json:"title,omitempty"`
	URL   string `json:"url,omitempty"`
}

func (s *Session) Name() string {
	if s.Title != "" {
		return s.Title
	}
	return s.ID
}

type Sessions struct {
	Origin string
	Title  func(id string) string
}

func (s *Sessions) Find(name string) *Session {
	if s == nil {
		return nil
	}
	id, ok := strings.CutPrefix(name, LabelPrefix)
	if !ok {
		id, ok = strings.CutPrefix(name, CallerPrefix)
	}
	if !ok || !ValidID(id) {
		return nil
	}
	out := &Session{ID: id}
	if s.Title != nil {
		out.Title = CleanTitle(s.Title(id))
	}
	if s.Origin != "" {
		out.URL = s.Origin + "/session/" + id
	}
	return out
}

func (s *Sessions) TitleAndID(label string) (title, id string) {
	if as := s.Find(label); as != nil {
		return as.Title, as.ID
	}
	return "", ""
}

func CleanTitle(title string) string {
	var b strings.Builder
	n := 0
	for word := range strings.FieldsSeq(strings.ToValidUTF8(title, "")) {
		word = strings.Map(func(r rune) rune {
			if !unicode.IsPrint(r) {
				return -1
			}
			return r
		}, word)
		if word == "" {
			continue
		}
		if n > 0 {
			word = " " + word
		}
		for _, r := range word {
			if n == MaxTitleChars {
				return strings.TrimRight(b.String(), " ")
			}
			b.WriteRune(r)
			n++
		}
	}
	return b.String()
}
