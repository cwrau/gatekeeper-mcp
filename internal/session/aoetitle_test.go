package session

import "testing"

func TestAoETitlesReplaceTheWholeSetAndPersist(t *testing.T) {
	s, p := newStore(t)
	title := func(id, want string) {
		t.Helper()
		if got, err := s.AoETitle(id); err != nil || got != want {
			t.Fatalf("%s: %q %v, want %q", id, got, err, want)
		}
	}
	title("0f826efecdbc4eb4", "")
	if err := s.SetAoETitles(map[string]string{"0f826efecdbc4eb4": "one", "1f826efecdbc4eb4": "two"}); err != nil {
		t.Fatal(err)
	}
	if err := s.SetAoETitles(map[string]string{"0f826efecdbc4eb4": "renamed"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}
	var err error
	if s, err = Open(p); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	title("0f826efecdbc4eb4", "renamed")
	title("1f826efecdbc4eb4", "")
}
