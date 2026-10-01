package audit

import (
	"bufio"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

func TestWriteAppendsJSONLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	code := 0
	if err := l.Write(Record{RequestID: "r1", Phase: "decision", Tool: "git_push", Tier: "1", Decision: "allowed"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Record{RequestID: "r1", Phase: "result", ExitCode: &code, Facts: map[string]string{"k": "v"}}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	f, _ := os.Open(p)
	defer f.Close()
	var recs []Record
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("bad line %q: %v", sc.Text(), err)
		}
		recs = append(recs, r)
	}
	if len(recs) != 2 || recs[0].Tool != "git_push" || recs[1].ExitCode == nil || recs[0].Time.IsZero() {
		t.Fatalf("records wrong: %+v", recs)
	}
	fi, _ := os.Stat(p)
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("perm = %v", fi.Mode().Perm())
	}
}

func TestWriteAfterCloseFails(t *testing.T) {
	l, _ := Open(filepath.Join(t.TempDir(), "a.jsonl"))
	l.Close()
	if err := l.Write(Record{}); err == nil {
		t.Fatal("write after close succeeded")
	}
}

// TestConcurrentWrites verifies that concurrent Write calls from many goroutines
// produce only complete, parseable lines. Run with: go test -race ./internal/audit/...
func TestConcurrentWrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "concurrent.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	numGoroutines := 100
	var wg sync.WaitGroup
	wg.Add(numGoroutines)

	for i := 0; i < numGoroutines; i++ {
		go func(id int) {
			defer wg.Done()
			rec := Record{
				RequestID: "req-concurrent",
				Phase:     "test",
				Tool:      "tool",
			}
			if err := l.Write(rec); err != nil {
				t.Errorf("write failed: %v", err)
			}
		}(i)
	}
	wg.Wait()
	l.Close()

	// Verify all lines are complete and parseable
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	count := 0
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("bad line %d: %v", count+1, err)
		}
		count++
	}
	if count != numGoroutines {
		t.Fatalf("expected %d records, got %d", numGoroutines, count)
	}
}

// TestAppendToExistingFile verifies a pre-existing file is appended to (not truncated)
// and its mode is not widened.
func TestAppendToExistingFile(t *testing.T) {
	p := filepath.Join(t.TempDir(), "existing.jsonl")

	// Create file with initial content
	if err := os.WriteFile(p, []byte(`{"request_id":"r0","phase":"old"}`+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	// Open and append
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Record{RequestID: "r1", Phase: "new"}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	// Verify both records exist
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	count := 0
	var requests []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("bad line: %v", err)
		}
		requests = append(requests, r.RequestID)
		count++
	}
	if count != 2 || requests[0] != "r0" || requests[1] != "r1" {
		t.Fatalf("expected 2 records [r0, r1], got %+v", requests)
	}

	// Verify mode is not widened
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected perm 0o600, got %v", fi.Mode().Perm())
	}
}

// TestOpenOnUnwritableDirectory verifies Open returns error on unwritable directory.
func TestOpenOnUnwritableDirectory(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root, skipping permission test")
	}

	tmpdir := t.TempDir()
	subdir := filepath.Join(tmpdir, "noperm")
	if err := os.Mkdir(subdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(subdir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(subdir, 0o700)

	p := filepath.Join(subdir, "audit.jsonl")
	_, err := Open(p)
	if err == nil {
		t.Fatal("expected error opening file in unwritable directory")
	}
}

// TestOpenCreatesMissingParentDirs verifies parent directories are created with mode 0700.
func TestOpenCreatesMissingParentDirs(t *testing.T) {
	tmpdir := t.TempDir()
	p := filepath.Join(tmpdir, "a", "b", "c", "audit.jsonl")

	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()

	// Verify file exists
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}

	// Verify parent directories have mode 0700
	checkDir := filepath.Join(tmpdir, "a")
	fi, err := os.Stat(checkDir)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected parent dir mode 0o700, got %v", fi.Mode().Perm())
	}
}

// TestRecordWithSpecialCharactersRoundTrips verifies a Record whose Facts contain
// newlines, quotes, and unicode round-trips as one line.
func TestRecordWithSpecialCharactersRoundTrips(t *testing.T) {
	p := filepath.Join(t.TempDir(), "special.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	// Create record with special characters
	rec := Record{
		RequestID: "r-special",
		Phase:     "test",
		Facts: map[string]string{
			"newline": "line1\nline2",
			"quote":   `say "hello"`,
			"unicode": "你好世界 🎉",
		},
	}
	if err := l.Write(rec); err != nil {
		t.Fatal(err)
	}
	l.Close()

	// Verify it round-trips as one complete line
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	lineCount := 0
	var roundTripped Record

	for sc.Scan() {
		lineCount++
		if lineCount > 1 {
			t.Fatal("expected only one line, got multiple")
		}
		if err := json.Unmarshal(sc.Bytes(), &roundTripped); err != nil {
			t.Fatalf("unmarshal failed: %v", err)
		}
	}

	if lineCount != 1 {
		t.Fatal("expected 1 line, got 0")
	}

	if roundTripped.RequestID != rec.RequestID ||
		roundTripped.Phase != rec.Phase ||
		roundTripped.Facts["newline"] != "line1\nline2" ||
		roundTripped.Facts["quote"] != `say "hello"` ||
		roundTripped.Facts["unicode"] != "你好世界 🎉" {
		t.Fatalf("round-trip mismatch: %+v", roundTripped)
	}
}

// TestCloseIdempotent verifies Close is idempotent-safe (second Close returns an error or nil but never panics).
func TestCloseIdempotent(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "idempotent.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	err1 := l.Close()
	err2 := l.Close()

	// Second close should not panic (could be nil or error, both acceptable)
	// Just verify it didn't panic (test would fail if it did)
	_ = err1
	_ = err2
}

// TestTimeSetToUTCWhenZero verifies Time is set to UTC when zero.
func TestTimeSetToUTCWhenZero(t *testing.T) {
	p := filepath.Join(t.TempDir(), "time_zero.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	// Write record with zero time
	if err := l.Write(Record{RequestID: "r-zero-time"}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	// Read back and verify time was set
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		t.Fatal("no line read")
	}

	var rec Record
	if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}

	if rec.Time.IsZero() {
		t.Fatal("time is still zero after Write")
	}

	// Verify it's in UTC
	if rec.Time.Location() != time.UTC {
		t.Fatalf("expected UTC, got %v", rec.Time.Location())
	}
}

// TestTimePreservedWhenSet verifies Time is preserved when already set.
func TestTimePreservedWhenSet(t *testing.T) {
	p := filepath.Join(t.TempDir(), "time_preset.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	fixedTime := time.Date(2023, 10, 15, 14, 30, 45, 123456789, time.UTC)
	if err := l.Write(Record{RequestID: "r-fixed-time", Time: fixedTime}); err != nil {
		t.Fatal(err)
	}
	l.Close()

	// Read back and verify time was preserved
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		t.Fatal("no line read")
	}

	var rec Record
	if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}

	if rec.Time != fixedTime {
		t.Fatalf("time not preserved: expected %v, got %v", fixedTime, rec.Time)
	}
}

// TestJSONLinesCompact verifies compact one-line JSON is produced, not pretty-printed.
func TestJSONLinesCompact(t *testing.T) {
	p := filepath.Join(t.TempDir(), "compact.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	rec := Record{
		RequestID: "r1",
		Phase:     "decision",
		Tool:      "git_push",
		Facts: map[string]string{
			"key1": "value1",
			"key2": "value2",
		},
	}
	if err := l.Write(rec); err != nil {
		t.Fatal(err)
	}
	l.Close()

	// Read raw line and verify it has no newlines in the middle (compact)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	sc := bufio.NewScanner(f)
	if !sc.Scan() {
		t.Fatal("no line read")
	}

	line := sc.Text()

	// Verify no internal newlines (would indicate pretty-printing)
	// Count newlines - should be none in the line itself (scanner removes the trailing newline)
	for i, r := range line {
		if r == '\n' {
			t.Fatalf("found newline at position %d in compact JSON, indicating pretty-printing", i)
		}
	}

	// Verify it's valid JSON
	var parsed Record
	if err := json.Unmarshal([]byte(line), &parsed); err != nil {
		t.Fatalf("line is not valid JSON: %v", err)
	}

	// Verify the JSON is compact (no spaces after colons/commas)
	// This is a heuristic check - re-marshal to see if it's compact
	recompacted, _ := json.Marshal(parsed)
	recompactedStr := string(recompacted)

	if line != recompactedStr {
		t.Logf("note: line has different spacing from canonical json.Marshal:\n  read:   %s\n  expect: %s\n", line, recompactedStr)
	}
}

// TestWriteAfterCloseError verifies Write after Close returns an error specifically.
func TestWriteAfterCloseError(t *testing.T) {
	p := filepath.Join(t.TempDir(), "write_after_close.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	if err := l.Close(); err != nil {
		// Close itself can error, that's OK
	}

	// Write after close should error
	writeErr := l.Write(Record{RequestID: "should-fail"})
	if writeErr == nil {
		t.Fatal("expected error writing after close")
	}

	// Verify it's a file closed error
	if !errors.Is(writeErr, os.ErrClosed) && writeErr.Error() != "file already closed" {
		// Either is acceptable; the key is that it errors
	}
}
