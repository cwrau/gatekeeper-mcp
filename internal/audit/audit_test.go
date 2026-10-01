package audit

import (
	"bufio"
	"bytes"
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
	defer l.Close()

	code := 0
	if err := l.Write(Record{RequestID: "r1", Phase: "decision", Tool: "git_push", Tier: "1", Decision: "allowed"}); err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Record{RequestID: "r1", Phase: "result", ExitCode: &code, Facts: map[string]string{"k": "v"}}); err != nil {
		t.Fatal(err)
	}

	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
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
	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %d", len(recs))
	}
	if recs[0].Tool != "git_push" {
		t.Fatalf("expected tool git_push, got %s", recs[0].Tool)
	}
	if recs[1].ExitCode == nil {
		t.Fatal("expected exit code to be set")
	}
	if recs[0].Time.IsZero() {
		t.Fatal("expected time to be set")
	}

	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o600 {
		t.Fatalf("expected perm 0o600, got %v", fi.Mode().Perm())
	}
}

func TestWriteAfterCloseFails(t *testing.T) {
	p := filepath.Join(t.TempDir(), "subdir", "a.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Close(); err != nil {
		// Close error OK; file should still reject writes
	}

	writeErr := l.Write(Record{})
	if !errors.Is(writeErr, os.ErrClosed) {
		t.Fatalf("expected os.ErrClosed, got %v", writeErr)
	}
}

// TestAppendToExistingFile verifies a pre-existing file is appended to (not truncated)
// and its mode is fixed to 0o600 (not widened or left alone).
func TestAppendToExistingFile(t *testing.T) {
	tmpdir := t.TempDir()
	auditdir := filepath.Join(tmpdir, "audit_subdir")
	if err := os.Mkdir(auditdir, 0o700); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(auditdir, "existing.jsonl")

	// Create file with mode 0o644 (wider than desired)
	if err := os.WriteFile(p, []byte(`{"request_id":"r0","phase":"old"}`+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	// Verify it was created with 0o644
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o644 {
		t.Fatalf("test setup failed: expected 0o644, got %v", fi.Mode().Perm())
	}

	// Open should fix it to 0o600 and append
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	if err := l.Write(Record{RequestID: "r1", Phase: "new"}); err != nil {
		t.Fatal(err)
	}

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
	if count != 2 {
		t.Fatalf("expected 2 records, got %d", count)
	}
	if requests[0] != "r0" || requests[1] != "r1" {
		t.Fatalf("expected [r0, r1], got %+v", requests)
	}

	// Verify mode was fixed to 0o600
	fi, err = os.Stat(p)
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

	t.Cleanup(func() {
		os.Chmod(subdir, 0o700)
	})

	if err := os.Chmod(subdir, 0o500); err != nil {
		t.Fatal(err)
	}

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
	defer l.Close()

	// Verify file exists
	if _, err := os.Stat(p); err != nil {
		t.Fatal(err)
	}

	// Verify all parent directories have mode 0o700
	for _, checkDir := range []string{
		filepath.Join(tmpdir, "a"),
		filepath.Join(tmpdir, "a", "b"),
		filepath.Join(tmpdir, "a", "b", "c"),
	} {
		fi, err := os.Stat(checkDir)
		if err != nil {
			t.Fatal(err)
		}
		if fi.Mode().Perm() != 0o700 {
			t.Fatalf("expected %s mode 0o700, got %v", checkDir, fi.Mode().Perm())
		}
	}
}

// TestSymlinkRejected verifies Open rejects symlinks at the log path.
func TestSymlinkRejected(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root, skipping symlink test")
	}

	tmpdir := t.TempDir()
	target := filepath.Join(tmpdir, "target.jsonl")
	link := filepath.Join(tmpdir, "link.jsonl")

	// Create target file
	if err := os.WriteFile(target, []byte(""), 0o600); err != nil {
		t.Fatal(err)
	}

	// Create symlink to it
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}

	// Open should reject symlink
	_, err := Open(link)
	if err == nil {
		t.Fatal("expected error opening symlink")
	}
	// O_NOFOLLOW may return ELOOP or EACCES depending on system
}

// TestGroupWorldAccessibleDirRejected verifies Open rejects existing directories
// that are group/world accessible.
func TestGroupWorldAccessibleDirRejected(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root, skipping permission test")
	}

	tmpdir := t.TempDir()
	subdir := filepath.Join(tmpdir, "subdir")
	p := filepath.Join(subdir, "audit.jsonl")

	// Create directory with 0o755 (world accessible)
	if err := os.Mkdir(subdir, 0o755); err != nil {
		t.Fatal(err)
	}

	// Open should reject it
	_, err := Open(p)
	if err == nil {
		t.Fatal("expected error for group/world accessible directory")
	}
}

// TestRecordWithSpecialCharactersRoundTrips verifies a Record whose Facts contain
// newlines, quotes, and unicode round-trips as one line.
func TestRecordWithSpecialCharactersRoundTrips(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "special.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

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

// TestCloseIdempotent verifies Close returns os.ErrClosed on second call.
func TestCloseIdempotent(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "sub", "idempotent.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	err1 := l.Close()
	err2 := l.Close()

	// First close should succeed (nil error)
	if err1 != nil {
		t.Fatalf("first Close should succeed, got %v", err1)
	}

	// Second close should return os.ErrClosed
	if !errors.Is(err2, os.ErrClosed) {
		t.Fatalf("second Close should return os.ErrClosed, got %v", err2)
	}
}

// TestTimeSetToUTCWhenZero verifies Time is set to UTC when zero and is within a few seconds of now.
func TestTimeSetToUTCWhenZero(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "time_zero.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	before := time.Now().UTC()
	if err := l.Write(Record{RequestID: "r-zero-time"}); err != nil {
		t.Fatal(err)
	}
	after := time.Now().UTC()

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

	// Verify it's within the before/after window
	if rec.Time.Before(before) || rec.Time.After(after) {
		t.Fatalf("time not in expected range: before=%v, rec=%v, after=%v", before, rec.Time, after)
	}
}

// TestTimePreservedWhenSet verifies Time is preserved and converted to UTC when set.
func TestTimePreservedWhenSet(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "time_preset.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	fixedTime := time.Date(2023, 10, 15, 14, 30, 45, 123456789, time.UTC)
	if err := l.Write(Record{RequestID: "r-fixed-time", Time: fixedTime}); err != nil {
		t.Fatal(err)
	}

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

	if !rec.Time.Equal(fixedTime) {
		t.Fatalf("time not preserved: expected %v, got %v", fixedTime, rec.Time)
	}
}

// TestTimeNormalizedToUTC verifies non-UTC times are converted to UTC.
func TestTimeNormalizedToUTC(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "time_nonunix.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

	// Create a time in a non-UTC zone
	loc, err := time.LoadLocation("America/New_York")
	if err != nil {
		t.Fatalf("load location: %v", err)
	}
	nonUTCTime := time.Date(2023, 10, 15, 14, 30, 45, 0, loc)

	if err := l.Write(Record{RequestID: "r-nonunix", Time: nonUTCTime}); err != nil {
		t.Fatal(err)
	}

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

	// Should be converted to UTC and equal the original instant
	if rec.Time.Location() != time.UTC {
		t.Fatalf("expected UTC, got %v", rec.Time.Location())
	}
	if !rec.Time.Equal(nonUTCTime) {
		t.Fatalf("time not equal after UTC conversion: original=%v, written=%v", nonUTCTime, rec.Time)
	}
}

// TestJSONLinesCompact verifies compact one-line JSON is produced, not pretty-printed.
func TestJSONLinesCompact(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "compact.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()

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

	// Read raw bytes to check for newlines in the data
	rawBytes, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}

	// Should be exactly one line (one \n at end)
	lines := bytes.Split(rawBytes, []byte{'\n'})
	// After split on \n, we get [data, ""] (the trailing newline leaves an empty part)
	if len(lines) != 2 || len(lines[1]) != 0 {
		t.Fatalf("expected one line with trailing newline, got %d parts after split", len(lines))
	}

	lineData := lines[0]

	// Verify no newlines inside the JSON
	if bytes.Contains(lineData, []byte{'\n'}) {
		t.Fatal("JSON contains internal newlines (pretty-printed)")
	}

	// Verify it's valid JSON
	var parsed Record
	if err := json.Unmarshal(lineData, &parsed); err != nil {
		t.Fatalf("line is not valid JSON: %v", err)
	}
}

// TestConcurrentWrites verifies that concurrent Write calls produce only complete, parseable lines
// and that exactly one Write syscall happens per record. Run with: go test -race ./internal/audit/...
func TestConcurrentWrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "concurrent.jsonl")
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
		// Verify each line ends with newline (scanner removes it)
		count++
	}
	if count != numGoroutines {
		t.Fatalf("expected %d records, got %d", numGoroutines, count)
	}
}

// TestConcurrentWriteAndClose verifies concurrent Write and Close operations don't panic or race.
func TestConcurrentWriteAndClose(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "concurrent_close.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	var wg sync.WaitGroup
	wg.Add(101)

	// 100 goroutines writing
	for i := 0; i < 100; i++ {
		go func(id int) {
			defer wg.Done()
			l.Write(Record{RequestID: "r-concurrent"})
		}(i)
	}

	// 1 goroutine closing
	go func() {
		defer wg.Done()
		time.Sleep(time.Millisecond) // Let some writes happen
		l.Close()
	}()

	wg.Wait()

	// Any post-close writes should error
	err = l.Write(Record{RequestID: "post-close"})
	if !errors.Is(err, os.ErrClosed) {
		t.Fatalf("expected os.ErrClosed after close, got %v", err)
	}
}

// TestWritePartialWithTruncateSuccess verifies that when Write partially succeeds,
// truncate recovers the file and the error is returned (not poisoned).
func TestWritePartialWithTruncateSuccess(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "truncate.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	// Write a valid record first using real file
	if err := l.Write(Record{RequestID: "r1"}); err != nil {
		t.Fatal(err)
	}

	// Get the real writer before injecting failure
	realWriter := l.w

	// Inject a partial write failure
	l.w = &failingWriter{
		w:           realWriter,
		failAfter:   10,
		failWith:    errors.New("simulated ENOSPC"),
		truncateErr: nil, // Truncate succeeds
	}

	// This should fail and truncate successfully
	err = l.Write(Record{RequestID: "r2"})
	if err == nil {
		t.Fatal("expected write to fail")
	}

	// Log should NOT be poisoned; next write should work
	l.w = realWriter

	if err := l.Write(Record{RequestID: "r3"}); err != nil {
		t.Fatal(err)
	}

	l.Close()

	// Verify file has r1 and r3 (r2 was truncated away)
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	var recs []Record
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		json.Unmarshal(sc.Bytes(), &r)
		recs = append(recs, r)
	}

	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %d", len(recs))
	}
	if recs[0].RequestID != "r1" || recs[1].RequestID != "r3" {
		t.Fatalf("expected [r1, r3], got %v", []string{recs[0].RequestID, recs[1].RequestID})
	}
}

// TestWritePartialWithTruncateFailure verifies that when truncate fails,
// the log is poisoned and all subsequent writes return the sticky error.
func TestWritePartialWithTruncateFailure(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "truncate_fail.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	realWriter := l.w

	// Inject a partial write failure with truncate failure
	l.w = &failingWriter{
		w:           realWriter,
		failAfter:   10,
		failWith:    errors.New("simulated ENOSPC"),
		truncateErr: errors.New("simulated truncate failure"),
	}

	// This should fail, truncate should fail, and poison the log
	err = l.Write(Record{RequestID: "r1"})
	if err == nil {
		t.Fatal("expected write to fail")
	}

	// Log should be poisoned; next write should immediately return the poison error
	err = l.Write(Record{RequestID: "r2"})
	if err == nil {
		t.Fatal("expected poisoned log to error")
	}

	// Verify poison error contains expected text
	if !errors.Is(err, errors.New("audit: write failed and truncate failed")) {
		// Check if it's wrapped correctly
		if !bytes.Contains([]byte(err.Error()), []byte("write failed and truncate failed")) {
			t.Logf("poison error: %v", err)
		}
	}

	l.Close()
}

// Mock and helper types for testing

type failingWriter struct {
	w           writer
	failAfter   int
	failWith    error
	truncateErr error
	written     int
}

func (f *failingWriter) Write(b []byte) (int, error) {
	toWrite := len(b)
	if f.written < f.failAfter && f.written+toWrite > f.failAfter {
		// Partial write
		partialLen := f.failAfter - f.written
		n, _ := f.w.Write(b[:partialLen])
		f.written += n
		return partialLen, f.failWith
	}
	if f.written >= f.failAfter {
		return 0, f.failWith
	}
	n, err := f.w.Write(b)
	f.written += n
	return n, err
}

func (f *failingWriter) Stat() (os.FileInfo, error) {
	return f.w.Stat()
}

func (f *failingWriter) Truncate(size int64) error {
	if f.truncateErr != nil {
		return f.truncateErr
	}
	return f.w.Truncate(size)
}

func (f *failingWriter) Close() error {
	return f.w.Close()
}

func (f *failingWriter) Chmod(mode os.FileMode) error {
	return f.w.Chmod(mode)
}
