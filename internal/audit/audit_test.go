package audit

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
)

// Sentinel errors for seam injection
var (
	errInjectedWrite    = errors.New("injected write failure")
	errInjectedTruncate = errors.New("injected truncate failure")
)

func TestWriteAppendsJSONLines(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := l.Close(); err != nil {
			t.Fatalf("Close error: %v", err)
		}
	}()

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
	if err := sc.Err(); err != nil {
		t.Fatal(err)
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
	if closeErr := l.Close(); closeErr != nil {
		// Close error OK; file should still reject writes
	}

	writeErr := l.Write(Record{})
	if !errors.Is(writeErr, os.ErrClosed) {
		t.Fatalf("expected os.ErrClosed, got %v", writeErr)
	}
}

// TestOpenMultiLevelCreateWithUmask tests directory creation under different umasks.
// This verifies that os.Mkdir + os.Chmod works correctly even with restrictive umasks.
func TestOpenMultiLevelCreateWithUmask(t *testing.T) {
	baseDir := t.TempDir()

	for _, umask := range []int{0, 0o277} {
		umask := umask
		t.Run(fmt.Sprintf("umask_%o", umask), func(t *testing.T) {
			oldUmask := syscall.Umask(umask)
			t.Cleanup(func() {
				syscall.Umask(oldUmask)
			})

			// Create directories under pre-existing tmpdir, with umask set
			p := filepath.Join(baseDir, fmt.Sprintf("test_%o", umask), "a", "b", "c", "audit.jsonl")

			l, err := Open(p)
			if err != nil {
				t.Fatalf("Open failed with umask %o: %v", umask, err)
			}
			if closeErr := l.Close(); closeErr != nil {
				t.Fatalf("Close error: %v", closeErr)
			}

			// Verify created directories are 0o700 despite umask
			testDir := filepath.Join(baseDir, fmt.Sprintf("test_%o", umask))
			for _, dir := range []string{
				filepath.Join(testDir, "a"),
				filepath.Join(testDir, "a", "b"),
				filepath.Join(testDir, "a", "b", "c"),
			} {
				fi, err := os.Stat(dir)
				if err != nil {
					t.Fatalf("stat %s: %v", dir, err)
				}
				if fi.Mode().Perm() != 0o700 {
					t.Fatalf("with umask %o: %s expected 0o700, got %v", umask, dir, fi.Mode().Perm())
				}
			}
		})
	}
}

// TestOpenDoesNotChmodExistingAncestors verifies that pre-existing ancestor directories are not modified.
func TestOpenDoesNotChmodExistingAncestors(t *testing.T) {
	tmpdir := t.TempDir()
	base := filepath.Join(tmpdir, "base")
	if err := os.Mkdir(base, 0o755); err != nil {
		t.Fatal(err)
	}
	// Explicitly chmod to ensure 0o755 (umask-independent)
	if err := os.Chmod(base, 0o755); err != nil {
		t.Fatal(err)
	}

	stateDir := filepath.Join(base, ".local", "state")
	if err := os.MkdirAll(stateDir, 0o755); err != nil {
		t.Fatal(err)
	}
	// Explicitly chmod parent dirs to 0o755
	for _, dir := range []string{filepath.Join(base, ".local"), stateDir} {
		if err := os.Chmod(dir, 0o755); err != nil {
			t.Fatal(err)
		}
	}

	// Now Open a log file under a NEW subdirectory
	gkDir := filepath.Join(stateDir, "gk")
	p := filepath.Join(gkDir, "audit.jsonl")

	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := l.Close(); closeErr != nil {
		t.Fatalf("Close error: %v", closeErr)
	}

	// Assert: pre-existing directories are STILL 0o755, only new gk is 0o700
	for dir, expectedPerm := range map[string]os.FileMode{
		base:                          0o755,
		filepath.Join(base, ".local"): 0o755,
		stateDir:                      0o755,
		gkDir:                         0o700,
	} {
		fi, err := os.Stat(dir)
		if err != nil {
			t.Fatalf("stat %s: %v", dir, err)
		}
		if fi.Mode().Perm() != expectedPerm {
			t.Fatalf("%s: expected %v, got %v", dir, expectedPerm, fi.Mode().Perm())
		}
	}
}

// TestOpenSingleLevelCreate verifies a single-level directory creation.
func TestOpenSingleLevelCreate(t *testing.T) {
	tmpdir := t.TempDir()
	p := filepath.Join(tmpdir, "audit_dir", "audit.jsonl")

	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if closeErr := l.Close(); closeErr != nil {
		t.Fatalf("Close error: %v", closeErr)
	}

	fi, err := os.Stat(filepath.Join(tmpdir, "audit_dir"))
	if err != nil {
		t.Fatal(err)
	}
	if fi.Mode().Perm() != 0o700 {
		t.Fatalf("expected 0o700, got %v", fi.Mode().Perm())
	}
}

func TestOpenRejectsGroupWorldAccessibleExistingDir(t *testing.T) {
	tmpdir := t.TempDir()
	auditdir := filepath.Join(tmpdir, "audit_existing")
	if err := os.Mkdir(auditdir, 0o755); err != nil {
		t.Fatal(err)
	}

	p := filepath.Join(auditdir, "audit.jsonl")
	_, err := Open(p)
	if err == nil {
		t.Fatal("expected error for group/world accessible directory")
	}
	if !strings.Contains(err.Error(), "accessible by group or others") {
		t.Fatalf("error message should mention 'accessible by group or others', got: %v", err)
	}
	if !strings.Contains(err.Error(), auditdir) {
		t.Fatalf("error message should include directory name %q, got: %v", auditdir, err)
	}
}

func TestOpenAcceptsPreExistingPrivateDir(t *testing.T) {
	tmpdir := t.TempDir()
	auditdir := filepath.Join(tmpdir, "audit_private")
	if err := os.Mkdir(auditdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auditdir, 0o700); err != nil {
		t.Fatal(err)
	}

	p := filepath.Join(auditdir, "audit.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatalf("should accept 0o700 directory: %v", err)
	}
	if closeErr := l.Close(); closeErr != nil {
		t.Fatalf("Close error: %v", closeErr)
	}
}

func TestOpenExistingDirPermissionMask(t *testing.T) {
	cases := []struct {
		mode   os.FileMode
		accept bool
	}{
		{0o750, false},
		{0o705, false},
		{0o710, false},
		{0o770, false},
		{0o701, false},
		{0o755, false},
		{0o700, true},
		{0o500, true},
		{0o600, true},
		{0o300, true},
	}
	for _, tc := range cases {
		t.Run(fmt.Sprintf("%o", tc.mode), func(t *testing.T) {
			dir := filepath.Join(t.TempDir(), "d")
			if err := os.Mkdir(dir, 0o700); err != nil {
				t.Fatal(err)
			}
			if err := os.Chmod(dir, tc.mode); err != nil {
				t.Fatal(err)
			}
			t.Cleanup(func() {
				if err := os.Chmod(dir, 0o700); err != nil {
					t.Errorf("cleanup chmod: %v", err)
				}
			})

			l, err := Open(filepath.Join(dir, "audit.jsonl"))
			if tc.accept {
				if tc.mode&0o300 != 0o300 {
					// Owner lacks write or search permission; creating the file may legitimately fail
					// (unless root), so only the permission-mask verdict matters here.
					if err != nil && strings.Contains(err.Error(), "accessible by group or others") {
						t.Fatalf("mode %o wrongly rejected: %v", tc.mode, err)
					}
				} else if err != nil {
					t.Fatalf("mode %o should be accepted: %v", tc.mode, err)
				}
				if err == nil {
					if closeErr := l.Close(); closeErr != nil {
						t.Fatal(closeErr)
					}
				}
				return
			}
			if err == nil {
				l.Close()
				t.Fatalf("mode %o should be rejected", tc.mode)
			}
			if !strings.Contains(err.Error(), "accessible by group or others") || !strings.Contains(err.Error(), dir) {
				t.Fatalf("mode %o: unexpected error: %v", tc.mode, err)
			}
		})
	}
}

func TestOpenMkdirErrorReturnedAndNamesDir(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("running as root, EACCES cannot be provoked")
	}
	parent := t.TempDir()
	if err := os.Chmod(parent, 0o500); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := os.Chmod(parent, 0o700); err != nil {
			t.Errorf("cleanup chmod: %v", err)
		}
	})

	target := filepath.Join(parent, "newdir")
	_, err := Open(filepath.Join(target, "audit.jsonl"))
	if err == nil {
		t.Fatal("expected mkdir error")
	}
	if !errors.Is(err, syscall.EACCES) {
		t.Fatalf("expected EACCES, got %v", err)
	}
	if !strings.Contains(err.Error(), target) {
		t.Fatalf("error should name %q, got %v", target, err)
	}
}

func TestOpenRaceCreatedDirIsNotChmodded(t *testing.T) {
	old := mkdir
	t.Cleanup(func() { mkdir = old })
	// Simulate someone else winning the race: the directory appears with 0755 just before our Mkdir.
	mkdir = func(path string, perm os.FileMode) error {
		if err := os.Mkdir(path, 0o755); err != nil {
			t.Errorf("race setup mkdir: %v", err)
		}
		if err := os.Chmod(path, 0o755); err != nil {
			t.Errorf("race setup chmod: %v", err)
		}
		return old(path, perm)
	}

	dir := filepath.Join(t.TempDir(), "raced")
	_, err := Open(filepath.Join(dir, "audit.jsonl"))
	if err == nil {
		t.Fatal("expected error when directory was created concurrently")
	}
	if !errors.Is(err, os.ErrExist) {
		t.Fatalf("expected os.ErrExist, got %v", err)
	}
	if !strings.Contains(err.Error(), dir) {
		t.Fatalf("error should name %q, got %v", dir, err)
	}
	fi, statErr := os.Stat(dir)
	if statErr != nil {
		t.Fatal(statErr)
	}
	if fi.Mode().Perm() != 0o755 {
		t.Fatalf("raced directory was chmodded: %v", fi.Mode().Perm())
	}
}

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

func TestAppendToExistingFile(t *testing.T) {
	tmpdir := t.TempDir()
	auditdir := filepath.Join(tmpdir, "audit_subdir")
	if err := os.Mkdir(auditdir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(auditdir, 0o700); err != nil {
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
	defer func() {
		if closeErr := l.Close(); closeErr != nil {
			t.Fatalf("Close error: %v", closeErr)
		}
	}()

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
	if err := sc.Err(); err != nil {
		t.Fatal(err)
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

func TestRecordWithSpecialCharactersRoundTrips(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "special.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := l.Close(); closeErr != nil {
			t.Fatalf("Close error: %v", closeErr)
		}
	}()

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
	if err := sc.Err(); err != nil {
		t.Fatal(err)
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

func TestCloseIdempotent(t *testing.T) {
	l, err := Open(filepath.Join(t.TempDir(), "sub", "idempotent.jsonl"))
	if err != nil {
		t.Fatal(err)
	}

	err1 := l.Close()
	err2 := l.Close()

	if err1 != nil {
		t.Fatalf("first Close should succeed, got %v", err1)
	}

	if !errors.Is(err2, os.ErrClosed) {
		t.Fatalf("second Close should return os.ErrClosed, got %v", err2)
	}
}

func TestTimeSetToUTCWhenZero(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "time_zero.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := l.Close(); closeErr != nil {
			t.Fatalf("Close error: %v", closeErr)
		}
	}()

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
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	var rec Record
	if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}

	if rec.Time.IsZero() {
		t.Fatal("time is still zero after Write")
	}

	if rec.Time.Location() != time.UTC {
		t.Fatalf("expected UTC, got %v", rec.Time.Location())
	}

	if rec.Time.Before(before) || rec.Time.After(after) {
		t.Fatalf("time not in expected range: before=%v, rec=%v, after=%v", before, rec.Time, after)
	}
}

func TestTimePreservedWhenSet(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "time_preset.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := l.Close(); closeErr != nil {
			t.Fatalf("Close error: %v", closeErr)
		}
	}()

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
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	var rec Record
	if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}

	if !rec.Time.Equal(fixedTime) {
		t.Fatalf("time not preserved: expected %v, got %v", fixedTime, rec.Time)
	}
}

func TestTimeNormalizedToUTC(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "time_nonunix.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := l.Close(); closeErr != nil {
			t.Fatalf("Close error: %v", closeErr)
		}
	}()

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
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	var rec Record
	if err := json.Unmarshal(sc.Bytes(), &rec); err != nil {
		t.Fatal(err)
	}

	if rec.Time.Location() != time.UTC {
		t.Fatalf("expected UTC, got %v", rec.Time.Location())
	}
	if !rec.Time.Equal(nonUTCTime) {
		t.Fatalf("time not equal after UTC conversion: original=%v, written=%v", nonUTCTime, rec.Time)
	}
}

func TestJSONLinesCompact(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "compact.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := l.Close(); closeErr != nil {
			t.Fatalf("Close error: %v", closeErr)
		}
	}()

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

func TestConcurrentWrites(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "concurrent.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if closeErr := l.Close(); closeErr != nil {
			t.Fatalf("Close error: %v", closeErr)
		}
	}()

	// Use a recording seam to detect issues
	seam := &recordingWriter{w: l.w}
	l.w = seam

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

	// Verify seam recorded exactly one Write call per record
	seam.mu.Lock()
	for _, v := range seam.violations {
		t.Errorf("recordingWriter violation: %s", v)
	}
	seam.mu.Unlock()
	if got := seam.callCount.Load(); got != int64(numGoroutines) {
		t.Errorf("expected %d Write calls, got %d", numGoroutines, got)
	}

	// Verify concurrent entry never exceeded 1
	if got := seam.maxConcurrent.Load(); got > 1 {
		t.Errorf("detected concurrent Write entries: max=%d in-flight", got)
	}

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
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	if count != numGoroutines {
		t.Fatalf("expected %d records, got %d", numGoroutines, count)
	}
}

func TestConcurrentWriteAndClose(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "concurrent_close.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	const (
		numWriters    = 20
		closeAfterN   = 50
		maxPerWriter  = 1000000
		writerSuccess = "r-concurrent"
	)

	var (
		wg         sync.WaitGroup
		successes  atomic.Int64
		reached    = make(chan struct{})
		reachOnce  sync.Once
		mu         sync.Mutex
		finalErrs  []error // the error that ended each writer's loop
		unexpected []error // writer errors seen that are not os.ErrClosed
	)

	wg.Add(numWriters)
	for i := 0; i < numWriters; i++ {
		go func() {
			defer wg.Done()
			for n := 0; n < maxPerWriter; n++ {
				err := l.Write(Record{RequestID: writerSuccess})
				if err != nil {
					mu.Lock()
					finalErrs = append(finalErrs, err)
					if !errors.Is(err, os.ErrClosed) {
						unexpected = append(unexpected, err)
					}
					mu.Unlock()
					return
				}
				if successes.Add(1) >= closeAfterN {
					reachOnce.Do(func() { close(reached) })
				}
			}
		}()
	}

	// Close only after at least closeAfterN writes succeeded; no sleeps.
	<-reached
	if err := l.Close(); err != nil {
		t.Fatalf("first Close returned error: %v", err)
	}
	wg.Wait()

	mu.Lock()
	for _, err := range unexpected {
		t.Errorf("write error is neither nil nor os.ErrClosed: %v", err)
	}
	if len(finalErrs) != numWriters {
		t.Errorf("expected every writer to end with os.ErrClosed, %d of %d did", len(finalErrs), numWriters)
	}
	mu.Unlock()

	// Writes after Close must report os.ErrClosed.
	for i := 0; i < 3; i++ {
		if err := l.Write(Record{RequestID: "post-close"}); !errors.Is(err, os.ErrClosed) {
			t.Fatalf("write after close: expected os.ErrClosed, got %v", err)
		}
	}

	// File contains only complete parseable lines, none from post-close writes.
	f, err := os.Open(p)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()

	lines := int64(0)
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		var r Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("file contains unparseable line %d: %v", lines+1, err)
		}
		if r.RequestID != writerSuccess {
			t.Fatalf("unexpected record %q in file", r.RequestID)
		}
		lines++
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if lines != successes.Load() {
		t.Fatalf("file has %d lines, but %d writes succeeded", lines, successes.Load())
	}
}

func TestWritePartialWithTruncateSuccess(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "truncate.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	// Write a valid record first
	if err := l.Write(Record{RequestID: "r1"}); err != nil {
		t.Fatal(err)
	}

	// Get the real writer before injecting failure
	realWriter := l.w

	// Inject a partial write failure
	l.w = &failingWriter{
		w:           realWriter,
		failAfter:   10,
		failWith:    errInjectedWrite,
		truncateErr: nil, // Truncate succeeds
	}

	// This should fail and truncate successfully
	err = l.Write(Record{RequestID: "r2"})
	if err == nil {
		t.Fatal("expected write to fail")
	}
	if !errors.Is(err, errInjectedWrite) {
		t.Fatalf("expected injected error, got %v", err)
	}

	// Log should NOT be poisoned; next write should work
	l.w = realWriter

	if err := l.Write(Record{RequestID: "r3"}); err != nil {
		t.Fatal(err)
	}

	if closeErr := l.Close(); closeErr != nil {
		t.Fatalf("Close error: %v", closeErr)
	}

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
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			t.Fatalf("json unmarshal error: %v", err)
		}
		recs = append(recs, r)
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}

	if len(recs) != 2 {
		t.Fatalf("expected 2 records, got %d", len(recs))
	}
	if recs[0].RequestID != "r1" || recs[1].RequestID != "r3" {
		t.Fatalf("expected [r1, r3], got %v", []string{recs[0].RequestID, recs[1].RequestID})
	}
}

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
		failWith:    errInjectedWrite,
		truncateErr: errInjectedTruncate,
	}

	// This should fail, truncate should fail, and poison the log
	firstErr := l.Write(Record{RequestID: "r1"})
	if firstErr == nil {
		t.Fatal("expected write to fail")
	}

	// Poisoned second Write must return the exact sticky error and leave the file untouched.
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	failw := l.w.(*failingWriter)
	callsBefore := failw.callCount

	stickyErr := l.Write(Record{RequestID: "r2"})
	if stickyErr == nil {
		t.Fatalf("expected poisoned log to error")
	}
	if stickyErr != firstErr {
		t.Errorf("second Write must return the sticky error from the first failure:\n first:  %v\n second: %v", firstErr, stickyErr)
	}
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Errorf("poisoned Write modified the file: before %q, after %q", before, after)
	}

	// Verify the error wraps both injected errors
	if !errors.Is(firstErr, errInjectedWrite) {
		t.Errorf("first error should be errInjectedWrite: %v", firstErr)
	}
	if !errors.Is(firstErr, errInjectedTruncate) {
		t.Errorf("first error should be errInjectedTruncate: %v", firstErr)
	}

	// The seam must not be called again by the poisoned Write
	if failw.callCount != callsBefore {
		t.Fatalf("poisoned Write reached the writer: calls before=%d, after=%d", callsBefore, failw.callCount)
	}
	if closeErr := l.Close(); closeErr != nil {
		t.Fatalf("Close error: %v", closeErr)
	}
}

// TestShortWriteNilErrorWithTruncateSuccess covers n < len with a nil error when truncate succeeds.
func TestShortWriteNilErrorWithTruncateSuccess(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "short_write_ok.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := l.Write(Record{RequestID: "r1"}); err != nil {
		t.Fatal(err)
	}
	before, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}

	realWriter := l.w
	l.w = &failingWriter{w: realWriter, shortWrite: true}

	err = l.Write(Record{RequestID: "r2"})
	if err == nil {
		t.Fatal("expected error from short write")
	}
	if !errors.Is(err, io.ErrShortWrite) {
		t.Fatalf("error should wrap io.ErrShortWrite, got: %v", err)
	}
	if strings.Contains(err.Error(), "%!") {
		t.Errorf("error message contains fmt placeholder (nil wrap): %v", err)
	}

	// The partial bytes written by the short write must be truncated away.
	after, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatalf("file not truncated back: before %q, after %q", before, after)
	}

	// Log is not poisoned: next write works.
	l.w = realWriter
	if err := l.Write(Record{RequestID: "r3"}); err != nil {
		t.Fatalf("write after recovered short write: %v", err)
	}
	if err := l.Close(); err != nil {
		t.Fatal(err)
	}
}

// TestShortWriteNilErrorWithTruncateFailure tests short write without error on truncate failure.
func TestShortWriteNilErrorWithTruncateFailure(t *testing.T) {
	p := filepath.Join(t.TempDir(), "sub", "short_write_fail.jsonl")
	l, err := Open(p)
	if err != nil {
		t.Fatal(err)
	}

	realWriter := l.w

	// Inject a short write (n < len, err == nil) with truncate failure
	l.w = &failingWriter{
		w:           realWriter,
		shortWrite:  true, // Return n < len with err == nil
		truncateErr: errInjectedTruncate,
	}

	stickyErr := l.Write(Record{RequestID: "r1"})
	if stickyErr == nil {
		t.Fatal("expected error from short write + truncate failure")
	}

	// Should wrap io.ErrShortWrite
	if !errors.Is(stickyErr, io.ErrShortWrite) {
		t.Errorf("error should wrap io.ErrShortWrite: %v", stickyErr)
	}

	// Should not contain %! placeholder from nil fmt.Errorf wrap
	if strings.Contains(stickyErr.Error(), "%!") {
		t.Errorf("error message contains fmt placeholder (nil wrap): %v", stickyErr)
	}

	if closeErr := l.Close(); closeErr != nil {
		t.Fatalf("Close error: %v", closeErr)
	}
}

// recordingWriter records Write calls and detects concurrent entry. It never panics: payload
// violations are collected and asserted by the test after all goroutines finished.
type recordingWriter struct {
	w             writer
	callCount     atomic.Int64
	inFlight      atomic.Int64
	maxConcurrent atomic.Int64

	mu         sync.Mutex
	violations []string
}

func (r *recordingWriter) violate(format string, args ...any) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.violations = append(r.violations, fmt.Sprintf(format, args...))
}

func (r *recordingWriter) Write(b []byte) (int, error) {
	current := r.inFlight.Add(1)
	defer r.inFlight.Add(-1)

	for {
		prev := r.maxConcurrent.Load()
		if current <= prev || r.maxConcurrent.CompareAndSwap(prev, current) {
			break
		}
	}

	r.callCount.Add(1)

	// Each Write call's payload must end with exactly one '\n' and contain no other '\n'.
	if len(b) == 0 || b[len(b)-1] != '\n' {
		r.violate("payload does not end with newline: %q", b)
	} else if bytes.Count(b[:len(b)-1], []byte{'\n'}) > 0 {
		r.violate("payload contains inner newline: %q", b)
	}

	// Give other goroutines a chance to enter if the log failed to serialize writes.
	runtime.Gosched()

	return r.w.Write(b)
}

func (r *recordingWriter) Stat() (os.FileInfo, error) {
	return r.w.Stat()
}

func (r *recordingWriter) Truncate(size int64) error {
	return r.w.Truncate(size)
}

func (r *recordingWriter) Close() error {
	return r.w.Close()
}

func (r *recordingWriter) Chmod(mode os.FileMode) error {
	return r.w.Chmod(mode)
}

// failingWriter injects write failures for testing
type failingWriter struct {
	w           writer
	failAfter   int
	failWith    error
	truncateErr error
	shortWrite  bool // Return short write with nil error
	written     int
	callCount   int
}

func (f *failingWriter) Write(b []byte) (int, error) {
	f.callCount++

	if f.shortWrite {
		// Really write all but the last byte, then report the short count with a nil error.
		return f.w.Write(b[:len(b)-1])
	}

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
