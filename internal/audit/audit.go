// Package audit provides an append-only JSON Lines audit log for recording all gatekeeper decisions and outcomes.
// Records should not contain session tokens or approval URLs; callers control what they put in Record.Facts.
// Write does not fsync, so durability depends on the OS and filesystem.
package audit

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"sync"
	"syscall"
	"time"
)

type Record struct {
	Time         time.Time         `json:"time"`
	RequestID    string            `json:"request_id,omitempty"`
	Phase        string            `json:"phase,omitempty"`
	SessionID    string            `json:"session_id,omitempty"`
	SessionLabel string            `json:"session_label,omitempty"`
	Sandboxed    *bool             `json:"sandboxed,omitempty"`
	Tool         string            `json:"tool,omitempty"`
	Facts        map[string]string `json:"facts,omitempty"`
	Tier         string            `json:"tier,omitempty"`
	Rule         string            `json:"rule,omitempty"`
	PolicyFacts  map[string]string `json:"policy_facts,omitempty"`
	// PolicyUnknown names the facts the policy needed but could not gather.
	PolicyUnknown []string `json:"policy_unknown,omitempty"`
	Decision      string   `json:"decision,omitempty"`
	Channel       string   `json:"channel,omitempty"`
	ApprovalID    string   `json:"approval_id,omitempty"`
	ExitCode      *int     `json:"exit_code,omitempty"`
	DurationMS    *int64   `json:"duration_ms,omitempty"`
	Error         string   `json:"error,omitempty"`
}

// writer is a seam for file operations, allowing tests to inject write failures.
type writer interface {
	Write(b []byte) (int, error)
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
	Close() error
	Chmod(mode os.FileMode) error
}

// mkdir is a seam so tests can simulate a concurrent directory creation.
var mkdir = os.Mkdir

type Log struct {
	mu      sync.Mutex
	w       writer
	poisErr error
}

func Open(path string) (*Log, error) {
	dirPath := filepath.Dir(path)

	// Use Lstat to walk upward and find which ancestors don't exist yet.
	// This allows us to chmod only the newly created directories, never touching pre-existing ones.
	// TOCTOU note: A race between this Lstat walk and mkdir is accepted; the log directory is operator-owned.
	var toCreate []string // Directories we will create (bottom-up from dirPath)
	current := dirPath
	for {
		if _, err := os.Lstat(current); err == nil {
			// This directory exists; stop here (don't traverse further)
			break
		} else if errors.Is(err, os.ErrNotExist) {
			// Doesn't exist; add to list of dirs to create
			toCreate = append(toCreate, current)
		} else {
			// Some other Lstat error (permission, etc.); report it
			return nil, fmt.Errorf("audit: lstat %q: %w", current, err)
		}
		parent := filepath.Dir(current)
		if parent == current {
			// Reached root
			break
		}
		current = parent
	}

	// Check if the final directory existed
	finalDirExisted := len(toCreate) == 0 || toCreate[0] != dirPath

	if !finalDirExisted {
		// We need to create the final directory.
		// Create directories top-down (reverse toCreate order) with explicit chmod.
		// This works correctly under restrictive umasks (e.g., 0o277).
		for _, dir := range slices.Backward(toCreate) {
			if err := mkdir(dir, 0o700); err != nil {
				if errors.Is(err, os.ErrExist) {
					// Someone else created it concurrently; never chmod a directory we did not create.
					return nil, fmt.Errorf("audit directory %q was created concurrently: %w", dir, err)
				}
				return nil, fmt.Errorf("mkdir audit directory %q: %w", dir, err)
			}
			// Mkdir succeeded; explicitly chmod to be umask-independent
			if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // directory needs the search bit, 0700 is owner-only
				return nil, fmt.Errorf("chmod audit directory %q: %w", dir, err)
			}
		}
	} else {
		// Final directory existed; validate its permissions
		st, err := os.Stat(dirPath)
		if err != nil {
			return nil, err
		}
		if st.Mode().Perm()&0o077 != 0 {
			return nil, fmt.Errorf("audit log directory %q is accessible by group or others", dirPath)
		}
	}

	// Open with O_NOFOLLOW to reject symlinks
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}

	// Always chmod to 0o600 to ensure even pre-existing files have correct mode
	if err := f.Chmod(0o600); err != nil {
		return nil, errors.Join(fmt.Errorf("chmod audit log %q: %w", path, err), f.Close())
	}

	return &Log{w: f}, nil
}

func (l *Log) Write(r Record) error {
	// Normalize time to UTC
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	} else {
		r.Time = r.Time.UTC()
	}

	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	line = append(line, '\n')

	l.mu.Lock()
	defer l.mu.Unlock()

	// Check if poisoned (after lock acquisition to avoid race)
	if l.poisErr != nil {
		return l.poisErr
	}

	// Get file size before write
	st, err := l.w.Stat()
	if err != nil {
		l.poisErr = fmt.Errorf("audit: stat before write: %w", err)
		return l.poisErr
	}
	sizeBefore := st.Size()

	// Write the line
	n, err := l.w.Write(line)
	if err != nil || n != len(line) {
		// Write failed or partial. Build the underlying write error.
		writeErr := err
		if writeErr == nil && n != len(line) {
			// Short write with no error; use io.ErrShortWrite
			writeErr = io.ErrShortWrite
		}

		// Try to truncate back to pre-write state.
		// (Single-writer assumption: only one Write holds the lock at a time.)
		truncErr := l.w.Truncate(sizeBefore)
		if truncErr != nil {
			// Truncate failed; poison the log
			l.poisErr = fmt.Errorf("audit: write failed and truncate failed: write=%w, truncate=%w", writeErr, truncErr)
			return l.poisErr
		}
		// Truncate succeeded, return the original write error
		return fmt.Errorf("audit: write failed: %w", writeErr)
	}

	return nil
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Close()
}
