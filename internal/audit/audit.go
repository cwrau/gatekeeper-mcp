// Package audit provides an append-only JSON Lines audit log for recording all gatekeeper decisions and outcomes.
// Records should not contain session tokens or approval URLs; callers control what they put in Record.Facts.
// Write does not fsync, so durability depends on the OS and filesystem.
package audit

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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
	Tool         string            `json:"tool,omitempty"`
	Facts        map[string]string `json:"facts,omitempty"`
	Tier         string            `json:"tier,omitempty"`
	Decision     string            `json:"decision,omitempty"`
	Channel      string            `json:"channel,omitempty"`
	ApprovalID   string            `json:"approval_id,omitempty"`
	ExitCode     *int              `json:"exit_code,omitempty"`
	DurationMS   *int64            `json:"duration_ms,omitempty"`
	Error        string            `json:"error,omitempty"`
}

// writer is a seam for file operations, allowing tests to inject write failures.
type writer interface {
	Write(b []byte) (int, error)
	Stat() (os.FileInfo, error)
	Truncate(size int64) error
	Close() error
	Chmod(mode os.FileMode) error
}

type Log struct {
	mu      sync.Mutex
	w       writer
	poisErr error
}

func Open(path string) (*Log, error) {
	dirPath := filepath.Dir(path)

	// Check if the final directory already exists
	st, _ := os.Stat(dirPath)
	finalDirExisted := st != nil

	// Create all parent directories
	if err := os.MkdirAll(dirPath, 0o700); err != nil {
		return nil, err
	}

	// If final directory existed, verify it's not group/world accessible
	if finalDirExisted {
		st, err := os.Stat(dirPath)
		if err != nil {
			return nil, err
		}
		if st.Mode().Perm() != 0o700 {
			return nil, fmt.Errorf("audit log directory %q is group/world accessible: %v", dirPath, st.Mode().Perm())
		}
	} else {
		// We created the final directory via MkdirAll.
		// Chmod it to 0o700 (umask-independent).
		// Also chmod parent directories we created to ensure they're 0o700.
		current := dirPath
		for {
			if err := os.Chmod(current, 0o700); err != nil {
				return nil, fmt.Errorf("chmod audit directory %q: %w", current, err)
			}
			parent := filepath.Dir(current)
			if parent == current {
				// Reached root
				break
			}
			// Try to chmod parent; if it fails, stop
			if err := os.Chmod(parent, 0o700); err != nil {
				// Parent might not be accessible; stop here
				break
			}
			current = parent
		}
	}

	// Open with O_NOFOLLOW to reject symlinks
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY|syscall.O_NOFOLLOW, 0o600)
	if err != nil {
		return nil, err
	}

	// Always chmod to 0o600 to ensure even pre-existing files have correct mode
	if err := f.Chmod(0o600); err != nil {
		f.Close()
		return nil, fmt.Errorf("chmod audit log %q: %w", path, err)
	}

	return &Log{w: f}, nil
}

func (l *Log) Write(r Record) error {
	// Check if poisoned
	if l.poisErr != nil {
		return l.poisErr
	}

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

	// Check again after lock (in case another goroutine poisoned it)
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
		// Write failed or partial. Try to truncate back to pre-write state.
		truncErr := l.w.Truncate(sizeBefore)
		if truncErr != nil {
			// Truncate failed; poison the log
			l.poisErr = fmt.Errorf("audit: write failed and truncate failed: write=%w, truncate=%w", err, truncErr)
			return l.poisErr
		}
		// Truncate succeeded, return the original write error
		return fmt.Errorf("audit: write failed: %w", err)
	}

	return nil
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Close()
}
