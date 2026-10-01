// Package audit provides an append-only JSON Lines audit log for recording all gatekeeper decisions and outcomes.
// Records should not contain session tokens or approval URLs; callers control what they put in Record.Facts.
package audit

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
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

type Log struct {
	mu sync.Mutex
	f  *os.File
}

func Open(path string) (*Log, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &Log{f: f}, nil
}

func (l *Log) Write(r Record) error {
	if r.Time.IsZero() {
		r.Time = time.Now().UTC()
	}
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	line = append(line, '\n')
	l.mu.Lock()
	defer l.mu.Unlock()
	_, err = l.f.Write(line)
	return err
}

func (l *Log) Close() error {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.f.Close()
}
