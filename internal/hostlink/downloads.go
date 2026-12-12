package hostlink

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

const (
	msgUnknownDownload = "unknown download"
	msgTooManyDownload = "too many downloads are waiting to be fetched"
	msgDownloadFull    = "download storage of this host is full"
	msgDownloadFailed  = "could not store the fetch result"
)

type download struct {
	id, host, session, path string
	size                    int64
	chunks                  int
	created                 time.Time
	served                  map[int]bool
	delivered               time.Time
}

func (s *Server) hostDownloadDir(host string) string { return filepath.Join(s.o.DownloadDir, host) }

func (s *Server) reserveDownload(host string) (string, string, error) {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	n := s.dlPending[host]
	var used int64
	for _, d := range s.downloads {
		if d.host == host {
			if d.delivered.IsZero() {
				n++
			}
			used += d.size
		}
	}
	if n >= s.o.MaxDownloadsPerHost {
		return "", "", errors.New(msgTooManyDownload)
	}
	if used >= s.o.MaxDownloadBytesPerHost {
		return "", "", errors.New(msgDownloadFull)
	}
	dir := s.hostDownloadDir(host)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		slog.Warn("hostlink download dir unavailable", "host", host, "error", err)
		return "", "", errors.New(msgDownloadFailed)
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // directory: owner-only rwx, the search bit is required
		slog.Warn("hostlink download dir unavailable", "host", host, "error", err)
		return "", "", errors.New(msgDownloadFailed)
	}
	s.dlPending[host]++
	id := randomID()
	return id, filepath.Join(dir, id), nil
}

func (s *Server) releaseDownload(host, path string) {
	if path != "" {
		_ = os.Remove(path)
	}
	s.dmu.Lock()
	defer s.dmu.Unlock()
	if s.dlPending[host]--; s.dlPending[host] <= 0 {
		delete(s.dlPending, host)
	}
}

func (s *Server) fetchDownload(ctx context.Context, host string, sess session.Session, args hostproto.FetchArgs) (*hostproto.CallOutput, error) {
	id, path, err := s.reserveDownload(host)
	if err != nil {
		return nil, err
	}
	registered := false
	defer func() {
		if !registered {
			s.releaseDownload(host, path)
			return
		}
		s.dmu.Lock()
		if s.dlPending[host]--; s.dlPending[host] <= 0 {
			delete(s.dlPending, host)
		}
		s.dmu.Unlock()
	}()
	res, err := s.o.Git.RemoteFetch(tools.WithDownloadTarget(ctx, tools.DownloadTarget{Path: path, MaxBytes: s.hostLimits(host).MaxUploadBytes}), sess, args)
	if err != nil {
		return nil, err
	}
	if res.Empty {
		return &hostproto.CallOutput{Stdout: res.Stdout, Branches: res.Branches}, nil
	}
	if ctx.Err() != nil {
		return nil, ctx.Err()
	}
	d, sum, err := s.checkFetched(host, sess, id, path, res)
	if err != nil {
		slog.Warn("hostlink fetch result refused", "host", host, "error", err)
		return nil, errors.New(msgDownloadFailed)
	}
	s.dmu.Lock()
	var used int64
	for _, o := range s.downloads {
		if o.host == host {
			used += o.size
		}
	}
	if used+d.size > s.o.MaxDownloadBytesPerHost {
		s.dmu.Unlock()
		return nil, errors.New(msgDownloadFull)
	}
	s.downloads[id] = d
	s.dmu.Unlock()
	registered = true
	return &hostproto.CallOutput{Stdout: res.Stdout, Branches: res.Branches, Download: &hostproto.DownloadInfo{ID: id, Size: d.size, Chunks: d.chunks, SHA256: sum}}, nil
}

func (s *Server) checkFetched(host string, sess session.Session, id, path string, res tools.FetchResult) (*download, string, error) {
	if res.Path != path {
		return nil, "", errors.New("fetch result is not at the reserved path")
	}
	fi, err := os.Lstat(path)
	if err != nil {
		return nil, "", err
	}
	limit := s.hostLimits(host).MaxUploadBytes
	if !fi.Mode().IsRegular() || fi.Size() <= 0 || fi.Size() > limit || fi.Size() != res.Size {
		return nil, "", fmt.Errorf("fetch result has an unexpected shape (mode %v, size %d, announced %d, limit %d)", fi.Mode(), fi.Size(), res.Size, limit)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.LimitReader(f, limit+1)); err != nil {
		return nil, "", err
	}
	sum := hex.EncodeToString(h.Sum(nil))
	if sum != res.SHA256 {
		return nil, "", errors.New("fetch result hash differs from the announced one")
	}
	chunks := int((fi.Size() + s.o.ChunkSize - 1) / s.o.ChunkSize)
	return &download{id: id, host: host, session: sess.ID, path: path, size: fi.Size(), chunks: chunks, created: s.o.Now(), served: map[int]bool{}}, sum, nil
}

func (s *Server) ownDownload(host, id string) (*download, bool) {
	if !hostproto.ValidDownloadID(id) {
		return nil, false
	}
	s.dmu.Lock()
	defer s.dmu.Unlock()
	d, ok := s.downloads[id]
	if !ok || d.host != host || s.o.Now().Sub(d.created) > s.o.DownloadTTL {
		return nil, false
	}
	return d, true
}

func (s *Server) getDownloadChunk(w http.ResponseWriter, r *http.Request, host string, _ []byte) {
	n, nok := parseIndex(r.PathValue("n"))
	d, ok := s.ownDownload(host, r.PathValue("download_id"))
	if !ok || !nok || n >= d.chunks {
		writeError(w, http.StatusNotFound, msgUnknownDownload)
		return
	}
	rw, ok := w.(*respWriter)
	if !ok {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	off := int64(n) * s.o.ChunkSize
	size := min(s.o.ChunkSize, d.size-off)
	if !s.acquireBig(host) {
		writeError(w, http.StatusTooManyRequests, "too many large requests in flight")
		return
	}
	defer s.releaseBig(host)
	if err := s.o.Scratch.ChargeDownload(host, size, s.ratesFor(host).DailyDownloadBytes); err != nil {
		if errors.Is(err, scratch.ErrDailyDownloadLimit) {
			writeError(w, http.StatusTooManyRequests, msgDailyDown)
			return
		}
		slog.Warn("hostlink download counter failed", "host", host, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	f, err := os.Open(d.path)
	if err != nil {
		writeError(w, http.StatusNotFound, msgUnknownDownload)
		return
	}
	defer f.Close()
	h := sha256.New()
	if _, err := io.Copy(h, io.NewSectionReader(f, off, size)); err != nil {
		slog.Warn("hostlink download unreadable", "host", host, "error", err)
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if err := rw.stream(http.StatusOK, "application/octet-stream", size, hex.EncodeToString(h.Sum(nil)), io.NewSectionReader(f, off, size)); err != nil {
		slog.Debug("hostlink download chunk interrupted", "host", host, "error", err)
		return
	}
	s.markServed(d, n)
}

func (s *Server) markServed(d *download, n int) {
	s.dmu.Lock()
	defer s.dmu.Unlock()
	d.served[n] = true
	if len(d.served) == d.chunks && d.delivered.IsZero() {
		d.delivered = s.o.Now()
	}
}

func (s *Server) deleteDownload(w http.ResponseWriter, r *http.Request, host string, _ []byte) {
	id := r.PathValue("download_id")
	if !hostproto.ValidDownloadID(id) {
		writeError(w, http.StatusNotFound, msgUnknownDownload)
		return
	}
	var gone *download
	s.dmu.Lock()
	if d, ok := s.downloads[id]; ok && d.host == host {
		gone = d
		delete(s.downloads, id)
	}
	s.dmu.Unlock()
	if gone == nil {
		writeError(w, http.StatusNotFound, msgUnknownDownload)
		return
	}
	s.dropDownloadFiles([]*download{gone})
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) dropDownloadFiles(ds []*download) {
	for _, d := range ds {
		_ = os.Remove(d.path)
	}
}

func (s *Server) sweepDownloads() {
	now := s.o.Now()
	var stale []*download
	s.dmu.Lock()
	for id, d := range s.downloads {
		h, ok := s.o.Store.Host(d.host)
		expired := now.Sub(d.created) > s.o.DownloadTTL
		graceOver := !d.delivered.IsZero() && now.Sub(d.delivered) > s.o.DeliveredGrace
		if expired || graceOver || !ok || !h.Enabled {
			stale = append(stale, d)
			delete(s.downloads, id)
		}
	}
	s.dmu.Unlock()
	s.dropDownloadFiles(stale)
}

func (s *Server) removeSessionDownloads(sessionID string) {
	var gone []*download
	s.dmu.Lock()
	for id, d := range s.downloads {
		if d.session == sessionID {
			gone = append(gone, d)
			delete(s.downloads, id)
		}
	}
	s.dmu.Unlock()
	s.dropDownloadFiles(gone)
}

func prepareDownloadDir(dir string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(dir, 0o700); err != nil { //nolint:gosec // directory: owner-only rwx, the search bit is required
		return err
	}
	hosts, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, h := range hosts {
		if !h.IsDir() || !hostproto.ValidHostName(h.Name()) {
			continue
		}
		hostDir := filepath.Join(dir, h.Name())
		files, err := os.ReadDir(hostDir)
		if err != nil {
			return err
		}
		for _, f := range files {
			if f.IsDir() {
				continue
			}
			if err := os.Remove(filepath.Join(hostDir, f.Name())); err != nil {
				return err
			}
		}
		_ = os.Remove(hostDir)
	}
	return nil
}
