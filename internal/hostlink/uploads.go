package hostlink

import (
	"cmp"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/remote"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
)

const maxRepoURLBytes = 4096

type upload struct {
	id, host, repoID, repoURL, dir string
	created                        time.Time

	mu      sync.Mutex
	sizes   map[int]int64
	charged map[int]int64
	busy    bool
	gone    bool
}

type doneUpload struct {
	host, repoID, repoURL string
	bundleSHA             string
	at                    time.Time
}

func (s *Server) repoFor(host, repoID, repoURL string) (*scratch.Repo, error) {
	return s.o.Scratch.Repo(host, repoID, repoURL)
}

func validRepoURL(u string) bool {
	return len(u) <= maxRepoURLBytes && utf8.ValidString(u) && !strings.ContainsFunc(u, unicode.IsControl)
}

func repoURLProblem(u string) string {
	if !validRepoURL(u) {
		return "invalid repo_url"
	}
	if err := remote.CheckRepoURL(u); err != nil {
		return err.Error()
	}
	return ""
}

func repoURLParam(r *http.Request) (string, string) {
	u := r.URL.Query().Get("repo_url")
	return u, repoURLProblem(u)
}

func (s *Server) repoUnavailable(w http.ResponseWriter, host string, err error) {
	if errors.Is(err, scratch.ErrQuotaExceeded) {
		writeError(w, http.StatusInsufficientStorage, msgQuota)
		return
	}
	if errors.Is(err, scratch.ErrNoIdentity) {
		writeError(w, http.StatusUnprocessableEntity, scratch.ErrNoIdentity.Error())
		return
	}
	if errors.Is(err, scratch.ErrTooManyRepos) {
		writeError(w, http.StatusTooManyRequests, "too many repositories for this host: ask the operator to raise max_repos or clean up")
		return
	}
	slog.Warn("hostlink repository unavailable", "host", host, "error", err)
	writeError(w, http.StatusUnprocessableEntity, "repository not available")
}

func (s *Server) takeUpload(host string, args hostproto.CommitArgs) (doneUpload, int, string) {
	return s.takeUploadFor(host, args.UploadID, args.RepoID, args.RepoURL)
}

func (s *Server) takeUploadFor(host, uploadID, repoID, repoURL string) (doneUpload, int, string) {
	if uploadID == "" {
		return doneUpload{}, http.StatusBadRequest, "upload_id is required: upload the objects first"
	}
	if !hostproto.ValidUploadID(uploadID) {
		return doneUpload{}, http.StatusBadRequest, "invalid upload_id"
	}
	s.umu.Lock()
	defer s.umu.Unlock()
	d, ok := s.done[uploadID]
	if !ok || d.host != host {
		return doneUpload{}, http.StatusUnprocessableEntity, "unknown upload: upload the objects again"
	}
	if d.repoID != repoID {
		return doneUpload{}, http.StatusUnprocessableEntity, "repo_id differs from the one the upload was created with"
	}
	if d.repoURL != repoURL {
		return doneUpload{}, http.StatusUnprocessableEntity, "repo_url differs from the one the upload was created with"
	}
	delete(s.done, uploadID)
	return d, 0, ""
}

func (s *Server) restoreUpload(id string, d doneUpload) {
	s.umu.Lock()
	defer s.umu.Unlock()
	s.done[id] = d
}

func (s *Server) have(w http.ResponseWriter, r *http.Request, host string, _ []byte) {
	repoID := r.PathValue("repo_id")
	repoURL, problem := repoURLParam(r)
	if !hostproto.ValidRepoID(repoID) || problem != "" {
		writeError(w, http.StatusBadRequest, cmp.Or(problem, "invalid repository"))
		return
	}
	repo, err := s.repoFor(host, repoID, repoURL)
	if err != nil {
		s.repoUnavailable(w, host, err)
		return
	}
	tips, err := repo.Have(r.Context())
	if err != nil {
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	if tips == nil {
		tips = []string{}
	}
	writeJSON(w, http.StatusOK, hostproto.HaveResponse{Tips: tips})
}

func (s *Server) createUpload(w http.ResponseWriter, r *http.Request, host string, _ []byte) {
	repoID := r.PathValue("repo_id")
	repoURL, problem := repoURLParam(r)
	if !hostproto.ValidRepoID(repoID) || problem != "" {
		writeError(w, http.StatusBadRequest, cmp.Or(problem, "invalid repository"))
		return
	}
	if !s.rates.allow("upload", host, s.ratesFor(host).UploadsPerMinute, uploadBurst) {
		writeError(w, http.StatusTooManyRequests, msgHostRate)
		return
	}
	if _, err := s.repoFor(host, repoID, repoURL); err != nil {
		s.repoUnavailable(w, host, err)
		return
	}
	s.umu.Lock()
	n := 0
	for _, u := range s.uploads {
		if u.host == host {
			n++
		}
	}
	if n >= s.o.MaxUploadsPerHost {
		s.umu.Unlock()
		writeError(w, http.StatusTooManyRequests, "too many uploads open")
		return
	}
	id := randomID()
	hostDir := filepath.Join(s.o.UploadDir, host)
	dir := filepath.Join(hostDir, id)
	if err := os.MkdirAll(hostDir, 0o700); err == nil {
		err = os.Mkdir(dir, 0o700)
		if err == nil {
			err = os.Chmod(dir, 0o700) //nolint:gosec // directory: owner-only rwx, the search bit is required
		}
		if err != nil {
			_ = os.RemoveAll(dir)
		}
		if err == nil {
			s.uploads[id] = &upload{id: id, host: host, repoID: repoID, repoURL: repoURL, dir: dir,
				created: s.o.Now(), sizes: map[int]int64{}, charged: map[int]int64{}}
			s.umu.Unlock()
			writeJSON(w, http.StatusCreated, hostproto.UploadCreateResponse{UploadID: id})
			return
		}
	}
	s.umu.Unlock()
	writeError(w, http.StatusInternalServerError, msgStoreUpload)
}

func (s *Server) ownUpload(host, id string) (*upload, bool) {
	if !hostproto.ValidUploadID(id) {
		return nil, false
	}
	s.umu.Lock()
	defer s.umu.Unlock()
	u, ok := s.uploads[id]
	if !ok || u.host != host || s.o.Now().Sub(u.created) > s.o.UploadTTL {
		return nil, false
	}
	return u, true
}

func (s *Server) dropUpload(u *upload) {
	s.umu.Lock()
	delete(s.uploads, u.id)
	s.umu.Unlock()
	u.gone = true
	_ = os.RemoveAll(u.dir)
}

func (s *Server) maxChunks(host string) int {
	limit := s.hostLimits(host).MaxUploadBytes
	return int((limit + s.o.ChunkSize - 1) / s.o.ChunkSize)
}

func parseIndex(raw string) (int, bool) {
	if raw == "" || len(raw) > 6 {
		return 0, false
	}
	for i := range len(raw) {
		if raw[i] < '0' || raw[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(raw)
	return n, err == nil
}

func (s *Server) putChunk(w http.ResponseWriter, r *http.Request, host string, body []byte) {
	id := r.PathValue("upload_id")
	n, nok := parseIndex(r.PathValue("n"))
	if !hostproto.ValidUploadID(id) || !nok {
		writeError(w, http.StatusBadRequest, "invalid upload or chunk number")
		return
	}
	u, ok := s.ownUpload(host, id)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown upload")
		return
	}
	if n >= s.maxChunks(host) {
		writeError(w, http.StatusRequestEntityTooLarge, "chunk number beyond the upload limit")
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.gone {
		writeError(w, http.StatusNotFound, "unknown upload")
		return
	}
	if u.busy {
		writeError(w, http.StatusConflict, "upload is being committed")
		return
	}
	var total int64
	for i, sz := range u.sizes {
		if i != n {
			total += sz
		}
	}
	if total+int64(len(body)) > s.hostLimits(host).MaxUploadBytes {
		writeError(w, http.StatusRequestEntityTooLarge, "upload exceeds the size limit")
		return
	}
	if extra := int64(len(body)) - u.charged[n]; extra > 0 {
		if err := s.o.Scratch.ChargeUpload(host, extra, s.ratesFor(host).DailyUploadBytes); err != nil {
			if errors.Is(err, scratch.ErrDailyLimit) {
				writeError(w, http.StatusTooManyRequests, msgDailyUpload)
				return
			}
			slog.Warn("hostlink upload counter failed", "host", host, "error", err)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		u.charged[n] += extra
	}
	tmp := filepath.Join(u.dir, ".tmp-"+strconv.Itoa(n))
	if err := os.WriteFile(tmp, body, 0o600); err != nil { //nolint:gosec // u.dir is server-created and n is a parseIndex-validated decimal integer
		_ = os.Remove(tmp) //nolint:gosec // u.dir is server-created and n is a parseIndex-validated decimal integer
		writeError(w, http.StatusInternalServerError, msgStoreUpload)
		return
	}
	if err := os.Rename(tmp, filepath.Join(u.dir, strconv.Itoa(n))); err != nil { //nolint:gosec // u.dir is server-created and n is a parseIndex-validated decimal integer
		_ = os.Remove(tmp) //nolint:gosec // u.dir is server-created and n is a parseIndex-validated decimal integer
		writeError(w, http.StatusInternalServerError, "internal error")
		return
	}
	u.sizes[n] = int64(len(body))
	w.WriteHeader(http.StatusNoContent)
}

func (s *Server) commitUpload(w http.ResponseWriter, r *http.Request, host string, body []byte) {
	id := r.PathValue("upload_id")
	if !hostproto.ValidUploadID(id) {
		writeError(w, http.StatusBadRequest, "invalid upload")
		return
	}
	var req hostproto.UploadCommit
	if err := decodeJSON(body, &req); err != nil || req.Chunks < 1 || req.Chunks > s.maxChunks(host) || !validSHA256(req.SHA256) {
		writeError(w, http.StatusBadRequest, "invalid commit request")
		return
	}
	u, ok := s.ownUpload(host, id)
	if !ok {
		writeError(w, http.StatusNotFound, "unknown upload")
		return
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if u.gone {
		writeError(w, http.StatusNotFound, "unknown upload")
		return
	}
	if u.busy {
		writeError(w, http.StatusConflict, "upload is being committed")
		return
	}
	u.busy = true
	defer s.dropUpload(u)

	status, msg := s.assembleAndImport(r.Context(), host, u, req)
	if status != 0 {
		writeError(w, status, msg)
		return
	}
	s.umu.Lock()
	s.done[u.id] = doneUpload{host: host, repoID: u.repoID, repoURL: u.repoURL, bundleSHA: req.SHA256, at: s.o.Now()}
	s.umu.Unlock()
	w.WriteHeader(http.StatusNoContent)
}

func validSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

func (s *Server) assembleAndImport(ctx context.Context, host string, u *upload, req hostproto.UploadCommit) (int, string) {
	for i := range u.sizes {
		if i >= req.Chunks {
			return http.StatusBadRequest, "chunks beyond the announced count were uploaded"
		}
	}
	var total int64
	for i := range req.Chunks {
		sz, ok := u.sizes[i]
		if !ok {
			return http.StatusBadRequest, "a chunk is missing"
		}
		total += sz
	}
	if total > s.hostLimits(host).MaxUploadBytes {
		return http.StatusRequestEntityTooLarge, "upload exceeds the size limit"
	}
	bundle := filepath.Join(u.dir, "bundle")
	f, err := os.OpenFile(bundle, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return http.StatusInternalServerError, msgStoreUpload
	}
	h := sha256.New()
	copyErr := func() error {
		defer f.Close()
		w := io.MultiWriter(f, h)
		for i := range req.Chunks {
			c, err := os.Open(filepath.Join(u.dir, strconv.Itoa(i)))
			if err != nil {
				return err
			}
			_, err = io.Copy(w, c)
			_ = c.Close()
			if err != nil {
				return err
			}
		}
		return f.Sync()
	}()
	if copyErr != nil {
		slog.Warn("hostlink upload assembly failed", "host", host, "error", copyErr)
		return http.StatusInternalServerError, msgStoreUpload
	}
	if hex.EncodeToString(h.Sum(nil)) != req.SHA256 {
		return http.StatusUnprocessableEntity, "sha256 does not match the uploaded data"
	}
	repo, err := s.repoFor(host, u.repoID, u.repoURL)
	if err != nil {
		slog.Warn("hostlink repository unavailable", "host", host, "error", err)
		switch {
		case errors.Is(err, scratch.ErrQuotaExceeded):
			return http.StatusInsufficientStorage, msgQuota
		case errors.Is(err, scratch.ErrNoIdentity):
			return http.StatusUnprocessableEntity, scratch.ErrNoIdentity.Error()
		}
		return http.StatusUnprocessableEntity, "repository not available"
	}
	if err := repo.Import(ctx, bundle); err != nil {
		slog.Warn("hostlink bundle rejected", "host", host, "error", err)
		if errors.Is(err, scratch.ErrQuotaExceeded) {
			return http.StatusInsufficientStorage, msgQuota
		}
		if errors.Is(err, scratch.ErrTooLarge) {
			return http.StatusRequestEntityTooLarge, "upload exceeds the size limit"
		}
		return http.StatusUnprocessableEntity, "bundle rejected"
	}
	return 0, ""
}

func (s *Server) sweepUploads() {
	now := s.o.Now()
	s.umu.Lock()
	for id, d := range s.done {
		if now.Sub(d.at) > s.o.UploadTTL {
			delete(s.done, id)
		}
	}
	var stale []*upload
	for _, u := range s.uploads {
		h, ok := s.o.Store.Host(u.host)
		if now.Sub(u.created) > s.o.UploadTTL || !ok || !h.Enabled {
			stale = append(stale, u)
		}
	}
	s.umu.Unlock()
	for _, u := range stale {
		if !u.mu.TryLock() {
			continue
		}
		if !u.busy {
			s.dropUpload(u)
		}
		u.mu.Unlock()
	}
}

func prepareUploadDir(dir string) error {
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
		ups, err := os.ReadDir(hostDir)
		if err != nil {
			return err
		}
		for _, u := range ups {
			if u.IsDir() && hostproto.ValidUploadID(u.Name()) {
				if err := os.RemoveAll(filepath.Join(hostDir, u.Name())); err != nil {
					return err
				}
			}
		}
		_ = os.Remove(hostDir)
	}
	return nil
}
