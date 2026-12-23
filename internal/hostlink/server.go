package hostlink

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
	"github.com/cwrau/gatekeeper-mcp/internal/scratch"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/tools"
)

const (
	DefaultSessionTTL        = 24 * time.Hour
	DefaultMaxWait           = 45 * time.Second
	DefaultCallRetention     = 10 * time.Minute
	DefaultStoredResultBytes = 32 << 20
	DefaultUploadTTL         = 30 * time.Minute
	DefaultMaxRunning        = 8
	DefaultMaxUploads        = 8
	DefaultDownloadTTL       = 30 * time.Minute
	DefaultDeliveredGrace    = 2 * time.Minute
	DefaultMaxDownloads      = 4
	DefaultDownloadBytes     = 1 << 30
	DefaultMaxSessions       = 32
	DefaultMaxPolls          = 16
	DefaultMaxSessionCalls   = 4
	MaxSessionTTL            = 720 * time.Hour
	deadlineMargin           = 2 * time.Minute
	minCallWait              = 10 * time.Minute
	maxStoredCalls           = 64

	jsonLimit      = 64 << 10
	enrollLimit    = 4 << 10
	maxBigBodies   = 4
	maxBigPerHost  = 2
	maxEnrolls     = 16
	sweepInterval  = time.Minute
	maxLabelChars  = 128
	maxErrorBytes  = 4 << 10
	unsupportedMsg = "not supported on remote hosts yet"
)

type Store interface {
	Host(name string) (session.Host, bool)
	EnrollHost(name, token string, pub ed25519.PublicKey) error
	ServerKey() (ed25519.PrivateKey, error)
	TouchHost(name string, at time.Time)
	RegisterForHost(host, label, profile string, expiresIn time.Duration) (session.Session, string, error)
	RegisterForHostWithUpstreams(host, label, profile string, expiresIn time.Duration, names []string) (session.Session, error)
	Revoke(id string) (bool, error)
	List() []session.Session
	Get(id string) (session.Session, bool)
	Active(id string) bool
}

type Committer interface {
	RemoteCommit(ctx context.Context, sess session.Session, in hostproto.CommitArgs) (tools.CommitResult, error)
}

type GitTools interface {
	RemotePush(ctx context.Context, sess session.Session, in hostproto.PushArgs) (tools.PushResult, error)
	RemoteFetch(ctx context.Context, sess session.Session, in hostproto.FetchArgs) (tools.FetchResult, error)
}

type HostLimits struct {
	MaxUploadBytes int64
	SessionTTL     time.Duration
	MaxSessions    int
}

type Options struct {
	Store     Store
	Committer Committer
	Scratch   *scratch.Manager
	UploadDir string
	Git       GitTools
	Limits    func(host string) HostLimits
	Rates     func(host string) HostRates

	DownloadDir             string
	DownloadTTL             time.Duration
	DeliveredGrace          time.Duration
	MaxDownloadsPerHost     int
	MaxDownloadBytesPerHost int64

	Profile              func(host string) string
	ClientIPHeader       string
	SessionTTL           time.Duration
	MaxWait              time.Duration
	CallRetention        time.Duration
	MaxStoredResultBytes int64
	UploadTTL            time.Duration
	MaxRunningCalls      int
	MaxUploadsPerHost    int
	MaxPollsPerHost      int
	MaxCallsPerSession   int
	Upstreams            Upstreams
	PRs                  PRTools
	OnRevoke             func(sessionID string)
	ApprovalTimeout      func() time.Duration
	ChunkSize            int64
	Skew                 time.Duration
	Now                  func() time.Time
}

type Server struct {
	o        Options
	verifier *hostauth.Verifier
	mux      *http.ServeMux
	ipLimit  *bucketLimiter
	hostLim  *bucketLimiter
	rates    *hostRates
	bodySem  chan struct{}
	enrollSm chan struct{}

	bmu     sync.Mutex
	bigHost map[string]int

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup

	cmu         sync.Mutex
	calls       map[string]*callEntry
	finishSeq   uint64
	running     map[string]int
	sessRunning map[string]int

	umu     sync.Mutex
	uploads map[string]*upload
	done    map[string]doneUpload

	smu sync.Mutex

	dmu       sync.Mutex
	downloads map[string]*download
	dlPending map[string]int

	pmu   sync.Mutex
	polls map[string]int
}

func New(o Options) (*Server, error) {
	if o.Store == nil || o.Committer == nil || o.Scratch == nil || o.UploadDir == "" {
		return nil, errors.New("hostlink: store, committer, scratch manager and upload dir are required")
	}
	if o.Limits == nil {
		o.Limits = func(string) HostLimits { return HostLimits{MaxUploadBytes: 256 << 20} }
	}
	if o.SessionTTL <= 0 {
		o.SessionTTL = DefaultSessionTTL
	}
	if o.MaxWait <= 0 {
		o.MaxWait = DefaultMaxWait
	}
	if o.CallRetention <= 0 {
		o.CallRetention = DefaultCallRetention
	}
	if o.MaxStoredResultBytes <= 0 {
		o.MaxStoredResultBytes = DefaultStoredResultBytes
	}
	if o.UploadTTL <= 0 {
		o.UploadTTL = DefaultUploadTTL
	}
	if o.MaxRunningCalls <= 0 {
		o.MaxRunningCalls = DefaultMaxRunning
	}
	if o.MaxUploadsPerHost <= 0 {
		o.MaxUploadsPerHost = DefaultMaxUploads
	}
	if o.MaxCallsPerSession <= 0 {
		o.MaxCallsPerSession = DefaultMaxSessionCalls
	}
	if o.MaxPollsPerHost <= 0 {
		o.MaxPollsPerHost = DefaultMaxPolls
	}
	if o.ChunkSize <= 0 {
		o.ChunkSize = hostproto.ChunkSize
	}
	if o.Now == nil {
		o.Now = time.Now
	}
	if o.DownloadDir == "" {
		o.DownloadDir = filepath.Join(filepath.Dir(o.UploadDir), "downloads")
	}
	if o.DownloadTTL <= 0 {
		o.DownloadTTL = DefaultDownloadTTL
	}
	if o.DeliveredGrace <= 0 {
		o.DeliveredGrace = DefaultDeliveredGrace
	}
	if o.MaxDownloadsPerHost <= 0 {
		o.MaxDownloadsPerHost = DefaultMaxDownloads
	}
	if o.MaxDownloadBytesPerHost <= 0 {
		o.MaxDownloadBytesPerHost = DefaultDownloadBytes
	}
	if err := prepareUploadDir(o.UploadDir); err != nil {
		return nil, err
	}
	if err := prepareDownloadDir(o.DownloadDir); err != nil {
		return nil, err
	}
	s := &Server{
		o: o,
		verifier: &hostauth.Verifier{
			Skew: o.Skew, Now: o.Now, Started: o.Now(),
			Lookup: func(host string) (ed25519.PublicKey, bool, bool) {
				h, ok := o.Store.Host(host)
				if !ok {
					return nil, false, false
				}
				return h.PubKey, h.Enabled, true
			},
		},
		mux:         http.NewServeMux(),
		ipLimit:     newBucketLimiter(5, 10*time.Second, 4096, o.Now),
		hostLim:     newBucketLimiter(3, 20*time.Second, 4096, o.Now),
		rates:       newHostRates(o.Now),
		bodySem:     make(chan struct{}, maxBigBodies),
		enrollSm:    make(chan struct{}, maxEnrolls),
		bigHost:     map[string]int{},
		calls:       map[string]*callEntry{},
		running:     map[string]int{},
		sessRunning: map[string]int{},
		uploads:     map[string]*upload{},
		done:        map[string]doneUpload{},
		downloads:   map[string]*download{},
		dlPending:   map[string]int{},
		polls:       map[string]int{},
	}
	s.ctx, s.cancel = context.WithCancel(context.Background())
	s.routes()
	s.wg.Add(1)
	go s.janitor()
	return s, nil
}

func (s *Server) Handler() http.Handler { return s }

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) { s.mux.ServeHTTP(w, r) }

func (s *Server) Shutdown(ctx context.Context) error {
	s.cancel()
	done := make(chan struct{})
	go func() { s.wg.Wait(); close(done) }()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) janitor() {
	defer s.wg.Done()
	t := time.NewTicker(sweepInterval)
	defer t.Stop()
	for {
		select {
		case <-s.ctx.Done():
			return
		case <-t.C:
			s.sweep()
		}
	}
}

func (s *Server) sweep() {
	s.sweepUploads()
	s.sweepDownloads()
	s.cmu.Lock()
	s.sweepCallsLocked()
	s.cmu.Unlock()
}

type handler func(w http.ResponseWriter, r *http.Request, host string, body []byte)

type routeSpec struct {
	pattern string
	auth    bool
	limit   int64
	read    time.Duration
	write   time.Duration
	h       handler
}

func (s *Server) routes() {
	chunk := s.o.ChunkSize
	specs := []routeSpec{
		{"GET " + hostproto.PathServerKey, false, enrollLimit, 15 * time.Second, 15 * time.Second, s.serverKey},
		{"POST " + hostproto.PathEnroll, false, enrollLimit, 15 * time.Second, 15 * time.Second, s.enroll},
		{"POST " + hostproto.PathSessions, true, jsonLimit, 15 * time.Second, 15 * time.Second, s.createSession},
		{"DELETE " + hostproto.PatternSession, true, jsonLimit, 15 * time.Second, 15 * time.Second, s.deleteSession},
		{"POST " + hostproto.PathCalls, true, jsonLimit, 30 * time.Second, 30 * time.Second, s.createCall},
		{"GET " + hostproto.PatternCall, true, jsonLimit, 15 * time.Second, s.o.MaxWait + 30*time.Second, s.getCall},
		{"GET " + hostproto.PatternUpstreams, true, jsonLimit, 15 * time.Second, 30 * time.Second, s.listUpstreams},
		{"GET " + hostproto.PatternUpstreamTools, true, jsonLimit, 15 * time.Second, 60 * time.Second, s.listUpstreamTools},
		{"GET " + hostproto.PatternHave, true, jsonLimit, 15 * time.Second, 60 * time.Second, s.have},
		{"POST " + hostproto.PatternUploads, true, jsonLimit, 15 * time.Second, 60 * time.Second, s.createUpload},
		{"PUT " + hostproto.PatternChunk, true, chunk, 10 * time.Minute, 10 * time.Minute, s.putChunk},
		{"POST " + hostproto.PatternUploadCommit, true, jsonLimit, 15 * time.Second, 5 * time.Minute, s.commitUpload},
		{"GET " + hostproto.PatternDownloadChunk, true, jsonLimit, 15 * time.Second, 10 * time.Minute, s.getDownloadChunk},
		{"DELETE " + hostproto.PatternDownload, true, jsonLimit, 15 * time.Second, 15 * time.Second, s.deleteDownload},
	}
	for _, rt := range specs {
		s.mux.HandleFunc(rt.pattern, func(w http.ResponseWriter, r *http.Request) { s.serve(rt, w, r) })
	}
}

func (s *Server) serve(rt routeSpec, w http.ResponseWriter, r *http.Request) {
	rc := http.NewResponseController(w)
	now := time.Now()
	_ = rc.SetReadDeadline(now.Add(rt.read))
	_ = rc.SetWriteDeadline(now.Add(rt.write))
	if r.ContentLength > rt.limit {
		writeError(w, http.StatusRequestEntityTooLarge, "request too large")
		return
	}
	var host string
	var checked hostauth.Checked
	raw := w
	var sw *respWriter
	if rt.auth {
		var verr error
		checked, verr = s.verifier.VerifyHeaders(r)
		if verr != nil {
			s.deny(w, verr.Error())
			return
		}
		host = checked.Host
		key, kerr := s.o.Store.ServerKey()
		if kerr != nil {
			slog.Error("hostlink server key unavailable", "error", kerr)
			writeError(w, http.StatusInternalServerError, "internal error")
			return
		}
		sw = newRespWriter(w, r, key)
		defer sw.finish()
		w = sw
		if !s.rates.allow("req", host, s.ratesFor(host).RequestsPerMinute, requestBurst) {
			writeError(w, http.StatusTooManyRequests, msgHostRate)
			return
		}
		if rt.limit > maxBigBodyLimit {
			if !s.acquireBig(host) {
				writeError(w, http.StatusTooManyRequests, "too many large requests in flight")
				return
			}
			defer s.releaseBig(host)
		}
	} else {
		if !s.ipLimit.allow(s.clientIP(r)) {
			writeError(w, http.StatusTooManyRequests, "too many requests")
			return
		}
		select {
		case s.enrollSm <- struct{}{}:
			defer func() { <-s.enrollSm }()
		default:
			writeError(w, http.StatusTooManyRequests, "too many requests")
			return
		}
	}
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, rt.limit))
	if err != nil {
		if _, ok := errors.AsType[*http.MaxBytesError](err); ok {
			writeError(w, http.StatusRequestEntityTooLarge, "request too large")
			return
		}
		writeError(w, http.StatusBadRequest, "could not read the request body")
		return
	}
	if rt.auth {
		if verr := checked.VerifyBody(body); verr != nil {
			sw.discard()
			s.deny(raw, verr.Error())
			return
		}
		s.o.Store.TouchHost(host, s.o.Now())
	}
	rt.h(w, r, host, body)
}

const maxBigBodyLimit = 1 << 20

func (s *Server) acquireBig(host string) bool {
	s.bmu.Lock()
	defer s.bmu.Unlock()
	if s.bigHost[host] >= maxBigPerHost {
		return false
	}
	select {
	case s.bodySem <- struct{}{}:
		s.bigHost[host]++
		return true
	default:
		return false
	}
}

func (s *Server) releaseBig(host string) {
	s.bmu.Lock()
	defer s.bmu.Unlock()
	<-s.bodySem
	if s.bigHost[host]--; s.bigHost[host] <= 0 {
		delete(s.bigHost, host)
	}
}

func (s *Server) deny(w http.ResponseWriter, cause string) {
	slog.Debug("hostlink request refused", "cause", cause)
	writeError(w, http.StatusUnauthorized, "unauthorized")
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func decodeJSON(body []byte, v any) error {
	dec := json.NewDecoder(strings.NewReader(string(body)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return err
	}
	if dec.More() {
		return errors.New("trailing data")
	}
	return nil
}

func randomID() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func (s *Server) clientIP(r *http.Request) string {
	if h := s.o.ClientIPHeader; h != "" {
		if v := strings.TrimSpace(r.Header.Get(h)); v != "" {
			return v
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

func (s *Server) ownSession(host, id string) (session.Session, bool) {
	sess, ok := s.o.Store.Get(id)
	if !ok || sess.Host != host {
		return session.Session{}, false
	}
	return sess, true
}

func (s *Server) hostLimits(host string) HostLimits {
	l := s.o.Limits(host)
	if l.MaxUploadBytes <= 0 {
		l.MaxUploadBytes = 256 << 20
	}
	if l.MaxSessions <= 0 {
		l.MaxSessions = DefaultMaxSessions
	}
	return l
}
