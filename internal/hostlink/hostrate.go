package hostlink

import (
	"sync"
	"time"
)

const (
	DefaultRequestsPerMinute = 600
	DefaultSessionsPerMinute = 6
	DefaultDailySessions     = 200
	DefaultUploadsPerMinute  = 30
	DefaultCallsPerMinute    = 120
	DefaultDailyUploadBytes  = 2 << 30

	DefaultDailyDownloadBytes = 2 << 30

	requestBurst = 60
	sessionBurst = 3
	uploadBurst  = 10
	callBurst    = 30

	hostRateKeys = 4096

	msgHostRate    = "rate limit exceeded for this host"
	msgDailyUpload = "daily upload limit reached"
	msgDailyDown   = "daily download limit reached"
	msgDailySess   = "daily session limit reached"
	msgQuota       = "host storage quota exceeded"
	msgStoreUpload = "could not store the upload"
)

type HostRates struct {
	RequestsPerMinute int
	SessionsPerMinute int
	DailySessions     int
	UploadsPerMinute  int
	CallsPerMinute    int
	DailyUploadBytes  int64

	DailyDownloadBytes int64
}

func (r HostRates) withDefaults() HostRates {
	if r.RequestsPerMinute <= 0 {
		r.RequestsPerMinute = DefaultRequestsPerMinute
	}
	if r.SessionsPerMinute <= 0 {
		r.SessionsPerMinute = DefaultSessionsPerMinute
	}
	if r.DailySessions <= 0 {
		r.DailySessions = DefaultDailySessions
	}
	if r.UploadsPerMinute <= 0 {
		r.UploadsPerMinute = DefaultUploadsPerMinute
	}
	if r.CallsPerMinute <= 0 {
		r.CallsPerMinute = DefaultCallsPerMinute
	}
	if r.DailyUploadBytes <= 0 {
		r.DailyUploadBytes = DefaultDailyUploadBytes
	}
	if r.DailyDownloadBytes <= 0 {
		r.DailyDownloadBytes = DefaultDailyDownloadBytes
	}
	return r
}

type hostRates struct {
	mu  sync.Mutex
	now func() time.Time
	m   map[string]*bucket
}

func newHostRates(now func() time.Time) *hostRates {
	return &hostRates{now: now, m: map[string]*bucket{}}
}

func (h *hostRates) allow(kind, host string, perMinute, burst int) bool {
	burst = min(max(burst, perMinute/10), perMinute)
	key := kind + "|" + host
	h.mu.Lock()
	defer h.mu.Unlock()
	now := h.now()
	b, ok := h.m[key]
	if !ok {
		if len(h.m) >= hostRateKeys {
			for k, e := range h.m {
				if e.tokens+now.Sub(e.at).Minutes()*float64(perMinute) >= float64(burst) {
					delete(h.m, k)
				}
			}
			if len(h.m) >= hostRateKeys {
				return false
			}
		}
		b = &bucket{tokens: float64(burst), at: now}
		h.m[key] = b
	}
	if elapsed := now.Sub(b.at); elapsed > 0 {
		b.tokens = min(float64(burst), b.tokens+elapsed.Minutes()*float64(perMinute))
		b.at = now
	}
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (s *Server) ratesFor(host string) HostRates {
	var r HostRates
	if s.o.Rates != nil {
		r = s.o.Rates(host)
	}
	return r.withDefaults()
}
