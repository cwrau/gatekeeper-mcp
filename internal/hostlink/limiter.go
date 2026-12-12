package hostlink

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	at     time.Time
}

type bucketLimiter struct {
	mu    sync.Mutex
	burst float64
	every time.Duration
	max   int
	now   func() time.Time
	m     map[string]*bucket
}

func newBucketLimiter(burst int, every time.Duration, maxKeys int, now func() time.Time) *bucketLimiter {
	return &bucketLimiter{burst: float64(burst), every: every, max: maxKeys, now: now, m: map[string]*bucket{}}
}

func (l *bucketLimiter) refill(b *bucket, now time.Time) {
	b.tokens += float64(now.Sub(b.at)) / float64(l.every)
	if b.tokens > l.burst {
		b.tokens = l.burst
	}
	b.at = now
}

func (l *bucketLimiter) allow(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b, ok := l.m[key]
	if !ok {
		if len(l.m) >= l.max {
			for k, e := range l.m {
				l.refill(e, now)
				if e.tokens >= l.burst {
					delete(l.m, k)
				}
			}
			if len(l.m) >= l.max {
				return false
			}
		}
		b = &bucket{tokens: l.burst, at: now}
		l.m[key] = b
	}
	l.refill(b, now)
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

func (l *bucketLimiter) peek(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.m[key]
	if !ok {
		return true
	}
	l.refill(b, l.now())
	return b.tokens >= 1
}
