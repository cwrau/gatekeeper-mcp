package gate

import (
	"fmt"
	"time"
)

const (
	DefaultHostTier2PerMinute = 12
	DefaultHostTier2Burst     = 6
	DefaultHostMaxPending     = 6
)

type hostState struct {
	tier2    bucket
	closed   []time.Time
	pending  int
	lastSeen time.Time
}

func (h *hostState) recentClosed(now time.Time) int {
	keep := h.closed[:0]
	for _, t := range h.closed {
		if now.Sub(t) < closedWindow {
			keep = append(keep, t)
		}
	}
	h.closed = keep
	return len(keep)
}

func (g *Gate) hostLimit(host string) (limit, int) {
	perMin, maxPending := DefaultHostTier2PerMinute, DefaultHostMaxPending
	if g.HostTier2PerMinute != nil {
		if n := g.HostTier2PerMinute(host); n > 0 {
			perMin = n
		}
	}
	if g.HostMaxPending != nil {
		if n := g.HostMaxPending(host); n > 0 {
			maxPending = n
		}
	}
	return limit{perMin: perMin, burst: min(DefaultHostTier2Burst, perMin)}, maxPending
}

func (g *Gate) hostLocked(host string, now time.Time, l limit) *hostState {
	if g.hosts == nil {
		g.hosts = map[string]*hostState{}
	}
	if now.Sub(g.lastHostSweep) >= time.Minute || now.Before(g.lastHostSweep) {
		g.lastHostSweep = now
		for name, h := range g.hosts {
			hl, _ := g.hostLimit(name)
			if h.pending == 0 && now.Sub(h.lastSeen) >= limiterIdle && h.recentClosed(now) == 0 && h.tier2.full(now, hl) {
				delete(g.hosts, name)
			}
		}
	}
	h := g.hosts[host]
	if h == nil {
		h = &hostState{}
		g.hosts[host] = h
	}
	h.lastSeen = now
	return h
}

func (g *Gate) hostRoomLocked(host string, now time.Time, global int) (*hostState, error) {
	l, maxPending := g.hostLimit(host)
	maxPending = min(maxPending, max(1, global/2))
	h := g.hostLocked(host, now, l)
	if !h.tier2.has(now, l) {
		return h, ErrRateLimited
	}
	if h.pending+h.recentClosed(now) >= maxPending {
		return h, fmt.Errorf("%w for this host; wait for a decision", ErrTooManyPending)
	}
	return h, nil
}

func (g *Gate) hostDone(host string, closed bool) {
	if host == "" {
		return
	}
	g.mu.Lock()
	defer g.mu.Unlock()
	now := g.now()
	l, _ := g.hostLimit(host)
	h := g.hostLocked(host, now, l)
	if h.pending > 0 {
		h.pending--
	}
	if closed {
		h.closed = append(h.closed, now)
	}
}
