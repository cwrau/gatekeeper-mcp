package rules

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/url"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
	"github.com/cwrau/gatekeeper-mcp/internal/upstream"
)

const maxRules = 200

var (
	ErrNoOffer           = errors.New("nothing can be remembered for this approval")
	ErrOfferChanged      = errors.New("the offered choices differ from the ones shown")
	ErrNeedsConfirmation = errors.New("this widens permissions and needs a passkey or the phone's screen lock")
	ErrNotShorter        = errors.New("the new end must be in the future and earlier than the current one")
	ErrTooMany           = fmt.Errorf("there are already %d remembered rules, delete some first", maxRules)
)

type Entry struct {
	policy.Remembered
	Uses     int64     `json:"uses"`
	LastUsed time.Time `json:"last_used,omitzero"`
	Inactive string    `json:"inactive,omitempty"`
}

type Service struct {
	Store     *session.Store
	Approvals *approval.Manager
	Audit     *audit.Log
	Config    func() *policy.Config
	Changed   func()
	Title     func(label string) string
	Now       func() time.Time

	mu sync.Mutex

	last atomic.Pointer[[]policy.Remembered]
}

func (s *Service) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Service) changed() {
	if s.Changed != nil {
		s.Changed()
	}
}

func shownServer(d upstream.Def) string {
	if d.URL != "" {
		u, err := url.Parse(d.URL)
		if err != nil {
			return "unreadable URL"
		}
		return (&url.URL{Scheme: u.Scheme, Host: u.Host, Path: u.Path}).String()
	}
	return "command " + filepath.Base(d.Command)
}

func (s *Service) NewOffer(cfg *policy.Config, sess session.Session, a policy.Action, d policy.Decision) *policy.Offer {
	var ctx policy.OfferContext
	if s.Title != nil {
		ctx.Title = s.Title(sess.Label)
	}
	ups, err := s.Store.Upstreams(sess.ID)
	if err != nil {
		slog.Warn("remember offer: upstream definitions unavailable", "session", sess.ID, "error_type", fmt.Sprintf("%T", err))
	}
	server, _, _ := strings.Cut(strings.TrimPrefix(a.Tool, "mcp:"), "/")
	for _, u := range ups {
		def, err := upstream.ParseDef(u.Definition)
		if err != nil {
			continue
		}
		if u.Name == "github" {
			ctx.GitHubHash, ctx.GitHubURL = def.Hash(), shownServer(def)
		}
		if policy.IsMCPTool(a.Tool) && u.Name == server {
			ctx.ServerURL = shownServer(def)
		}
	}
	return policy.NewOffer(cfg, a, d, ctx)
}

func (s *Service) Offer(approvalID string) (*policy.Offer, approval.View, bool) {
	v, ok := s.Approvals.LookupID(approvalID)
	if !ok {
		return nil, approval.View{}, false
	}
	o, ok := v.Remember.(*policy.Offer)
	if !ok || o == nil {
		return nil, v, false
	}
	return o, v, true
}

func (s *Service) build(approvalID string, c policy.Choice) (policy.Remembered, *policy.Offer, error) {
	o, v, ok := s.Offer(approvalID)
	if v.ID == "" {
		return policy.Remembered{}, nil, approval.ErrNotPending
	}
	if !ok {
		return policy.Remembered{}, nil, ErrNoOffer
	}
	reason, err := approval.SanitizeReason(c.Reason)
	if err != nil {
		return policy.Remembered{}, nil, &InvalidError{err}
	}
	c.Reason = reason
	r, err := o.Build(c, s.now())
	if err != nil {
		return policy.Remembered{}, nil, &InvalidError{err}
	}
	return r, o, nil
}

type InvalidError struct{ Err error }

func (e *InvalidError) Error() string { return e.Err.Error() }
func (e *InvalidError) Unwrap() error { return e.Err }

func (s *Service) Preview(approvalID string, c policy.Choice) (policy.Remembered, error) {
	r, _, err := s.build(approvalID, c)
	return r, err
}

func (s *Service) record(decision, channel string, r policy.Remembered, approvalID string) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	facts := map[string]string{"rule_id": r.ID, "rule": string(body)}
	if approvalID != "" {
		facts["approval_id"] = approvalID
	}
	return s.Audit.Write(audit.Record{Phase: "rule", Tool: "remembered_rule", Rule: "remembered:" + r.ID, Decision: decision, Channel: channel, ApprovalID: approvalID, Facts: facts})
}

func (s *Service) put(r policy.Remembered) error {
	body, err := json.Marshal(r)
	if err != nil {
		return err
	}
	return s.Store.PutRemembered(r.ID, body)
}

func (s *Service) Decide(approvalID, offerHash string, c policy.Choice, channel string) (policy.Remembered, error) {
	var zero policy.Remembered
	s.mu.Lock()
	defer s.mu.Unlock()
	r, o, err := s.build(approvalID, c)
	if err != nil {
		return zero, err
	}
	if offerHash != o.Hash() {
		return zero, ErrOfferChanged
	}
	rows, err := s.Store.RememberedRows()
	if err != nil {
		return zero, fmt.Errorf("read remembered rules: %w", err)
	}
	if len(rows) >= maxRules {
		return zero, ErrTooMany
	}
	b := make([]byte, 6)
	if _, err := rand.Read(b); err != nil {
		return zero, err
	}
	r.ID = hex.EncodeToString(b)
	if err := s.record("rule-created", channel, r, approvalID); err != nil {
		return zero, fmt.Errorf("audit the rule: %w", err)
	}
	if err := s.put(r); err != nil {
		return zero, fmt.Errorf("store the rule: %w", err)
	}
	s.changed()
	if err := s.Approvals.DecideIDWith(approvalID, r.Effect == policy.EffectAllow, channel, r.Reason); err != nil {
		if derr := s.drop(r, "rule-deleted", channel); derr != nil {
			slog.Error("remembered rule of an undecided approval could not be removed", "rule_id", r.ID, "error", derr)
		}
		return zero, err
	}
	return r, nil
}

func (s *Service) drop(r policy.Remembered, decision, channel string) error {
	if err := s.record(decision, channel, r, ""); err != nil {
		slog.Error("audit write failed", "rule_id", r.ID, "error", err)
	}
	if err := s.Store.DeleteRemembered(r.ID); err != nil {
		return err
	}
	s.changed()
	return nil
}

func (s *Service) load() ([]Entry, error) {
	rows, err := s.Store.RememberedRows()
	if err != nil {
		return nil, err
	}
	out := make([]Entry, 0, len(rows))
	for _, row := range rows {
		var r policy.Remembered
		if err := json.Unmarshal(row.Body, &r); err != nil {
			slog.Error("unreadable remembered rule ignored", "rule_id", row.ID)
			continue
		}
		r.ID = row.ID
		out = append(out, Entry{Remembered: r, Uses: row.Uses, LastUsed: row.LastUsedAt})
	}
	return out, nil
}

func (s *Service) Apply(cfg *policy.Config) *policy.Config {
	list, err := s.load()
	if err != nil {
		slog.Error("remembered rules could not be read, the ones read last stay in force", "error", err)
		if last := s.last.Load(); last != nil {
			return cfg.WithRemembered(*last, s.Now)
		}
		return cfg
	}
	rules := make([]policy.Remembered, len(list))
	for i, e := range list {
		rules[i] = e.Remembered
	}
	s.last.Store(&rules)
	return cfg.WithRemembered(rules, s.Now)
}

func (s *Service) Used(ruleID string) {
	if err := s.Store.UseRemembered(ruleID); err != nil {
		slog.Warn("counting a remembered rule's use failed", "rule_id", ruleID, "error", err)
	}
}

func (s *Service) List() ([]Entry, error) {
	list, err := s.load()
	if err != nil {
		return nil, err
	}
	asked := []string{"default", "mcp_default"}
	if cfg := s.Config(); cfg != nil {
		for _, r := range cfg.Rules {
			if r.Remember == nil || *r.Remember {
				asked = append(asked, r.Fingerprint())
			}
		}
	}
	for i, e := range list {
		switch {
		case !e.Expires.IsZero() && !s.now().Before(e.Expires):
			list[i].Inactive = "expired"
		case e.Effect == policy.EffectAllow && e.Covers == policy.CoverTool && !slices.Contains(asked, e.AskedBy):
			list[i].Inactive = "the policy rule that asked was changed or no longer allows remembering"
		}
	}
	return list, nil
}

func (s *Service) find(id string) (Entry, error) {
	list, err := s.load()
	if err != nil {
		return Entry{}, err
	}
	for _, e := range list {
		if e.ID == id {
			return e, nil
		}
	}
	return Entry{}, session.ErrNoRemembered
}

func (s *Service) Delete(id, channel string, confirmed bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.find(id)
	if err != nil {
		return err
	}
	if e.Effect == policy.EffectDeny && !confirmed {
		return ErrNeedsConfirmation
	}
	return s.drop(e.Remembered, "rule-deleted", channel)
}

func (s *Service) Shorten(id string, end time.Time, channel string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	e, err := s.find(id)
	if err != nil {
		return err
	}
	if e.Effect == policy.EffectDeny {
		return ErrNeedsConfirmation
	}
	if !end.After(s.now()) || (!e.Expires.IsZero() && !end.Before(e.Expires)) {
		return ErrNotShorter
	}
	r := e.Remembered
	r.Expires = end.UTC()
	r.Text += " Shortened to end " + end.Local().Format("2006-01-02 15:04 MST") + "."
	if err := s.record("rule-shortened", channel, r, ""); err != nil {
		return err
	}
	if err := s.put(r); err != nil {
		return err
	}
	s.changed()
	return nil
}

func (s *Service) Prune() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	list, err := s.load()
	if err != nil {
		slog.Warn("pruning remembered rules failed", "error", err)
		return
	}
	live := map[string]bool{}
	for _, sess := range s.Store.List() {
		if sess.ExpiresAt == nil || s.now().Before(*sess.ExpiresAt) {
			live["label:"+sess.Host+"/"+sess.Label], live["id:"+sess.ID] = true, true
		}
	}
	for _, e := range list {
		ended := e.UntilSessionEnds &&
			((e.SessionLabel != "" && !live["label:"+e.Host+"/"+e.SessionLabel]) || (e.SessionID != "" && !live["id:"+e.SessionID]))
		if ended || (!e.Expires.IsZero() && !s.now().Before(e.Expires)) {
			if err := s.drop(e.Remembered, "rule-expired", ""); err != nil {
				slog.Warn("removing an expired remembered rule failed", "rule_id", e.ID, "error", err)
			}
		}
	}
}
