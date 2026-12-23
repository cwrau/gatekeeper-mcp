package devices

import (
	"errors"
	"log/slog"
	"net/http"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
	"github.com/cwrau/gatekeeper-mcp/internal/rules"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

type OfferItem struct {
	Groups []policy.Group    `json:"groups"`
	Args   []policy.OfferArg `json:"args,omitempty"`
	Allow  bool              `json:"allow"`
	Hash   string            `json:"hash"`
}

type RememberRequest struct {
	Offer  string        `json:"offer"`
	Choice policy.Choice `json:"choice"`
}

type PreviewResponse struct {
	Text  string `json:"text"`
	Broad bool   `json:"broad,omitempty"`
}

type RuleItem struct {
	ID       string    `json:"id"`
	Text     string    `json:"text"`
	Effect   string    `json:"effect"`
	Broad    bool      `json:"broad,omitempty"`
	Created  time.Time `json:"created_at"`
	Expires  time.Time `json:"expires_at,omitzero"`
	LastUsed time.Time `json:"last_used_at,omitzero"`
	Uses     int64     `json:"uses"`
	Inactive string    `json:"inactive,omitempty"`
}

type RulesResponse struct {
	Rules []RuleItem `json:"rules"`
}

func (s *Service) offerItem(v approval.View) *OfferItem {
	o, ok := v.Remember.(*policy.Offer)
	if s.o.Rules == nil || !ok || o == nil {
		return nil
	}
	return &OfferItem{Groups: o.Groups, Args: o.Args, Allow: o.Allow, Hash: o.Hash()}
}

func ruleFailure(err error) (int, string) {
	var invalid *rules.InvalidError
	switch {
	case errors.As(err, &invalid), errors.Is(err, rules.ErrTooMany):
		return http.StatusBadRequest, err.Error()
	case errors.Is(err, rules.ErrOfferChanged):
		return http.StatusConflict, err.Error()
	case errors.Is(err, approval.ErrNotPending), errors.Is(err, rules.ErrNoOffer), errors.Is(err, session.ErrNoRemembered):
		return http.StatusNotFound, err.Error()
	}
	slog.Error("remembered rule request failed", "error", err)
	return http.StatusInternalServerError, "internal error"
}

func (s *Service) servePreview(w http.ResponseWriter, r *http.Request, body []byte, id string) {
	var req RememberRequest
	if err := decodeStrict(body, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, "invalid preview request")
		return
	}
	o, _, ok := s.o.Rules.Offer(id)
	if !ok {
		s.fail(w, r, http.StatusNotFound, approval.ErrNotPending.Error())
		return
	}
	if o.Hash() != req.Offer {
		s.fail(w, r, http.StatusConflict, rules.ErrOfferChanged.Error())
		return
	}
	rule, err := s.o.Rules.Preview(id, req.Choice)
	if err != nil {
		status, msg := ruleFailure(err)
		s.fail(w, r, status, msg)
		return
	}
	s.writeSigned(w, r, http.StatusOK, PreviewResponse{Text: rule.Text, Broad: rule.Broad})
}

func (s *Service) serveRules(w http.ResponseWriter, r *http.Request, _ session.Device, _ *devState, _ []byte) {
	list, err := s.o.Rules.List()
	if err != nil {
		s.fail(w, r, http.StatusInternalServerError, "internal error")
		return
	}
	out := RulesResponse{Rules: []RuleItem{}}
	for _, e := range list {
		out.Rules = append(out.Rules, RuleItem{
			ID: e.ID, Text: e.Text, Effect: e.Effect, Broad: e.Broad, Created: e.Created.UTC(), Expires: e.Expires.UTC(),
			LastUsed: e.LastUsed.UTC(), Uses: e.Uses, Inactive: e.Inactive,
		})
	}
	s.writeSigned(w, r, http.StatusOK, out)
}

func (s *Service) serveRuleDelete(w http.ResponseWriter, r *http.Request, c caller, id string) {
	rec := audit.Record{Tool: "device_rule_delete", Channel: ChannelPrefix + c.dev.Name, Facts: map[string]string{"rule_id": id}}
	refuse := func(status int, msg string) {
		rec.Decision, rec.Error = "refused", msg
		s.record(rec)
		s.fail(w, r, status, msg)
	}
	if !c.confirmed {
		refuse(http.StatusForbidden, "deleting a rule must be confirmed with the phone's screen lock")
		return
	}
	if err := decodeStrict(c.body, &struct{}{}); err != nil {
		refuse(http.StatusBadRequest, "invalid request")
		return
	}
	if err := s.o.Rules.Delete(id, ChannelPrefix+c.dev.Name, true); err != nil {
		refuse(ruleFailure(err))
		return
	}
	rec.Decision = "deleted"
	s.record(rec)
	s.writeSigned(w, r, http.StatusOK, map[string]string{"status": "deleted"})
}
