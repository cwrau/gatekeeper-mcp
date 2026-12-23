package devices

import (
	"errors"
	"net/http"
	"sort"
	"strconv"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/aoe"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
	"github.com/cwrau/gatekeeper-mcp/internal/audit"
	"github.com/cwrau/gatekeeper-mcp/internal/policy"
)

type Approvals interface {
	PendingViews() []approval.View
	ActionViews() []approval.ActionView
	LookupID(id string) (approval.View, bool)
	DecideIDWith(id string, approve bool, channel, reason string) error
	Changed() <-chan struct{}
	MarkSeen(ids []string)
}

type Fact struct {
	Key   string `json:"key"`
	Value string `json:"value"`
}

type ApprovalItem struct {
	ID           string    `json:"id"`
	Tool         string    `json:"tool"`
	Session      string    `json:"session"`
	SessionLabel string    `json:"session_label,omitempty"`
	Rule         string    `json:"rule,omitempty"`
	Tier         int       `json:"tier"`
	RequestedAt  time.Time `json:"requested_at"`
	ExpiresAt    time.Time `json:"expires_at"`
	Facts        []Fact    `json:"facts"`
	Hash         string    `json:"hash"`

	AoESession *aoe.Session `json:"aoe_session,omitempty"`
	Remember   *OfferItem   `json:"remember,omitempty"`
}

type ActionItem struct {
	ID        string    `json:"id"`
	Kind      string    `json:"kind"`
	Summary   string    `json:"summary"`
	ExpiresAt time.Time `json:"expires_at"`
}

type DecisionRequest struct {
	Hash   string `json:"hash"`
	Reason string `json:"reason,omitempty"`

	Remember *RememberRequest `json:"remember,omitempty"`
}

func approvalItem(v approval.View) ApprovalItem {
	keys := make([]string, 0, len(v.Desc.Facts))
	for k := range v.Desc.Facts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	facts := make([]Fact, 0, len(keys))
	for _, k := range keys {
		facts = append(facts, Fact{Key: k, Value: v.Desc.Facts[k]})
	}
	return ApprovalItem{
		ID: v.ID, Tool: v.Desc.Tool, Session: v.SessionID, SessionLabel: v.SessionLabel, Rule: v.Rule, Tier: v.Tier,
		RequestedAt: v.RequestedAt.UTC(), ExpiresAt: v.ExpiresAt.UTC(), Facts: facts, Hash: v.Desc.Hash(),
	}
}

func (s *Service) approvals() ([]ApprovalItem, []ActionItem) {
	ap, ac := []ApprovalItem{}, []ActionItem{}
	if s.o.Approvals == nil {
		return ap, ac
	}
	for _, v := range s.o.Approvals.PendingViews() {
		it := approvalItem(v)
		it.AoESession = s.o.AoE.Find(v.SessionLabel)
		it.Remember = s.offerItem(v)
		ap = append(ap, it)
	}
	sort.Slice(ap, func(i, j int) bool {
		if !ap[i].RequestedAt.Equal(ap[j].RequestedAt) {
			return ap[i].RequestedAt.Before(ap[j].RequestedAt)
		}
		return ap[i].ID < ap[j].ID
	})
	for _, a := range s.o.Approvals.ActionViews() {
		if !validItemID(a.ID) {
			continue
		}
		ac = append(ac, ActionItem{ID: a.ID, Kind: a.Kind, Summary: a.Summary, ExpiresAt: a.ExpiresAt.UTC()})
	}
	sort.Slice(ac, func(i, j int) bool {
		if !ac[i].ExpiresAt.Equal(ac[j].ExpiresAt) {
			return ac[i].ExpiresAt.Before(ac[j].ExpiresAt)
		}
		return ac[i].ID < ac[j].ID
	})
	return ap, ac
}

func (s *Service) approvalsChanged() <-chan struct{} {
	if s.o.Approvals == nil {
		return nil
	}
	return s.o.Approvals.Changed()
}

func (s *Service) serveDecision(w http.ResponseWriter, r *http.Request, c caller, id string, approve bool) {
	rec := audit.Record{Tool: "device_approval", Channel: ChannelPrefix + c.dev.Name, Facts: map[string]string{"approval_id": id, "approve": strconv.FormatBool(approve)}}
	refuse := func(status int, msg string) {
		rec.Decision, rec.Error = "refused", msg
		s.record(rec)
		s.fail(w, r, status, msg)
	}
	if !c.confirmed {
		refuse(http.StatusForbidden, "decisions must be confirmed with the phone's screen lock")
		return
	}
	var req DecisionRequest
	if err := decodeStrict(c.body, &req); err != nil || !lowerHex(req.Hash, 64) {
		refuse(http.StatusBadRequest, "invalid decision request")
		return
	}
	reason := ""
	if req.Reason != "" {
		if approve {
			refuse(http.StatusBadRequest, "a reason is only allowed when denying")
			return
		}
		var err error
		if reason, err = approval.SanitizeReason(req.Reason); err != nil {
			refuse(http.StatusBadRequest, "the reason must be valid text of at most 200 characters")
			return
		}
	}
	if s.o.Approvals == nil {
		refuse(http.StatusNotFound, approval.ErrNotPending.Error())
		return
	}
	v, ok := s.o.Approvals.LookupID(id)
	if !ok {
		refuse(http.StatusNotFound, approval.ErrNotPending.Error())
		return
	}
	if v.Desc.Hash() != req.Hash {
		refuse(http.StatusConflict, "the approval differs from what the phone showed")
		return
	}
	if m := req.Remember; m != nil {
		effect := policy.EffectDeny
		if approve {
			effect = policy.EffectAllow
		}
		if s.o.Rules == nil || m.Choice.Effect != effect || (reason != "" && m.Choice.Reason != "") {
			refuse(http.StatusBadRequest, "invalid rule for this decision")
			return
		}
		if reason != "" {
			m.Choice.Reason = reason
		}
		rule, err := s.o.Rules.Decide(id, m.Offer, m.Choice, ChannelPrefix+c.dev.Name)
		if err != nil {
			refuse(ruleFailure(err))
			return
		}
		rec.Facts["rule_id"] = rule.ID
	} else if err := s.o.Approvals.DecideIDWith(id, approve, ChannelPrefix+c.dev.Name, reason); err != nil {
		if errors.Is(err, approval.ErrNotPending) {
			refuse(http.StatusNotFound, err.Error())
			return
		}
		refuse(http.StatusInternalServerError, "internal error")
		return
	}
	rec.Decision = "decided"
	s.record(rec)
	s.Wake(false)
	status := "denied"
	if approve {
		status = "approved"
	}
	s.writeSigned(w, r, http.StatusOK, map[string]string{"status": status})
}

func (s *Service) ApprovalReachable() bool {
	if s.o.Push == nil {
		return false
	}
	all, err := s.o.Store.Devices()
	if err != nil {
		return false
	}
	for _, d := range all {
		if !d.Revoked() && d.Push.Endpoint != "" && len(d.ConfirmKey) > 0 {
			return true
		}
	}
	return false
}
