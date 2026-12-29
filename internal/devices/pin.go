package devices

import (
	"encoding/base64"
	"errors"
	"log/slog"
	"net/http"
	"sort"

	"github.com/cwrau/gatekeeper-mcp/internal/aoe"
	"github.com/cwrau/gatekeeper-mcp/internal/pinremote"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const (
	pinEncLen = 32
	pinCTLen  = pinremote.PadLen + 16
)

type PINRequests interface {
	Pending() []pinremote.Item
	Get(id, device string) (pinremote.View, error)
	Submit(id, device string, confirmed bool, enc, ct []byte, verify bool) error
	Refuse(id, device, reason string) error
	Changed() <-chan struct{}
	PublicKey() ([]byte, error)
	RotateKey() ([]byte, error)
}

type PINKeyView struct {
	PINKey       string `json:"pin_key"`
	PINKeySHA256 string `json:"pin_key_sha256"`
}

func (s *Service) RotatePINKey() (PINKeyView, error) {
	if s.o.PIN == nil {
		return PINKeyView{}, pinremote.ErrNotApplicable
	}
	k, err := s.o.PIN.RotateKey()
	if err != nil {
		return PINKeyView{}, err
	}
	return PINKeyView{PINKey: base64.StdEncoding.EncodeToString(k), PINKeySHA256: KeyFingerprint(k)}, nil
}

type PINView struct {
	pinremote.View

	AoESession *aoe.Session `json:"aoe_session,omitempty"`
	CardName   string       `json:"card_name,omitempty"`
}

type PINAnswerRequest struct {
	Enc        string `json:"enc"`
	Ciphertext string `json:"ciphertext"`
	Verify     bool   `json:"verify,omitempty"`
}

func (s *Service) pinUnlocks() []pinremote.Item {
	if s.o.PIN == nil {
		return []pinremote.Item{}
	}
	items := s.o.PIN.Pending()
	if items == nil {
		items = []pinremote.Item{}
	}
	sort.Slice(items, func(i, j int) bool {
		if !items[i].CreatedAt.Equal(items[j].CreatedAt) {
			return items[i].CreatedAt.Before(items[j].CreatedAt)
		}
		return items[i].ID < items[j].ID
	})
	return items
}

func (s *Service) pinChanged() <-chan struct{} {
	if s.o.PIN == nil {
		return nil
	}
	return s.o.PIN.Changed()
}

func (s *Service) pinKey() string {
	if s.o.PIN == nil {
		return ""
	}
	k, err := s.o.PIN.PublicKey()
	if err != nil {
		slog.Warn("reading the PIN sealing key failed", "error", err)
		return ""
	}
	return base64.StdEncoding.EncodeToString(k)
}

func pinStatus(err error) int {
	switch {
	case errors.Is(err, pinremote.ErrUnknown):
		return http.StatusNotFound
	case errors.Is(err, pinremote.ErrOtherDevice), errors.Is(err, pinremote.ErrAnswered):
		return http.StatusConflict
	case errors.Is(err, pinremote.ErrNotConfirmed):
		return http.StatusForbidden
	}
	return http.StatusUnprocessableEntity
}

func (s *Service) servePINGet(w http.ResponseWriter, r *http.Request, d session.Device, id string) {
	if s.o.PIN == nil {
		s.fail(w, r, http.StatusNotFound, pinremote.ErrUnknown.Error())
		return
	}
	v, err := s.o.PIN.Get(id, d.Name)
	if err != nil {
		s.fail(w, r, pinStatus(err), err.Error())
		return
	}
	name := v.Session
	if v.SSH != nil {
		name = v.SSH.Caller
	} else if v.Terminal != nil {
		name = v.Terminal.Caller
	}
	s.writeSigned(w, r, http.StatusOK, PINView{View: v, AoESession: s.o.AoE.Find(name), CardName: s.cardNames()[v.Serial]})
}

func (s *Service) servePINAnswer(w http.ResponseWriter, r *http.Request, c caller, id string) {
	if s.o.PIN == nil {
		s.fail(w, r, http.StatusNotFound, pinremote.ErrUnknown.Error())
		return
	}
	var req PINAnswerRequest
	if err := decodeStrict(c.body, &req); err != nil {
		s.fail(w, r, http.StatusBadRequest, "invalid PIN answer")
		return
	}
	enc, err1 := base64.StdEncoding.DecodeString(req.Enc)
	ct, err2 := base64.StdEncoding.DecodeString(req.Ciphertext)
	if err1 != nil || err2 != nil || len(enc) != pinEncLen || len(ct) != pinCTLen {
		s.fail(w, r, http.StatusBadRequest, "invalid PIN answer")
		return
	}
	if c.st.ctx.Err() != nil {
		s.fail(w, r, http.StatusUnauthorized, "device revoked")
		return
	}
	if err := s.o.PIN.Submit(id, c.dev.Name, c.confirmed, enc, ct, req.Verify); err != nil {
		s.fail(w, r, pinStatus(err), err.Error())
		return
	}
	s.writeSigned(w, r, http.StatusOK, map[string]string{"status": "delivered"})
}

func (s *Service) servePINRefuse(w http.ResponseWriter, r *http.Request, d session.Device, body []byte, id string) {
	if s.o.PIN == nil {
		s.fail(w, r, http.StatusNotFound, pinremote.ErrUnknown.Error())
		return
	}
	var req RefuseRequest
	if err := decodeStrict(body, &req); err != nil || len(req.Reason) > maxRefuseReason {
		s.fail(w, r, http.StatusBadRequest, "invalid refusal")
		return
	}
	if err := s.o.PIN.Refuse(id, d.Name, req.Reason); err != nil {
		s.fail(w, r, pinStatus(err), err.Error())
		return
	}
	s.writeSigned(w, r, http.StatusOK, map[string]string{"status": "refused"})
}
