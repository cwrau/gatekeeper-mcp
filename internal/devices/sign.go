package devices

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"net/http"

	"github.com/cwrau/gatekeeper-mcp/internal/aoe"
	"github.com/cwrau/gatekeeper-mcp/internal/pgpsig"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
	"github.com/cwrau/gatekeeper-mcp/internal/session"
)

const maxRefuseReason = 200

type PhoneRequests interface {
	Pending() []phonesign.Item
	Get(id string) (phonesign.View, error)
	Submit(ctx context.Context, a phonesign.Answer) error
	Refuse(id, device, reason string) error
	DeviceRevoked(device string)
	Changed() <-chan struct{}
}

type SignAnswerRequest struct {
	Index       int    `json:"index"`
	Key         string `json:"key"`
	Signature   string `json:"signature"`
	CardCounter int    `json:"card_counter"`
}

type SignView struct {
	phonesign.View

	AoESession *aoe.Session      `json:"aoe_session,omitempty"`
	CardNames  map[string]string `json:"card_names,omitempty"`
}

func (s *Service) cardNames() map[string]string {
	if s.o.CardNames == nil {
		return nil
	}
	return s.o.CardNames()
}

type RefuseRequest struct {
	Reason string `json:"reason"`
}

func (s *Service) signing() []phonesign.Item {
	if s.o.Phone == nil {
		return []phonesign.Item{}
	}
	items := s.o.Phone.Pending()
	if items == nil {
		items = []phonesign.Item{}
	}
	sortSigning(items)
	return items
}

func (s *Service) phoneChanged() <-chan struct{} {
	if s.o.Phone == nil {
		return nil
	}
	return s.o.Phone.Changed()
}

func signStatus(err error) int {
	switch {
	case errors.Is(err, phonesign.ErrUnknown), errors.Is(err, phonesign.ErrClosed):
		return http.StatusNotFound
	case errors.Is(err, phonesign.ErrOtherDevice), errors.Is(err, phonesign.ErrNotCurrent):
		return http.StatusConflict
	case errors.Is(err, phonesign.ErrNotConfirmed):
		return http.StatusForbidden
	}
	return http.StatusUnprocessableEntity
}

func (s *Service) serveSignGet(w http.ResponseWriter, r *http.Request, d session.Device, id string) {
	if s.o.Phone == nil {
		s.fail(w, r, http.StatusNotFound, phonesign.ErrUnknown.Error())
		return
	}
	v, err := s.o.Phone.Get(id)
	if err != nil {
		s.fail(w, r, signStatus(err), err.Error())
		return
	}
	if v.Device != "" && v.Device != d.Name {
		s.fail(w, r, http.StatusConflict, phonesign.ErrOtherDevice.Error())
		return
	}
	s.writeSigned(w, r, http.StatusOK, SignView{View: v, AoESession: s.o.AoE.Find(v.Session), CardNames: s.cardNames()})
}

func validFingerprint(s string) bool {
	if len(s) != 2*pgpsig.FingerprintLen {
		return false
	}
	_, err := hex.DecodeString(s)
	return err == nil
}

func (s *Service) serveSignAnswer(w http.ResponseWriter, r *http.Request, d session.Device, st *devState, body []byte, id string, confirmed bool) {
	if s.o.Phone == nil {
		s.fail(w, r, http.StatusNotFound, phonesign.ErrUnknown.Error())
		return
	}
	var req SignAnswerRequest
	if err := decodeStrict(body, &req); err != nil || req.Index < 0 || req.Index >= phonesign.MaxBatch || !validFingerprint(req.Key) || req.CardCounter < 0 {
		s.fail(w, r, http.StatusBadRequest, "invalid signature answer")
		return
	}
	sig, err := base64.StdEncoding.DecodeString(req.Signature)
	if err != nil || len(sig) != pgpsig.SignatureLen {
		s.fail(w, r, http.StatusBadRequest, "invalid signature answer")
		return
	}
	ctx, cancel := context.WithCancel(r.Context())
	defer cancel()
	stop := context.AfterFunc(st.ctx, cancel)
	defer stop()
	err = s.o.Phone.Submit(ctx, phonesign.Answer{ID: id, Device: d.Name, Confirmed: confirmed, Index: req.Index, Key: req.Key, Signature: sig, Counter: req.CardCounter})
	if err != nil {
		if st.ctx.Err() != nil {
			s.fail(w, r, http.StatusUnauthorized, "device revoked")
			return
		}
		s.fail(w, r, signStatus(err), err.Error())
		return
	}
	s.writeSigned(w, r, http.StatusOK, map[string]string{"status": "signed"})
}

func (s *Service) serveSignRefuse(w http.ResponseWriter, r *http.Request, d session.Device, body []byte, id string) {
	if s.o.Phone == nil {
		s.fail(w, r, http.StatusNotFound, phonesign.ErrUnknown.Error())
		return
	}
	var req RefuseRequest
	if err := decodeStrict(body, &req); err != nil || len(req.Reason) > maxRefuseReason {
		s.fail(w, r, http.StatusBadRequest, "invalid refusal")
		return
	}
	if err := s.o.Phone.Refuse(id, d.Name, req.Reason); err != nil {
		s.fail(w, r, signStatus(err), err.Error())
		return
	}
	s.writeSigned(w, r, http.StatusOK, map[string]string{"status": "refused"})
}
