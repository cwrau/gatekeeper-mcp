package devices

import (
	"encoding/json"
	"maps"
	"net/http"
	"testing"
)

func TestViewsNameTheCards(t *testing.T) {
	names := map[string]string{"12345678": "work", "87654321": "personal"}
	_, phone := phoneHarness(t)
	_, pins := pinHarness(t)
	h := newHarnessWith(t, func(o *Options) {
		o.Phone, o.PIN = phone, pins
		o.CardNames = func() map[string]string { return names }
	})
	d := h.enroll("phone")
	var pin struct {
		CardName string `json:"card_name"`
	}
	if res := d.call(http.MethodGet, "/device/v1/pin/aaaaaaaaaaaa", nil); json.Unmarshal(res.body, &pin) != nil || pin.CardName != "work" {
		t.Fatalf("%d %s", res.status, res.body)
	}
	var sign struct {
		CardNames map[string]string `json:"card_names"`
	}
	if res := d.call(http.MethodGet, "/device/v1/sign/aaaaaaaaaaaa", nil); json.Unmarshal(res.body, &sign) != nil || !maps.Equal(sign.CardNames, names) {
		t.Fatalf("%d %s", res.status, res.body)
	}
}
