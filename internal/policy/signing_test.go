package policy

import (
	"slices"
	"testing"
	"time"
)

func TestSigningOffByDefault(t *testing.T) {
	c := load(t, relayCfg(""))
	s := c.Signing
	if s.PhoneEnabled() || len(s.CardKeys) != 0 || s.PhoneTimeout != 0 {
		t.Fatalf("signing settings %+v", s)
	}
}

func TestSigningDefaults(t *testing.T) {
	c := load(t, relayCfg("signing:\n  card_keys:\n    - 3617 e57a a4b7 cd36 37a9  3dcd 80ec 99a7 f9b1 bbf7\n"))
	s := c.Signing
	if !s.PhoneEnabled() || !slices.Equal(s.CardKeys, []string{"3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7"}) || s.PhoneTimeout != 5*time.Minute {
		t.Fatalf("signing settings %+v", s)
	}
}

func TestSigningExplicit(t *testing.T) {
	c := load(t, relayCfg("signing:\n  card_keys:\n    - 3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7\n    - 0BD781035D056B7D8B6C0A3386F814A7C2CB77F0\n  phone_timeout: 9m\n"))
	s := c.Signing
	if len(s.CardKeys) != 2 || s.PhoneTimeout != 9*time.Minute {
		t.Fatalf("signing settings %+v", s)
	}
}

func TestSigningRefusals(t *testing.T) {
	for name, block := range map[string]string{
		"short fingerprint": "signing:\n  card_keys:\n    - 3617E57AA4B7CD3637A93DCD80EC99A7F9B1BB\n",
		"key id":            "signing:\n  card_keys:\n    - 80EC99A7F9B1BBF7\n",
		"not hex":           "signing:\n  card_keys:\n    - 3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBFZ\n",
		"duplicate":         "signing:\n  card_keys:\n    - 3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7\n    - 3617e57aa4b7cd3637a93dcd80ec99a7f9b1bbf7\n",
		"timeout, no keys":  "signing:\n  phone_timeout: 2m\n",
		"timeout too long":  "signing:\n  card_keys:\n    - 3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7\n  phone_timeout: 10m\n",
		"timeout too short": "signing:\n  card_keys:\n    - 3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7\n  phone_timeout: 10s\n",
	} {
		t.Run(name, func(t *testing.T) { loadErr(t, relayCfg(block), "signing") })
	}
	loadErr(t, relayCfg("signing:\n  card_keys:\n    - 3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7\n  route: phone\n"), "route")
}
