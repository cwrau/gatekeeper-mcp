package policy

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"
)

type SigningSettings struct {
	CardKeys     []string      `yaml:"card_keys"`
	PhoneTimeout time.Duration `yaml:"phone_timeout"`
}

const (
	maxCardKeys         = 8
	defaultPhoneTimeout = 5 * time.Minute
	minPhoneTimeout     = 30 * time.Second
	maxPhoneTimeout     = 9 * time.Minute
)

func (s SigningSettings) PhoneEnabled() bool { return len(s.CardKeys) > 0 }

func normalizeFingerprint(v string) (string, bool) {
	f := strings.ToUpper(strings.Join(strings.Fields(v), ""))
	if len(f) != 40 {
		return "", false
	}
	if _, err := hex.DecodeString(f); err != nil {
		return "", false
	}
	return f, true
}

func (c *Config) normalizeSigning() error {
	s := &c.Signing
	if !s.PhoneEnabled() {
		if s.PhoneTimeout != 0 {
			return fmt.Errorf("signing.phone_timeout needs signing.card_keys; without them phone signing is off")
		}
		return nil
	}
	if len(s.CardKeys) > maxCardKeys {
		return fmt.Errorf("signing.card_keys: at most %d entries", maxCardKeys)
	}
	seen := map[string]bool{}
	for i, k := range s.CardKeys {
		f, ok := normalizeFingerprint(k)
		if !ok {
			return fmt.Errorf("signing.card_keys[%d]: want the 40-digit fingerprint of the card's signing subkey, got %q", i, k)
		}
		if seen[f] {
			return fmt.Errorf("signing.card_keys[%d]: %s is listed twice", i, f)
		}
		seen[f] = true
		s.CardKeys[i] = f
	}
	if s.PhoneTimeout == 0 {
		s.PhoneTimeout = defaultPhoneTimeout
	}
	if s.PhoneTimeout < minPhoneTimeout || s.PhoneTimeout > maxPhoneTimeout {
		return fmt.Errorf("signing.phone_timeout must be between %s and %s, got %s", minPhoneTimeout, maxPhoneTimeout, s.PhoneTimeout)
	}
	return nil
}
