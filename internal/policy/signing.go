package policy

import (
	"encoding/hex"
	"fmt"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

type SigningSettings struct {
	CardKeys     []string          `yaml:"card_keys"`
	CardNames    map[string]string `yaml:"card_names"`
	PhoneTimeout time.Duration     `yaml:"phone_timeout"`
}

const (
	maxCardKeys         = 8
	maxCardNameChars    = 32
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

func normalizeCardNames(in map[string]string) (map[string]string, error) {
	out := make(map[string]string, len(in))
	for raw, name := range in {
		serial := strings.ToUpper(strings.TrimSpace(raw))
		if len(serial) > 0 && len(serial) < 8 {
			serial = strings.Repeat("0", 8-len(serial)) + serial
		}
		if _, err := hex.DecodeString(serial); err != nil || len(serial) != 8 {
			return nil, fmt.Errorf("signing.card_names: want the card's serial number (at most 8 digits), got %q", raw)
		}
		if _, twice := out[serial]; twice {
			return nil, fmt.Errorf("signing.card_names: card %s is listed twice", serial)
		}
		if name == "" || utf8.RuneCountInString(name) > maxCardNameChars || strings.ContainsFunc(name, func(r rune) bool { return !unicode.IsPrint(r) }) {
			return nil, fmt.Errorf("signing.card_names: the name of card %s must be 1 to %d printable characters", serial, maxCardNameChars)
		}
		out[serial] = name
	}
	return out, nil
}

func (c *Config) normalizeSigning() error {
	s := &c.Signing
	names, err := normalizeCardNames(s.CardNames)
	if err != nil {
		return err
	}
	s.CardNames = names
	if len(names) > 0 && !s.PhoneEnabled() {
		return fmt.Errorf("signing.card_names needs signing.card_keys; without them phone signing is off")
	}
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
