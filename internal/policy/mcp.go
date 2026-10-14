package policy

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"strconv"
	"strings"
	"unicode/utf8"
)

// Errors returned by ScalarArgs. They carry fixed texts and never echo any
// part of the input.
var (
	errArgsTooLarge      = errors.New("arguments too large")
	errArgsInvalidUTF8   = errors.New("arguments contain invalid UTF-8")
	errArgsNotObject     = errors.New("arguments must be a JSON object")
	errArgsSyntax        = errors.New("arguments are not valid JSON")
	errArgsTrailingData  = errors.New("arguments contain data after the JSON object")
	errArgsTooManyKeys   = errors.New("arguments have more than 256 keys")
	errArgsDuplicateKey  = errors.New("arguments contain duplicate keys (compared case-insensitively)")
	errArgsKeyChar       = errors.New("an argument key contains a control character or U+FFFD")
	errArgsValueChar     = errors.New("an argument value contains a control character other than tab, LF or CR, or U+FFFD")
	errArgsNumberTooLong = errors.New("an argument number literal is longer than 64 bytes")
	errArgsExponent      = errors.New("an argument number exponent exceeds 400")
	errArgsNumber        = errors.New("an argument number is invalid")
)

// isJSONSpace reports whether b is JSON insignificant whitespace.
func isJSONSpace(b byte) bool {
	return b == ' ' || b == '\t' || b == '\r' || b == '\n'
}

// ScalarArgs returns the top-level scalar members of a JSON object as strings:
// strings unquoted, numbers canonicalized exactly (1e3 and 1000.0 both become
// 1000), booleans as "true" or "false". Objects, arrays and null are omitted.
// Empty input is an empty object; null or any other non-object is an error.
//
// It errors on: input over 1 MiB, invalid UTF-8, anything after the object,
// more than 256 top-level keys, duplicate top-level keys (compared with
// strings.EqualFold, so keys differing only in case or by Unicode simple
// folding such as "s" and U+017F are duplicates), number literals longer than
// 64 bytes or with an exponent above 400 in magnitude.
//
// Keys reject every C0 control character (U+0000 to U+001F, including tab,
// LF and CR), U+007F and U+FFFD. String values allow tab (U+0009), LF (U+000A)
// and CR (U+000D) and reject every other C0 control character, U+007F and
// U+FFFD. U+FFFD is rejected because the decoder substitutes it for invalid
// escapes such as lone surrogates, which other parsers handle differently.
func ScalarArgs(raw []byte) (map[string]string, error) {
	// Trim only JSON whitespace, not Unicode whitespace or a BOM.
	for len(raw) > 0 && isJSONSpace(raw[0]) {
		raw = raw[1:]
	}
	for len(raw) > 0 && isJSONSpace(raw[len(raw)-1]) {
		raw = raw[:len(raw)-1]
	}
	if len(raw) == 0 {
		return map[string]string{}, nil
	}
	if len(raw) > 1024*1024 {
		return nil, errArgsTooLarge
	}
	if !utf8.Valid(raw) {
		return nil, errArgsInvalidUTF8
	}

	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()

	tok, err := dec.Token()
	if err != nil {
		return nil, errArgsSyntax
	}
	if d, ok := tok.(json.Delim); !ok || d != '{' {
		return nil, errArgsNotObject
	}

	out := make(map[string]string)
	var seenKeys []string

	// More reports false at '}' and on a syntax error; the closing Token
	// below tells the two apart.
	for dec.More() {
		tok, err := dec.Token()
		if err != nil {
			return nil, errArgsSyntax
		}
		k, ok := tok.(string)
		if !ok {
			return nil, errArgsSyntax
		}
		if err := validateKey(k); err != nil {
			return nil, err
		}
		if len(seenKeys) == 256 {
			return nil, errArgsTooManyKeys
		}
		for _, prev := range seenKeys {
			if strings.EqualFold(prev, k) {
				return nil, errArgsDuplicateKey
			}
		}
		seenKeys = append(seenKeys, k)

		valTok, err := dec.Token()
		if err != nil {
			return nil, errArgsSyntax
		}
		switch v := valTok.(type) {
		case string:
			if err := validateValue(v); err != nil {
				return nil, err
			}
			out[k] = v
		case json.Number:
			canonical, err := canonicalNumber(v.String())
			if err != nil {
				return nil, err
			}
			out[k] = canonical
		case bool:
			out[k] = strconv.FormatBool(v)
		case nil:
			// null is omitted.
		case json.Delim:
			if v != '[' && v != '{' {
				return nil, errArgsSyntax
			}
			if err := skipValue(dec); err != nil {
				return nil, err
			}
		default:
			return nil, errArgsSyntax
		}
	}

	tok, err = dec.Token()
	if err != nil {
		return nil, errArgsSyntax
	}
	if d, ok := tok.(json.Delim); !ok || d != '}' {
		return nil, errArgsSyntax
	}

	if _, err := dec.Token(); !errors.Is(err, io.EOF) {
		return nil, errArgsTrailingData
	}
	return out, nil
}

// validateKey rejects every C0 control character, U+007F and U+FFFD.
func validateKey(s string) error {
	for _, r := range s {
		if r <= 0x1F || r == 0x7F || r == utf8.RuneError {
			return errArgsKeyChar
		}
	}
	return nil
}

// validateValue rejects C0 control characters other than tab, LF and CR,
// U+007F and U+FFFD.
func validateValue(s string) error {
	for _, r := range s {
		if r == '\t' || r == '\n' || r == '\r' {
			continue
		}
		if r <= 0x1F || r == 0x7F || r == utf8.RuneError {
			return errArgsValueChar
		}
	}
	return nil
}

// skipValue consumes the rest of an array or object whose opening delimiter
// the caller already read. The decoder guarantees balanced delimiters, so one
// depth counter over both kinds suffices.
func skipValue(dec *json.Decoder) error {
	depth := 1
	for depth > 0 {
		tok, err := dec.Token()
		if err != nil {
			return errArgsSyntax
		}
		switch tok {
		case json.Delim('['), json.Delim('{'):
			depth++
		case json.Delim(']'), json.Delim('}'):
			depth--
		}
	}
	return nil
}

// canonicalNumber renders a JSON number literal exactly: integers without
// exponent or fraction, other values as the shortest exact decimal. Literals
// are at most 64 bytes with an exponent of at most 400 in magnitude, so a
// fraction has at most 64+400 decimal places and FloatString(500) is exact.
func canonicalNumber(lit string) (string, error) {
	if len(lit) > 64 {
		return "", errArgsNumberTooLong
	}
	if idx := strings.IndexAny(lit, "eE"); idx >= 0 {
		exp := strings.TrimLeft(lit[idx+1:], "+-")
		n := 0
		for _, ch := range exp {
			if ch < '0' || ch > '9' {
				return "", errArgsNumber
			}
			n = n*10 + int(ch-'0')
			if n > 400 {
				return "", errArgsExponent
			}
		}
	}

	r, ok := new(big.Rat).SetString(lit)
	if !ok {
		return "", errArgsNumber
	}
	if r.IsInt() {
		return r.Num().String(), nil
	}
	s := r.FloatString(500)
	s = strings.TrimRight(s, "0")
	return strings.TrimSuffix(s, "."), nil
}

// maxArgNameLen bounds a policy argument name. Call arguments are bounded too
// (the proxy refuses long keys), so a longer name could never match.
const maxArgNameLen = 128

// validArgName allows printable ASCII only: the policy compares names with the
// call's top-level keys, and a name with a control or non-ASCII character is
// either a typo or an attempt to hide a rule behind an invisible difference.
func validArgName(n string) bool {
	if n == "" || len(n) > maxArgNameLen {
		return false
	}
	for i := 0; i < len(n); i++ {
		if n[i] < 0x20 || n[i] >= 0x7f {
			return false
		}
	}
	return true
}
