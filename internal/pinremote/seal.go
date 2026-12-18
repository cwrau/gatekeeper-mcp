package pinremote

import (
	"bytes"
	"crypto/ecdh"
	"crypto/hpke"
	"encoding/binary"
	"errors"
	"time"
	"unicode/utf8"
)

const (
	Info   = "gatekeeper pin v1"
	PadLen = 128
	MaxPIN = PadLen - 1
)

var ErrBadSeal = errors.New("the sealed PIN does not open for this request")

func suite() (hpke.KDF, hpke.AEAD) { return hpke.HKDFSHA256(), hpke.ChaCha20Poly1305() }

func BindInfo(id, serial, fingerprint string, content []byte, device string, expires time.Time) []byte {
	b := []byte(Info)
	for _, f := range [][]byte{[]byte(id), []byte(serial), []byte(fingerprint), content, []byte(device), []byte(expires.UTC().Format(time.RFC3339))} {
		b = binary.BigEndian.AppendUint16(b, uint16(len(f))) //nolint:gosec // every field is bounded far below 64 KiB by the request checks
		b = append(b, f...)
	}
	return b
}

func pad(pin []byte) ([]byte, error) {
	if len(pin) == 0 || len(pin) > MaxPIN || bytes.IndexByte(pin, 0) >= 0 || !utf8.Valid(pin) {
		return nil, errors.New("the PIN must be 1 to 127 bytes of UTF-8 without NUL")
	}
	out := make([]byte, PadLen)
	copy(out, pin)
	return out, nil
}

func unpad(p []byte) ([]byte, error) {
	if len(p) != PadLen {
		return nil, ErrBadSeal
	}
	n := bytes.IndexByte(p, 0)
	if n <= 0 {
		return nil, ErrBadSeal
	}
	for _, c := range p[n:] {
		if c != 0 {
			return nil, ErrBadSeal
		}
	}
	if !utf8.Valid(p[:n]) {
		return nil, ErrBadSeal
	}
	return bytes.Clone(p[:n]), nil
}

func Seal(pub *ecdh.PublicKey, pin, info []byte) (enc, ct []byte, err error) {
	pt, err := pad(pin)
	if err != nil {
		return nil, nil, err
	}
	defer clear(pt)
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, nil, err
	}
	kdf, aead := suite()
	enc, s, err := hpke.NewSender(pk, kdf, aead, info)
	if err != nil {
		return nil, nil, err
	}
	ct, err = s.Seal(nil, pt)
	return enc, ct, err
}

func Open(priv *ecdh.PrivateKey, enc, ct, info []byte) ([]byte, error) {
	k, err := hpke.NewDHKEMPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	kdf, aead := suite()
	r, err := hpke.NewRecipient(enc, k, kdf, aead, info)
	if err != nil {
		return nil, ErrBadSeal
	}
	pt, err := r.Open(nil, ct)
	if err != nil {
		return nil, ErrBadSeal
	}
	defer clear(pt)
	return unpad(pt)
}
