package pgpsig

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha1" //nolint:gosec // OpenPGP v4 fingerprints are SHA-1 by definition
	"crypto/sha512"
	"encoding/base64"
	"encoding/binary"
	"errors"
	"fmt"
	"strings"
	"time"
)

const (
	AlgoEdDSA      = 22
	HashSHA512     = 10
	FingerprintLen = 20
	DigestLen      = sha512.Size
	SignatureLen   = ed25519.SignatureSize

	tagSignature    = 2
	tagPublicKey    = 6
	tagPublicSubkey = 14
	sigBinary       = 0x00
	subCreated      = 2
	subIssuer       = 16
	subIssuerFpr    = 33
	hashedLen       = 4 + 2 + (2 + 1 + FingerprintLen) + (2 + 4)
)

var (
	ErrBadSignature = errors.New("the signature does not verify")
	ErrNotFound     = errors.New("no ed25519 signing key with that fingerprint")

	oidEd25519 = []byte{0x2B, 0x06, 0x01, 0x04, 0x01, 0xDA, 0x47, 0x0F, 0x01}
)

type Key struct {
	Fingerprint []byte
	Public      ed25519.PublicKey
}

func (k Key) valid() error {
	if len(k.Fingerprint) != FingerprintLen || len(k.Public) != ed25519.PublicKeySize {
		return errors.New("invalid signing key")
	}
	return nil
}

func Hashed(fpr []byte, created time.Time) ([]byte, error) {
	if len(fpr) != FingerprintLen {
		return nil, errors.New("the fingerprint must have 20 bytes")
	}
	t := created.Unix()
	if t <= 0 || t > 0xFFFFFFFF {
		return nil, errors.New("the creation time is out of range")
	}
	h := make([]byte, 0, hashedLen)
	h = append(h, 4, sigBinary, AlgoEdDSA, HashSHA512)
	h = binary.BigEndian.AppendUint16(h, uint16(hashedLen-6))
	h = append(h, 1+1+FingerprintLen, subIssuerFpr, 4)
	h = append(h, fpr...)
	h = append(h, 5, subCreated)
	h = binary.BigEndian.AppendUint32(h, uint32(t))
	return h, nil
}

func Digest(payload, hashed []byte) []byte {
	d := sha512.New()
	d.Write(payload)
	d.Write(hashed)
	trailer := []byte{4, 0xFF}
	trailer = binary.BigEndian.AppendUint32(trailer, uint32(len(hashed))) //nolint:gosec // hashed is a few dozen bytes
	d.Write(trailer)
	return d.Sum(nil)
}

func Created(hashed []byte) time.Time {
	return time.Unix(int64(binary.BigEndian.Uint32(hashed[len(hashed)-4:])), 0)
}

func Assemble(k Key, hashed, payload, sig []byte) (string, error) {
	if err := k.valid(); err != nil {
		return "", err
	}
	if len(hashed) != hashedLen {
		return "", errors.New("the hashed part does not belong to this key")
	}
	want, err := Hashed(k.Fingerprint, Created(hashed))
	if err != nil || !bytes.Equal(want, hashed) {
		return "", errors.New("the hashed part does not belong to this key")
	}
	d := Digest(payload, hashed)
	if len(sig) != SignatureLen || !ed25519.Verify(k.Public, d, sig) {
		return "", ErrBadSignature
	}
	body := make([]byte, 0, 128)
	body = append(body, hashed...)
	body = append(body, 0, 10, 9, subIssuer)
	body = append(body, k.Fingerprint[FingerprintLen-8:]...)
	body = append(body, d[:2]...)
	body = append(body, mpi(sig[:32])...)
	body = append(body, mpi(sig[32:])...)
	if len(body) >= 192 {
		return "", ErrBadSignature
	}
	pkt := append([]byte{0xC0 | tagSignature, byte(len(body))}, body...) //nolint:gosec // length checked below 192 above
	return armor(pkt), nil
}

func SignedCommit(payload []byte, armor string) ([]byte, error) {
	i := bytes.Index(payload, []byte("\n\n"))
	if i < 0 {
		return nil, errors.New("the commit has no message separator")
	}
	var b bytes.Buffer
	b.Write(payload[:i+1])
	b.WriteString("gpgsig ")
	b.WriteString(strings.ReplaceAll(strings.TrimSuffix(armor, "\n"), "\n", "\n "))
	b.WriteByte('\n')
	b.Write(payload[i+1:])
	return b.Bytes(), nil
}

func CommitID(object []byte) string {
	h := sha1.New() //nolint:gosec // git object ids of SHA-1 repositories
	fmt.Fprintf(h, "commit %d\x00", len(object))
	h.Write(object)
	return fmt.Sprintf("%x", h.Sum(nil))
}

func StatusLine(fpr []byte, created time.Time) string {
	return fmt.Sprintf("[GNUPG:] SIG_CREATED D %d %d 00 %d %X\n", AlgoEdDSA, HashSHA512, created.Unix(), fpr)
}

func mpi(b []byte) []byte {
	b = bytes.TrimLeft(b, "\x00")
	bits := 0
	if len(b) > 0 {
		bits = 8*len(b) - leadingZeros(b[0])
	}
	return append([]byte{byte(bits >> 8), byte(bits)}, b...)
}

func leadingZeros(x byte) int {
	n := 0
	for mask := byte(0x80); mask != 0 && x&mask == 0; mask >>= 1 {
		n++
	}
	return n
}

func crc24(b []byte) uint32 {
	crc := uint32(0xB704CE)
	for _, c := range b {
		crc ^= uint32(c) << 16
		for range 8 {
			crc <<= 1
			if crc&0x1000000 != 0 {
				crc ^= 0x1864CFB
			}
		}
	}
	return crc & 0xFFFFFF
}

func armor(pkt []byte) string {
	enc := base64.StdEncoding.EncodeToString(pkt)
	var s strings.Builder
	s.WriteString("-----BEGIN PGP SIGNATURE-----\n\n")
	for len(enc) > 64 {
		s.WriteString(enc[:64])
		s.WriteByte('\n')
		enc = enc[64:]
	}
	s.WriteString(enc)
	s.WriteByte('\n')
	c := crc24(pkt)
	s.WriteByte('=')
	s.WriteString(base64.StdEncoding.EncodeToString([]byte{byte(c >> 16), byte(c >> 8), byte(c)})) //nolint:gosec // crc24 is 24 bits, bytes are taken on purpose
	s.WriteByte('\n')
	s.WriteString("-----END PGP SIGNATURE-----\n")
	return s.String()
}

type packet struct {
	tag  int
	body []byte
}

func packets(b []byte) ([]packet, error) {
	var out []packet
	for len(b) > 0 {
		h := b[0]
		if h&0x80 == 0 {
			return nil, errors.New("not an OpenPGP packet")
		}
		var tag, n, hl int
		if h&0x40 != 0 {
			tag = int(h & 0x3F)
			if len(b) < 2 {
				return nil, errors.New("truncated packet header")
			}
			switch l := int(b[1]); {
			case l < 192:
				n, hl = l, 2
			case l < 224:
				if len(b) < 3 {
					return nil, errors.New("truncated packet header")
				}
				n, hl = (l-192)<<8+int(b[2])+192, 3
			case l == 255:
				if len(b) < 6 {
					return nil, errors.New("truncated packet header")
				}
				n, hl = int(binary.BigEndian.Uint32(b[2:6])), 6
			default:
				return nil, errors.New("partial body lengths are not supported")
			}
		} else {
			tag = int(h>>2) & 0x0F
			switch h & 3 {
			case 0:
				if len(b) < 2 {
					return nil, errors.New("truncated packet header")
				}
				n, hl = int(b[1]), 2
			case 1:
				if len(b) < 3 {
					return nil, errors.New("truncated packet header")
				}
				n, hl = int(binary.BigEndian.Uint16(b[1:3])), 3
			case 2:
				if len(b) < 5 {
					return nil, errors.New("truncated packet header")
				}
				n, hl = int(binary.BigEndian.Uint32(b[1:5])), 5
			default:
				return nil, errors.New("indeterminate packet lengths are not supported")
			}
		}
		if n < 0 || len(b) < hl+n {
			return nil, errors.New("truncated packet")
		}
		out = append(out, packet{tag: tag, body: b[hl : hl+n]})
		b = b[hl+n:]
	}
	return out, nil
}

func fingerprint(pubBody []byte) []byte {
	h := sha1.New()                                                    //nolint:gosec // OpenPGP v4 fingerprints are SHA-1 by definition
	h.Write([]byte{0x99, byte(len(pubBody) >> 8), byte(len(pubBody))}) //nolint:gosec // callers pass key packets below 64 KiB
	h.Write(pubBody)
	return h.Sum(nil)
}

func ed25519Point(body []byte) (ed25519.PublicKey, bool) {
	if len(body) < 6 || body[0] != 4 || body[5] != AlgoEdDSA {
		return nil, false
	}
	rest := body[6:]
	if len(rest) < 1+len(oidEd25519) || int(rest[0]) != len(oidEd25519) || !bytes.Equal(rest[1:1+len(oidEd25519)], oidEd25519) {
		return nil, false
	}
	m := rest[1+len(oidEd25519):]
	if len(m) != 2+1+ed25519.PublicKeySize || m[0] != 0x01 || m[1] != 0x07 || m[2] != 0x40 {
		return nil, false
	}
	return ed25519.PublicKey(bytes.Clone(m[3:])), true
}

func FindKey(exported, fpr []byte) (Key, error) {
	pkts, err := packets(exported)
	if err != nil {
		return Key{}, err
	}
	for _, p := range pkts {
		if p.tag != tagPublicKey && p.tag != tagPublicSubkey {
			continue
		}
		if !bytes.Equal(fingerprint(p.body), fpr) {
			continue
		}
		if pub, ok := ed25519Point(p.body); ok {
			return Key{Fingerprint: bytes.Clone(fpr), Public: pub}, nil
		}
	}
	return Key{}, ErrNotFound
}
