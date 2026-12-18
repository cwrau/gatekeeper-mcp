package pinremote

import (
	"bytes"
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"testing"
	"time"
)

func unhex(t *testing.T, s string) []byte {
	t.Helper()
	b, err := hex.DecodeString(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

const (
	vecSK   = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20"
	vecPK   = "07a37cbc142093c8b755dc1b10e86cb426374ad16aa853ed0bdfc0b2b86d1c7c"
	vecInfo = "676174656b65657065722070696e207631000c303132333435363738396162002044323736303030313234303130333034303030363132333435363738303030300028333631374535374141344237434433363337413933444344383045433939413746394231424246370020abababababababababababababababababababababababababababababababab000570686f6e650014323032362d31322d31375432323a31353a32395a"
	vecEnc  = "0b0cffd8c906a29d9c02edbfa786fcf6b3053904afdb957cde973331161c786e"
	vecCT   = "60067a750b1f1ead42f0a10dffbc6cb8cd452f0baa806bd281a2f5192c829b24398c4ad12a1c9d9e6b95891822dcee9bee814761486aea4fd95450c3e3420b73772e3908c245651f8bce2bed14d963451d9aba6292df3056f878960a94e78b83339e799ef8745de88b4fc80ba840e3b13d239ce18d51176334bf90065fbc0a9ebd82a1786d838f13cd85416ecb7d8aac"
)

func TestVectorSharedWithTheApp(t *testing.T) {
	sk, err := ecdh.X25519().NewPrivateKey(unhex(t, vecSK))
	if err != nil {
		t.Fatal(err)
	}
	if hex.EncodeToString(sk.PublicKey().Bytes()) != vecPK {
		t.Fatal("public key")
	}
	content := bytes.Repeat([]byte{0xAB}, 32)
	info := BindInfo("0123456789ab", "D2760001240103040006123456780000", "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7", content, "phone", time.Unix(1797545729, 0))
	if hex.EncodeToString(info) != vecInfo {
		t.Fatalf("info %x", info)
	}
	pin, err := Open(sk, unhex(t, vecEnc), unhex(t, vecCT), info)
	if err != nil || string(pin) != "pä$wörd€" {
		t.Fatalf("open %q %v", pin, err)
	}
	if len(unhex(t, vecCT)) != PadLen+16 {
		t.Fatal("the ciphertext must not reveal the PIN length")
	}
}

func TestSealOpenBindsTheInfo(t *testing.T) {
	sk, _ := ecdh.X25519().GenerateKey(rand.Reader)
	aad := BindInfo("aaaaaaaaaaaa", "1", "F", []byte{1}, "phone", time.Unix(0, 0))
	enc, ct, err := Seal(sk.PublicKey(), []byte("123456"), aad)
	if err != nil {
		t.Fatal(err)
	}
	if pin, err := Open(sk, enc, ct, aad); err != nil || string(pin) != "123456" {
		t.Fatalf("%q %v", pin, err)
	}
	for _, other := range [][]byte{
		BindInfo("aaaaaaaaaaab", "1", "F", []byte{1}, "phone", time.Unix(0, 0)),
		BindInfo("aaaaaaaaaaaa", "2", "F", []byte{1}, "phone", time.Unix(0, 0)),
		BindInfo("aaaaaaaaaaaa", "1", "F", []byte{2}, "phone", time.Unix(0, 0)),
		BindInfo("aaaaaaaaaaaa", "1", "F", []byte{1}, "tablet", time.Unix(0, 0)),
		BindInfo("aaaaaaaaaaaa", "1", "F", []byte{1}, "phone", time.Unix(1, 0)),
		BindInfo("aaaaaaaaaaa", "a1", "F", []byte{1}, "phone", time.Unix(0, 0)),
	} {
		if _, err := Open(sk, enc, ct, other); !errors.Is(err, ErrBadSeal) {
			t.Fatalf("opened with other AAD %x: %v", other, err)
		}
	}
	other, _ := ecdh.X25519().GenerateKey(rand.Reader)
	if _, err := Open(other, enc, ct, aad); !errors.Is(err, ErrBadSeal) {
		t.Fatalf("other key: %v", err)
	}
	for _, bad := range [][]byte{nil, []byte("a\x00b"), bytes.Repeat([]byte("x"), 128), {0xff}} {
		if _, _, err := Seal(sk.PublicKey(), bad, aad); err == nil {
			t.Fatalf("sealed %q", bad)
		}
	}
}

func TestUnpadIsStrict(t *testing.T) {
	ok := make([]byte, PadLen)
	copy(ok, "1234")
	if p, err := unpad(ok); err != nil || string(p) != "1234" {
		t.Fatal(p, err)
	}
	trailing := bytes.Clone(ok)
	trailing[100] = 1
	for _, bad := range [][]byte{make([]byte, PadLen), trailing, ok[:PadLen-1], bytes.Repeat([]byte("x"), PadLen)} {
		if _, err := unpad(bad); err == nil {
			t.Fatalf("unpadded %q", bad)
		}
	}
}
