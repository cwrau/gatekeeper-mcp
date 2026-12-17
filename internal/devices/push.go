package devices

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"strings"
	"syscall"
	"time"
)

const (
	maxEndpoint  = 1024
	authSecretB  = 16
	uaPublicB    = 65
	recordSize   = 4096
	pushTimeout  = 10 * time.Second
	pushTTL      = "600"
	maxPushReply = 16 << 10
)

var (
	ErrBadPush   = errors.New("push: the endpoint must be an https URL and the keys a P-256 point (65 bytes) and a 16-byte auth secret")
	ErrPushGone  = errors.New("push: the push endpoint is gone")
	errBlockedIP = errors.New("push: the endpoint resolves to a loopback, link-local or unspecified address")
)

type PushTarget struct {
	Endpoint string
	P256DH   []byte
	Auth     []byte
}

func ValidatePushTarget(p PushTarget) error {
	if len(p.Endpoint) == 0 || len(p.Endpoint) > maxEndpoint || len(p.Auth) != authSecretB || len(p.P256DH) != uaPublicB {
		return ErrBadPush
	}
	u, err := url.Parse(p.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Fragment != "" || u.Opaque != "" {
		return ErrBadPush
	}
	if strings.ContainsAny(p.Endpoint, " \t\r\n") {
		return ErrBadPush
	}
	if ip, err := netip.ParseAddr(strings.Trim(u.Hostname(), "[]")); err == nil && blockedAddr(ip) {
		return ErrBadPush
	}
	if _, err := ecdh.P256().NewPublicKey(p.P256DH); err != nil {
		return ErrBadPush
	}
	return nil
}

func blockedAddr(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() || ip.IsInterfaceLocalMulticast()
}

func Encrypt(p PushTarget, plaintext []byte) ([]byte, error) {
	as, err := ecdh.P256().GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, err
	}
	return encrypt(p, plaintext, as, salt)
}

func encrypt(p PushTarget, plaintext []byte, as *ecdh.PrivateKey, salt []byte) ([]byte, error) {
	if len(plaintext)+17+86 > recordSize {
		return nil, errors.New("push: payload too large")
	}
	ua, err := ecdh.P256().NewPublicKey(p.P256DH)
	if err != nil || len(p.Auth) != authSecretB {
		return nil, ErrBadPush
	}
	secret, err := as.ECDH(ua)
	if err != nil {
		return nil, err
	}
	asPub := as.PublicKey().Bytes()
	keyInfo := append(append([]byte("WebPush: info\x00"), p.P256DH...), asPub...)
	ikm, err := hkdf.Key(sha256.New, secret, p.Auth, string(keyInfo), 32)
	if err != nil {
		return nil, err
	}
	prk, err := hkdf.Extract(sha256.New, ikm, salt)
	if err != nil {
		return nil, err
	}
	cek, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: aes128gcm\x00", 16)
	if err != nil {
		return nil, err
	}
	nonce, err := hkdf.Expand(sha256.New, prk, "Content-Encoding: nonce\x00", 12)
	if err != nil {
		return nil, err
	}
	block, err := aes.NewCipher(cek)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	var out bytes.Buffer
	out.Write(salt)
	_ = binary.Write(&out, binary.BigEndian, uint32(recordSize))
	if len(asPub) != uaPublicB {
		return nil, ErrBadPush
	}
	out.WriteByte(uaPublicB)
	out.Write(asPub)
	out.Write(gcm.Seal(nil, nonce, append(append([]byte{}, plaintext...), 0x02), nil))
	return out.Bytes(), nil
}

type WebPush struct {
	Client *http.Client
}

func pushDialer() *net.Dialer {
	return &net.Dialer{
		Timeout: pushTimeout,
		Control: func(_, address string, _ syscall.RawConn) error {
			ap, err := netip.ParseAddrPort(address)
			if err != nil || blockedAddr(ap.Addr()) {
				return errBlockedIP
			}
			return nil
		},
	}
}

func NewWebPush() *WebPush {
	d := pushDialer()
	return &WebPush{Client: &http.Client{
		Timeout: pushTimeout,
		Transport: &http.Transport{
			Proxy:                  nil,
			DialContext:            d.DialContext,
			ForceAttemptHTTP2:      true,
			TLSHandshakeTimeout:    pushTimeout,
			ResponseHeaderTimeout:  pushTimeout,
			MaxResponseHeaderBytes: 16 << 10,
			IdleConnTimeout:        90 * time.Second,
		},
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}}
}

func (w *WebPush) Send(ctx context.Context, p PushTarget, payload []byte) error {
	if err := ValidatePushTarget(p); err != nil {
		return err
	}
	return w.send(ctx, p, payload)
}

func (w *WebPush) send(ctx context.Context, p PushTarget, payload []byte) error {
	body, err := Encrypt(p, payload)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, p.Endpoint, bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Encoding", "aes128gcm")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("TTL", pushTTL)
	req.Header.Set("Urgency", "high")
	resp, err := w.Client.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, maxPushReply))
	if resp.StatusCode == http.StatusNotFound || resp.StatusCode == http.StatusGone {
		return fmt.Errorf("%w (%d)", ErrPushGone, resp.StatusCode)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		return fmt.Errorf("push: the push server answered %d", resp.StatusCode)
	}
	return nil
}
