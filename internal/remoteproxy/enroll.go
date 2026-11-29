package remoteproxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const maxTokenLen = 256

var ErrServerKeyMismatch = errors.New("server key does not match the expected fingerprint")

type EnrollResult struct {
	Host            string `json:"host"`
	URL             string `json:"url"`
	PublicKey       string `json:"public_key"`
	ServerKeySHA256 string `json:"server_key_sha256"`
}

func validFingerprint(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s
}

func Enroll(ctx context.Context, hc *http.Client, rawURL, token, host, stateDir, serverKeySHA256 string) (EnrollResult, error) {
	switch {
	case !hostproto.ValidHostName(host):
		return EnrollResult{}, errors.New("invalid host name")
	case token == "" || len(token) > maxTokenLen:
		return EnrollResult{}, errors.New("invalid token")
	case !validFingerprint(serverKeySHA256):
		return EnrollResult{}, errors.New("invalid server key fingerprint: expected 64 lowercase hex characters")
	}
	base, err := ValidateURL(rawURL)
	if err != nil {
		return EnrollResult{}, err
	}
	if err := ensureDir(stateDir); err != nil {
		return EnrollResult{}, err
	}
	for _, n := range []string{KeyFile, IdentityFile} {
		if _, err := os.Lstat(filepath.Join(stateDir, n)); err == nil {
			return EnrollResult{}, ErrExists
		}
	}
	serverKey, err := fetchServerKey(ctx, hc, base, serverKeySHA256)
	if err != nil {
		return EnrollResult{}, err
	}
	pub, priv, err := generateKey()
	if err != nil {
		return EnrollResult{}, fmt.Errorf("generate key: %w", err)
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := postEnroll(ctx, hc, base, hostproto.EnrollRequest{Host: host, Token: token, PubKey: pubB64}, serverKey); err != nil {
		return EnrollResult{}, err
	}
	if err := saveIdentity(stateDir, Identity{Host: host, URL: base, Key: priv, ServerKey: serverKey}); err != nil {
		return EnrollResult{}, err
	}
	return EnrollResult{Host: host, URL: base, PublicKey: pubB64, ServerKeySHA256: serverKeySHA256}, nil
}

func newNonce() (string, error) {
	nonce := make([]byte, 16)
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return hex.EncodeToString(nonce), nil
}

func readBounded(resp *http.Response) ([]byte, error) {
	data, err := io.ReadAll(io.LimitReader(resp.Body, 1<<16+1))
	if err != nil || len(data) > 1<<16 {
		return nil, ErrUnreachable
	}
	return data, nil
}

func parseServerKey(data []byte) (ed25519.PublicKey, error) {
	var out hostauth.EnrollResponse
	if json.Unmarshal(data, &out) != nil {
		return nil, ErrUnverified
	}
	raw, err := base64.StdEncoding.DecodeString(out.ServerKey)
	if err != nil || len(raw) != ed25519.PublicKeySize {
		return nil, ErrUnverified
	}
	return ed25519.PublicKey(raw), nil
}

func fetchServerKey(ctx context.Context, hc *http.Client, base, wantFingerprint string) (ed25519.PublicKey, error) {
	if hc == nil {
		hc = defaultHTTPClient()
	}
	hc = noRedirects(hc)
	nonce, err := newNonce()
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodGet, base+hostproto.PathServerKey+"?nonce="+nonce, nil)
	if err != nil {
		return nil, err
	}
	resp, err := hc.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		return nil, ErrUnreachable
	}
	defer resp.Body.Close()
	data, err := readBounded(resp)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server key request refused (HTTP %d)", resp.StatusCode)
	}
	serverKey, err := parseServerKey(data)
	if err != nil {
		return nil, err
	}
	if hostauth.Fingerprint(serverKey) != wantFingerprint {
		return nil, ErrServerKeyMismatch
	}
	sigs := resp.Header.Values(hostauth.HeaderRespSig)
	if len(sigs) != 1 || hostauth.VerifyServerKey(serverKey, nonce, data, sigs[0]) != nil {
		return nil, ErrUnverified
	}
	return serverKey, nil
}

func postEnroll(ctx context.Context, hc *http.Client, base string, req hostproto.EnrollRequest, serverKey ed25519.PublicKey) error {
	if hc == nil {
		hc = defaultHTTPClient()
	}
	hc = noRedirects(hc)
	body, err := json.Marshal(req)
	if err != nil {
		return err
	}
	nonce, err := newNonce()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	r, err := http.NewRequestWithContext(ctx, http.MethodPost, base+hostproto.PathEnroll, bytes.NewReader(body))
	if err != nil {
		return err
	}
	r.Header.Set("Content-Type", "application/json")
	r.Header.Set(hostauth.HeaderHost, req.Host)
	r.Header.Set(hostauth.HeaderNonce, nonce)
	resp, err := hc.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrUnreachable
	}
	defer resp.Body.Close()
	data, err := readBounded(resp)
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("enrollment refused (HTTP %d)", resp.StatusCode)
	}
	got, err := parseServerKey(data)
	if err != nil {
		return err
	}
	if !got.Equal(serverKey) {
		return ErrServerKeyMismatch
	}
	sigs := resp.Header.Values(hostauth.HeaderRespSig)
	if len(sigs) != 1 || hostauth.VerifyResponse(serverKey, r, resp.StatusCode, data, sigs[0]) != nil {
		return ErrUnverified
	}
	return nil
}
