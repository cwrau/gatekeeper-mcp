package remoteproxy

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const maxTokenLen = 256

type EnrollResult struct {
	Host      string `json:"host"`
	URL       string `json:"url"`
	PublicKey string `json:"public_key"`
}

func Enroll(ctx context.Context, hc *http.Client, rawURL, token, host, stateDir string) (EnrollResult, error) {
	switch {
	case !hostproto.ValidHostName(host):
		return EnrollResult{}, errors.New("invalid host name")
	case token == "" || len(token) > maxTokenLen:
		return EnrollResult{}, errors.New("invalid token")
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
	pub, priv, err := generateKey()
	if err != nil {
		return EnrollResult{}, fmt.Errorf("generate key: %w", err)
	}
	if err := saveIdentity(stateDir, Identity{Host: host, URL: base, Key: priv}); err != nil {
		return EnrollResult{}, err
	}
	pubB64 := base64.StdEncoding.EncodeToString(pub)
	if err := postEnroll(ctx, hc, base, hostproto.EnrollRequest{Host: host, Token: token, PubKey: pubB64}); err != nil {
		removeIdentity(stateDir)
		return EnrollResult{}, err
	}
	return EnrollResult{Host: host, URL: base, PublicKey: pubB64}, nil
}

func postEnroll(ctx context.Context, hc *http.Client, base string, req hostproto.EnrollRequest) error {
	if hc == nil {
		hc = defaultHTTPClient()
	}
	hc = noRedirects(hc)
	body, err := json.Marshal(req)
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
	resp, err := hc.Do(r)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return ErrUnreachable
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<16))
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("enrollment refused (HTTP %d)", resp.StatusCode)
	}
	return nil
}
