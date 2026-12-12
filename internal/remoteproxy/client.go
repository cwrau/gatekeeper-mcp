package remoteproxy

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

var (
	ErrUnreachable = errors.New("main gatekeeper unreachable, retry later")
	ErrPollTimeout = errors.New("main gatekeeper did not finish the call in time")
	ErrUnverified  = errors.New("main gatekeeper response could not be verified")
)

type StatusError struct {
	Code    int
	Message string
}

func (e *StatusError) Error() string {
	if e.Message == "" {
		return fmt.Sprintf("main gatekeeper answered HTTP %d", e.Code)
	}
	return fmt.Sprintf("main gatekeeper answered HTTP %d: %s", e.Code, e.Message)
}

const (
	maxResponseBytes    = 4<<20 + 64<<10
	requestTimeout      = 30 * time.Second
	commitTimeout       = 110 * time.Second
	chunkTimeout        = 10 * time.Minute
	defaultPollDeadline = 12 * time.Minute
	maxServerMessage    = 500
)

func serverMessage(data []byte) string {
	var e struct {
		Error string `json:"error"`
	}
	if json.Unmarshal(data, &e) != nil {
		return ""
	}
	msg := strings.Map(func(r rune) rune {
		if r == utf8.RuneError || unicode.IsControl(r) {
			return '?'
		}
		return r
	}, e.Error)
	if r := []rune(msg); len(r) > maxServerMessage {
		msg = string(r[:maxServerMessage])
	}
	return strings.TrimSpace(msg)
}

func noRedirects(hc *http.Client) *http.Client {
	c := *hc
	c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	return &c
}

func defaultHTTPClient() *http.Client {
	return &http.Client{Transport: &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:   10 * time.Second,
		ResponseHeaderTimeout: 0,
		MaxIdleConnsPerHost:   2,
		IdleConnTimeout:       60 * time.Second,
	}}
}

type Client struct {
	BaseURL         string
	Signer          hostauth.Signer
	ServerKey       ed25519.PublicKey
	HTTP            *http.Client
	ChunkSize       int
	PollWait        time.Duration
	PollDeadline    time.Duration
	MinPollGap      time.Duration
	RetryBase       time.Duration
	RetryMax        time.Duration
	GetRetries      int
	MaxPollFailures int
	RequestTimeout  time.Duration
	CommitTimeout   time.Duration
	MaxDownload     int64
}

func NewClient(id Identity) *Client {
	return &Client{BaseURL: id.URL, Signer: hostauth.Signer{Host: id.Host, Key: id.Key}, ServerKey: id.ServerKey}
}

func (c *Client) httpc() *http.Client {
	if c.HTTP != nil {
		return noRedirects(c.HTTP)
	}
	return noRedirects(defaultHTTPClient())
}

func orDur(v, def time.Duration) time.Duration {
	if v > 0 {
		return v
	}
	return def
}

func orInt(v, def int) int {
	if v > 0 {
		return v
	}
	return def
}

func transient(code int) bool {
	switch code {
	case 502, 503, 504, 524, 530:
		return true
	}
	return false
}

func (c *Client) do(ctx context.Context, method, path string, body []byte, contentType string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, method, c.BaseURL+path, bytes.NewReader(body)) //nolint:gosec // BaseURL comes from the enrolled identity, checked by ValidateURL (https or loopback http); path is built from hostproto constants
	if err != nil {
		return nil, err
	}
	if contentType != "" {
		req.Header.Set("Content-Type", contentType)
	}
	c.Signer.Sign(req, body)
	resp, err := c.httpc().Do(req) //nolint:gosec // request URL is the ValidateURL-checked enrolled BaseURL plus a hostproto path; redirects are disabled
	if err != nil {
		if cerr := ctx.Err(); cerr != nil && errors.Is(cerr, context.Canceled) {
			return nil, cerr
		}
		return nil, ErrUnreachable
	}
	defer resp.Body.Close()
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
	if err != nil {
		return nil, ErrUnreachable
	}
	if len(data) > maxResponseBytes {
		return nil, errors.New("main gatekeeper response too large")
	}
	return c.classify(req, resp, data)
}

func (c *Client) classify(req *http.Request, resp *http.Response, data []byte) ([]byte, error) {
	signed, err := c.verified(req, resp, data)
	if err != nil {
		return nil, err
	}
	switch {
	case !signed && resp.StatusCode == http.StatusUnauthorized,
		!signed && resp.StatusCode >= 300 && resp.StatusCode < 400:
		return nil, &StatusError{Code: resp.StatusCode}
	case !signed && transient(resp.StatusCode):
		return nil, fmt.Errorf("%w (HTTP %d)", ErrUnreachable, resp.StatusCode)
	case !signed:
		return nil, ErrUnverified
	case resp.StatusCode/100 == 2:
		return data, nil
	}
	return nil, &StatusError{Code: resp.StatusCode, Message: serverMessage(data)}
}

func (c *Client) verified(req *http.Request, resp *http.Response, data []byte) (bool, error) {
	sigs := resp.Header.Values(hostauth.HeaderRespSig)
	if len(sigs) == 0 {
		if len(c.ServerKey) != ed25519.PublicKeySize {
			return false, ErrUnverified
		}
		return false, nil
	}
	if len(sigs) != 1 || hostauth.VerifyResponse(c.ServerKey, req, resp.StatusCode, data, sigs[0]) != nil {
		return false, ErrUnverified
	}
	return true, nil
}

func (c *Client) backoff(ctx context.Context, attempt int) error {
	d := orDur(c.RetryBase, time.Second) << min(attempt, 6)
	if m := orDur(c.RetryMax, 10*time.Second); d > m {
		d = m
	}
	select {
	case <-time.After(d):
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func retryable(err error) bool { return errors.Is(err, ErrUnreachable) }

func (c *Client) getRetry(ctx context.Context, path string, tries int) ([]byte, error) {
	var lastErr error
	for i := range tries {
		data, err := c.do(ctx, http.MethodGet, path, nil, "", orDur(c.RequestTimeout, requestTimeout))
		if err == nil {
			return data, nil
		}
		lastErr = err
		if !retryable(err) {
			return nil, err
		}
		if i < tries-1 {
			if berr := c.backoff(ctx, i); berr != nil {
				return nil, berr
			}
		}
	}
	return nil, lastErr
}

func marshalPlain(v any) ([]byte, error) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(v); err != nil {
		return nil, err
	}
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

func (c *Client) postJSON(ctx context.Context, path string, in any) ([]byte, error) {
	return c.postJSONTimeout(ctx, path, in, orDur(c.RequestTimeout, requestTimeout))
}

func (c *Client) postJSONTimeout(ctx context.Context, path string, in any, timeout time.Duration) ([]byte, error) {
	body, err := marshalPlain(in)
	if err != nil {
		return nil, err
	}
	return c.do(ctx, http.MethodPost, path, body, "application/json", timeout)
}

func decode(data []byte, out any) error {
	if err := json.Unmarshal(data, out); err != nil {
		return errors.New("main gatekeeper sent an invalid response")
	}
	return nil
}

func (c *Client) Upstreams(ctx context.Context, sessionID string) ([]hostproto.UpstreamInfo, error) {
	data, err := c.getRetry(ctx, hostproto.UpstreamsPath(sessionID), orInt(c.GetRetries, 3))
	if err != nil {
		return nil, err
	}
	var out hostproto.UpstreamsResponse
	if err := decode(data, &out); err != nil {
		return nil, err
	}
	return out.Upstreams, nil
}

func (c *Client) UpstreamTools(ctx context.Context, sessionID, name string) ([]hostproto.ToolInfo, error) {
	data, err := c.getRetry(ctx, hostproto.UpstreamToolsPath(sessionID, name), orInt(c.GetRetries, 2))
	if err != nil {
		return nil, err
	}
	var out hostproto.ToolsResponse
	if err := decode(data, &out); err != nil {
		return nil, err
	}
	return out.Tools, nil
}

func (c *Client) CreateSession(ctx context.Context, label, profile string, expiresIn time.Duration, upstreams ...string) (hostproto.SessionResponse, error) {
	req := hostproto.SessionRequest{Label: label, Profile: profile, Upstreams: upstreams}
	if expiresIn > 0 {
		req.ExpiresInSeconds = max(int64(expiresIn/time.Second), 1)
	}
	data, err := c.postJSON(ctx, hostproto.PathSessions, req)
	if err != nil {
		return hostproto.SessionResponse{}, err
	}
	var out hostproto.SessionResponse
	if err := decode(data, &out); err != nil {
		return hostproto.SessionResponse{}, err
	}
	if out.ID == "" {
		return hostproto.SessionResponse{}, errors.New("main gatekeeper sent an invalid response")
	}
	return out, nil
}

func (c *Client) DeleteSession(ctx context.Context, id string) error {
	_, err := c.do(ctx, http.MethodDelete, hostproto.SessionPath(id), nil, "", orDur(c.RequestTimeout, requestTimeout))
	var se *StatusError
	if errors.As(err, &se) && se.Code == http.StatusNotFound {
		return nil
	}
	return err
}

func (c *Client) Have(ctx context.Context, repoID, repoURL string) ([]string, error) {
	if !hostproto.ValidRepoID(repoID) {
		return nil, errors.New("invalid repo id")
	}
	data, err := c.getRetry(ctx, hostproto.HavePath(repoID, repoURL), orInt(c.GetRetries, 3))
	if err != nil {
		return nil, err
	}
	var out hostproto.HaveResponse
	if err := decode(data, &out); err != nil {
		return nil, err
	}
	return out.Tips, nil
}

func (c *Client) Upload(ctx context.Context, repoID, repoURL, bundlePath string) (string, error) {
	if !hostproto.ValidRepoID(repoID) {
		return "", errors.New("invalid repo id")
	}
	f, err := os.Open(bundlePath)
	if err != nil {
		return "", errors.New("cannot read the bundle")
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return "", errors.New("cannot read the bundle")
	}
	h := sha256.New()
	if _, err := io.Copy(h, f); err != nil {
		return "", errors.New("cannot read the bundle")
	}
	sum := hex.EncodeToString(h.Sum(nil))
	chunk := int64(orInt(c.ChunkSize, hostproto.ChunkSize))
	chunks := int((fi.Size() + chunk - 1) / chunk)

	data, err := c.postJSON(ctx, hostproto.UploadsPath(repoID, repoURL), struct{}{})
	if err != nil {
		return "", err
	}
	var created hostproto.UploadCreateResponse
	if err := decode(data, &created); err != nil {
		return "", err
	}
	if !hostproto.ValidUploadID(created.UploadID) {
		return "", errors.New("main gatekeeper sent an invalid response")
	}
	buf := make([]byte, min(chunk, fi.Size()))
	for n := range chunks {
		off := int64(n) * chunk
		size := min(chunk, fi.Size()-off)
		if _, err := f.ReadAt(buf[:size], off); err != nil {
			return "", errors.New("cannot read the bundle")
		}
		if err := c.putChunk(ctx, created.UploadID, n, buf[:size]); err != nil {
			return "", err
		}
	}
	if _, err := c.postJSONTimeout(ctx, hostproto.UploadCommitPath(created.UploadID), hostproto.UploadCommit{Chunks: chunks, SHA256: sum}, orDur(c.CommitTimeout, commitTimeout)); err != nil {
		return "", err
	}
	return created.UploadID, nil
}

func (c *Client) putChunk(ctx context.Context, uploadID string, n int, body []byte) error {
	tries := orInt(c.GetRetries, 3)
	var lastErr error
	for i := range tries {
		_, err := c.do(ctx, http.MethodPut, hostproto.ChunkPath(uploadID, n), body, "application/octet-stream", chunkTimeout)
		if err == nil {
			return nil
		}
		lastErr = err
		if !retryable(err) {
			return err
		}
		if i < tries-1 {
			if berr := c.backoff(ctx, i); berr != nil {
				return berr
			}
		}
	}
	return lastErr
}

func (c *Client) Call(ctx context.Context, session, tool string, args any) (string, time.Duration, error) {
	raw, err := marshalPlain(args)
	if err != nil {
		return "", 0, err
	}
	data, err := c.postJSON(ctx, hostproto.PathCalls, hostproto.CallRequest{Session: session, Tool: tool, Args: raw})
	if err != nil {
		return "", 0, err
	}
	var out hostproto.CallResponse
	if err := decode(data, &out); err != nil {
		return "", 0, err
	}
	if out.CallID == "" {
		return "", 0, errors.New("main gatekeeper sent an invalid response")
	}
	return out.CallID, time.Duration(max(out.DeadlineSeconds, 0)) * time.Second, nil
}

func (c *Client) Poll(ctx context.Context, callID string, deadline time.Duration) (hostproto.CallStatus, error) {
	ctx, cancel := context.WithTimeout(ctx, orDur(deadline, orDur(c.PollDeadline, defaultPollDeadline)))
	defer cancel()
	wait := orDur(c.PollWait, 45*time.Second)
	path := hostproto.CallPath(callID) + "?wait=" + strconv.Itoa(max(int(wait/time.Second), 1))
	maxFail := orInt(c.MaxPollFailures, 8)
	failures := 0
	for {
		start := time.Now()
		data, err := c.do(ctx, http.MethodGet, path, nil, "", wait+20*time.Second)
		switch {
		case err == nil:
			failures = 0
			var st hostproto.CallStatus
			if derr := decode(data, &st); derr != nil {
				return hostproto.CallStatus{}, derr
			}
			switch st.State {
			case hostproto.StateDone, hostproto.StateFailed:
				return st, nil
			case hostproto.StateRunning, hostproto.StateAwaitingApproval:
			default:
				return hostproto.CallStatus{}, errors.New("main gatekeeper sent an invalid response")
			}
			if gap := orDur(c.MinPollGap, 500*time.Millisecond) - time.Since(start); gap > 0 {
				select {
				case <-time.After(gap):
				case <-ctx.Done():
					return hostproto.CallStatus{}, pollErr(ctx)
				}
			}
		case retryable(err):
			failures++
			if failures >= maxFail {
				return hostproto.CallStatus{}, err
			}
			if berr := c.backoff(ctx, failures-1); berr != nil {
				return hostproto.CallStatus{}, pollErr(ctx)
			}
		default:
			if ctx.Err() != nil {
				return hostproto.CallStatus{}, pollErr(ctx)
			}
			return hostproto.CallStatus{}, err
		}
	}
}

func pollErr(ctx context.Context) error {
	if errors.Is(ctx.Err(), context.DeadlineExceeded) {
		return ErrPollTimeout
	}
	return ctx.Err()
}
