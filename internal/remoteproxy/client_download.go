package remoteproxy

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"os"
	"regexp"

	"github.com/cwrau/gatekeeper-mcp/internal/hostauth"
	"github.com/cwrau/gatekeeper-mcp/internal/hostproto"
)

const defaultMaxDownload = 256 << 20

var (
	errBadDownload = errors.New("main gatekeeper sent an invalid download")
	errBadChunk    = errors.New("main gatekeeper sent a chunk of the wrong size")
	errBadDigest   = errors.New("main gatekeeper sent a download that does not match its digest")
	digestRe       = regexp.MustCompile(`^[a-f0-9]{64}$`)
)

func (c *Client) checkDownload(info hostproto.DownloadInfo, chunk int64) error {
	maxSize := c.MaxDownload
	if maxSize <= 0 {
		maxSize = defaultMaxDownload
	}
	switch {
	case !hostproto.ValidDownloadID(info.ID),
		info.Size <= 0, info.Size > maxSize,
		info.Chunks <= 0, int64(info.Chunks) != (info.Size+chunk-1)/chunk,
		!digestRe.MatchString(info.SHA256):
		return errBadDownload
	}
	return nil
}

func (c *Client) Download(ctx context.Context, info hostproto.DownloadInfo, dest string) (err error) {
	chunk := int64(orInt(c.ChunkSize, hostproto.ChunkSize))
	if err := c.checkDownload(info, chunk); err != nil {
		return err
	}
	f, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return errors.New("cannot create the download file")
	}
	defer func() {
		if cerr := f.Close(); cerr != nil && err == nil {
			err = errors.New("cannot write the download file")
		}
		if err != nil {
			_ = os.Remove(dest)
		}
	}()
	for n := range info.Chunks {
		off := int64(n) * chunk
		if err := c.chunkRetry(ctx, info.ID, n, f, off, min(chunk, info.Size-off)); err != nil {
			return err
		}
	}
	if err := f.Sync(); err != nil {
		return errors.New("cannot write the download file")
	}
	rd, err := os.Open(dest)
	if err != nil {
		return errors.New("cannot read the download file")
	}
	defer rd.Close()
	h := sha256.New()
	if n, err := io.Copy(h, rd); err != nil || n != info.Size {
		return errBadChunk
	}
	if hex.EncodeToString(h.Sum(nil)) != info.SHA256 {
		return errBadDigest
	}
	return nil
}

func (c *Client) DeleteDownload(ctx context.Context, id string) error {
	if !hostproto.ValidDownloadID(id) {
		return errBadDownload
	}
	_, err := c.do(ctx, http.MethodDelete, hostproto.DownloadPath(id), nil, "", orDur(c.RequestTimeout, requestTimeout))
	var se *StatusError
	if errors.As(err, &se) && se.Code == http.StatusNotFound {
		return nil
	}
	return err
}

func (c *Client) chunkRetry(ctx context.Context, id string, n int, f *os.File, off, want int64) error {
	tries := orInt(c.GetRetries, 3)
	var lastErr error
	for i := range tries {
		if err := f.Truncate(off); err != nil {
			return errors.New("cannot write the download file")
		}
		if _, err := f.Seek(off, io.SeekStart); err != nil {
			return errors.New("cannot write the download file")
		}
		err := c.streamChunk(ctx, hostproto.DownloadChunkPath(id, n), f, want)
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

func (c *Client) streamChunk(ctx context.Context, path string, w io.Writer, want int64) error {
	ctx, cancel := context.WithTimeout(ctx, chunkTimeout)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, c.BaseURL+path, nil)
	if err != nil {
		return err
	}
	c.Signer.Sign(req, nil)
	resp, err := c.httpc().Do(req)
	if err != nil {
		if cerr := ctx.Err(); cerr != nil && errors.Is(cerr, context.Canceled) {
			return cerr
		}
		return ErrUnreachable
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if err != nil {
			return ErrUnreachable
		}
		if len(data) > maxResponseBytes {
			return errors.New("main gatekeeper response too large")
		}
		_, err = c.classify(req, resp, data)
		return err
	}
	signedHash, err := c.verifiedChunkHash(req, resp)
	if err != nil {
		return err
	}
	h := sha256.New()
	got, err := io.Copy(io.MultiWriter(w, h), io.LimitReader(resp.Body, want+1))
	if err != nil {
		if cerr := ctx.Err(); cerr != nil && errors.Is(cerr, context.Canceled) {
			return cerr
		}
		return ErrUnreachable
	}
	if got != want {
		return errBadChunk
	}
	if hex.EncodeToString(h.Sum(nil)) != signedHash {
		return errBadDigest
	}
	return nil
}

func (c *Client) verifiedChunkHash(req *http.Request, resp *http.Response) (string, error) {
	sigs := resp.Header.Values(hostauth.HeaderRespSig)
	hashes := resp.Header.Values(hostauth.HeaderBodySHA256)
	if len(sigs) != 1 || len(hashes) != 1 || !digestRe.MatchString(hashes[0]) {
		return "", ErrUnverified
	}
	if hostauth.VerifyResponseHash(c.ServerKey, req, resp.StatusCode, hashes[0], sigs[0]) != nil {
		return "", ErrUnverified
	}
	return hashes[0], nil
}
