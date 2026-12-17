package upstream

import (
	"bytes"
	"context"
	"errors"
	"io"
	"mime"
	"net/http"
	"os/exec"
	"sync/atomic"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"
)

const maxMessageBytes = MaxResultBytes + 64<<10

var errMessageTooLarge = errors.New("upstream message too large")

type sizeGuard struct {
	tripped  atomic.Bool
	reported atomic.Bool
}

type limitReader struct {
	r     io.Reader
	g     *sizeGuard
	limit int
	whole bool
	run   int
	over  bool
}

func (l *limitReader) Read(p []byte) (int, error) {
	if l.over {
		return 0, errMessageTooLarge
	}
	n, err := l.r.Read(p)
	for b := p[:n]; ; {
		i := bytes.IndexByte(b, '\n')
		if l.whole || i < 0 {
			l.run += len(b)
			break
		}
		if l.run+i > l.limit {
			return 0, l.trip()
		}
		l.run, b = 0, b[i+1:]
	}
	if l.run > l.limit {
		return 0, l.trip()
	}
	return n, err
}

func (l *limitReader) trip() error {
	l.over = true
	l.g.tripped.Store(true)
	return errMessageTooLarge
}

type limitBody struct {
	*limitReader
	io.Closer
}

func limitResponse(resp *http.Response, g *sizeGuard) {
	mt, _, _ := mime.ParseMediaType(resp.Header.Get("Content-Type"))
	lr := &limitReader{r: resp.Body, g: g, limit: maxMessageBytes, whole: mt != "text/event-stream"}
	resp.Body = limitBody{lr, resp.Body}
}

type cmdTransport struct {
	cmd *exec.Cmd
	g   *sizeGuard
}

func (t *cmdTransport) Connect(ctx context.Context) (mcp.Connection, error) {
	stdout, err := t.cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stdin, err := t.cmd.StdinPipe()
	if err != nil {
		return nil, err
	}
	if err := t.cmd.Start(); err != nil {
		return nil, err
	}
	r := &limitReader{r: stdout, g: t.g, limit: maxMessageBytes}
	return (&mcp.IOTransport{Reader: io.NopCloser(r), Writer: &childStdin{WriteCloser: stdin, cmd: t.cmd}}).Connect(ctx)
}

type childStdin struct {
	io.WriteCloser
	cmd *exec.Cmd
}

func (c *childStdin) Close() error {
	err := c.WriteCloser.Close()
	exited := make(chan struct{})
	go func() {
		_ = c.cmd.Wait()
		close(exited)
	}()
	select {
	case <-exited:
	case <-time.After(terminateGrace):
		killGroup(c.cmd.Process.Pid)
		<-exited
	}
	return err
}
