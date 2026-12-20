package sshagent

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"slices"

	"golang.org/x/crypto/ssh"

	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const (
	msgFailure           = 5
	msgSuccess           = 6
	msgRequestIdentities = 11
	msgSignRequest       = 13
	msgSignResponse      = 14
	msgExtension         = 27

	extSessionBind = "session-bind@openssh.com"
	extEnv         = "ssh-env@gnupg.org"

	maxMessage  = 256 << 10
	userauthMsg = 50
	maxUser     = 64
)

var (
	errMalformed = errors.New("malformed ssh agent message")
	failure      = []byte{msgFailure}
	success      = []byte{msgSuccess}
)

func readMessage(r io.Reader) ([]byte, error) {
	var head [4]byte
	if _, err := io.ReadFull(r, head[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(head[:])
	if n == 0 || n > maxMessage {
		return nil, fmt.Errorf("%w: length %d", errMalformed, n)
	}
	b := make([]byte, n)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, err
	}
	return b, nil
}

func writeMessage(w io.Writer, b []byte) error {
	out := binary.BigEndian.AppendUint32(make([]byte, 0, 4+len(b)), uint32(len(b))) //nolint:gosec // messages are bounded by maxMessage
	_, err := w.Write(append(out, b...))
	return err
}

func appendString(b []byte, s []byte) []byte {
	b = binary.BigEndian.AppendUint32(b, uint32(len(s))) //nolint:gosec // fields are bounded by maxMessage
	return append(b, s...)
}

type reader struct {
	b   []byte
	bad bool
}

func (r *reader) str() []byte {
	if r.bad || len(r.b) < 4 {
		r.bad = true
		return nil
	}
	n := binary.BigEndian.Uint32(r.b)
	if uint64(n) > uint64(len(r.b)-4) { //nolint:gosec // the length is at least 4, checked above
		r.bad = true
		return nil
	}
	s := r.b[4 : 4+n]
	r.b = r.b[4+n:]
	return s
}

func (r *reader) byte() byte {
	if r.bad || len(r.b) < 1 {
		r.bad = true
		return 0
	}
	c := r.b[0]
	r.b = r.b[1:]
	return c
}

type signRequest struct {
	key  []byte
	data []byte
}

func parseSign(msg []byte) (signRequest, error) {
	r := reader{b: msg[1:]}
	q := signRequest{key: r.str(), data: r.str()}
	if r.bad || len(r.b) != 4 {
		return signRequest{}, errMalformed
	}
	return q, nil
}

type userauth struct {
	session string
	user    string
	hostKey []byte
}

func parseUserauth(q signRequest) (userauth, bool) {
	r := reader{b: q.data}
	a := userauth{session: string(r.str())}
	if r.byte() != userauthMsg {
		return userauth{}, false
	}
	a.user = string(r.str())
	service, method, has := string(r.str()), string(r.str()), r.byte()
	r.str()
	key := r.str()
	switch method {
	case "publickey":
	case "publickey-hostbound-v00@openssh.com":
		a.hostKey = r.str()
	default:
		return userauth{}, false
	}
	if r.bad || len(r.b) != 0 || has != 1 || service != "ssh-connection" || a.session == "" || !slices.Equal(key, q.key) {
		return userauth{}, false
	}
	return a, true
}

type binding struct {
	session   string
	hostKey   ssh.PublicKey
	forwarded bool
}

type bindings struct {
	list     []binding
	rejected bool
}

func (b *bindings) add(body []byte) []byte {
	n, err := parseBinding(body)
	if err != nil || len(b.list) >= maxBindings {
		b.rejected = true
		return failure
	}
	b.list = append(b.list, n)
	return success
}

func parseBinding(body []byte) (binding, error) {
	r := reader{b: body}
	key, session, sig, fwd := r.str(), r.str(), r.str(), r.byte()
	if r.bad || len(r.b) != 0 || len(session) == 0 || fwd > 1 {
		return binding{}, errMalformed
	}
	pk, err := ssh.ParsePublicKey(key)
	if err != nil {
		return binding{}, err
	}
	var s ssh.Signature
	if err := ssh.Unmarshal(sig, &s); err != nil {
		return binding{}, err
	}
	if err := pk.Verify(session, &s); err != nil {
		return binding{}, err
	}
	return binding{session: string(session), hostKey: pk, forwarded: fwd == 1}, nil
}

func envMessage(handle string) []byte {
	b := appendString([]byte{msgExtension}, []byte(extEnv))
	b = appendString(b, []byte(pinunlock.EnvUserData))
	return appendString(b, []byte(pinunlock.UserDataPrefix+handle))
}

func printable(s string, limit int) string {
	if len(s) > limit {
		s = s[:limit]
	}
	b := []byte(s)
	for i, c := range b {
		if c <= ' ' || c > '~' {
			b[i] = '_'
		}
	}
	return string(b)
}
