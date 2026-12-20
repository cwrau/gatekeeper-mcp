package pinremote

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
)

const (
	KindCommit    = "commit"
	KindSSH       = "ssh"
	unknownServer = "unknown-server"
	maxActionName = 64
)

type SSHLogin struct {
	User    string `json:"user"`
	Host    string `json:"host,omitempty"`
	HostKey string `json:"host_key,omitempty"`
	Key     string `json:"key"`
	Caller  string `json:"caller"`
}

type SSHCall struct {
	Serial string
	Login  SSHLogin
}

func (l SSHLogin) Target() string {
	host, _, _ := strings.Cut(l.Host, ",")
	if host = strings.TrimSpace(host); host == "" {
		host = unknownServer
	}
	if l.User == "" {
		return host
	}
	return l.User + "@" + host
}

func (l SSHLogin) actionName() string {
	b := []byte(l.Target())
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9', c == '.', c == '_', c == '-', c == '@', c == '+':
		default:
			b[i] = '_'
		}
	}
	return string(b[:min(len(b), maxActionName)])
}

func sshContentHash(l SSHLogin) ([32]byte, error) {
	b, err := json.Marshal(struct {
		User    string `json:"user"`
		Host    string `json:"host"`
		HostKey string `json:"host_key"`
		Key     string `json:"key"`
		Caller  string `json:"caller"`
	}(l))
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte("gatekeeper pin ssh v1\x00"), b...)), nil
}

func (s *Service) UnlockSSH(ctx context.Context, call SSHCall) ([]byte, string, error) {
	if s.o.Reachable == nil || !s.o.Reachable() || s.o.Tries == nil || s.o.Key == nil {
		return nil, "", notApplicable("no device can take it")
	}
	if call.Login.Key == "" {
		return nil, "", notApplicable("the SSH key is unknown")
	}
	tries, err := s.checkCard(ctx, call.Serial)
	if err != nil {
		return nil, "", err
	}
	content, err := sshContentHash(call.Login)
	if err != nil {
		return nil, "", err
	}
	login := call.Login
	return s.ask(ctx, &request{
		serial: call.Serial, fpr: login.Key, tries: tries, ssh: &login, desc: phonesign.Description{Entries: []phonesign.Entry{}},
		payload: []byte{}, content: content,
	}, login.actionName())
}
