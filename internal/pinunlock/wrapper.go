package pinunlock

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
)

const (
	WrapperName    = "gatekeeper-pinentry"
	RealPinentry   = "GATEKEEPER_PINENTRY"
	dialTimeout    = 2 * time.Second
	answerTimeout  = 10 * time.Second
	maxAnswer      = 1 << 10
	defaultBackend = "pinentry"
)

type WrapperEnv struct {
	Args    []string
	Environ []string
	Stdin   io.Reader
	Stdout  io.Writer
	Stderr  io.Writer
	Self    string
	Exec    func(path string, argv, env []string) error
	Dial    func(socket string) (net.Conn, error)
	PID     int
	Agent   func(pid int) bool
}

func lookup(environ []string, k string) string {
	v := ""
	for _, kv := range environ {
		if key, val, ok := strings.Cut(kv, "="); ok && key == k {
			v = val
		}
	}
	return v
}

func agentProcess(pid int) bool { return agentid.Is(agentid.Process(pid)) }

func DefaultSocket(environ []string) string {
	if s := lookup(environ, SocketEnv); s != "" {
		return s
	}
	if d := lookup(environ, "XDG_RUNTIME_DIR"); d != "" {
		return filepath.Join(d, "gatekeeper", "pinentry.sock")
	}
	return ""
}

func OurHandle(environ []string) (string, bool) {
	v := lookup(environ, EnvUserData)
	h, ok := strings.CutPrefix(v, UserDataPrefix)
	return h, ok
}

func RunWrapper(e WrapperEnv) int {
	handle, ours := OurHandle(e.Environ)
	handle, cautious := strings.CutSuffix(handle, cautiousSuffix)
	if !ours {
		path, err := realPinentry(e.Environ, e.Self)
		if err == nil {
			if socket := DefaultSocket(e.Environ); canDial(e, socket) && runProxy(e, path, socket) {
				return 0
			}
			err = e.Exec(path, append([]string{path}, e.Args...), e.Environ)
		}
		fmt.Fprintln(e.Stderr, WrapperName+": cannot run the real pinentry:", err)
		handle = ""
	} else if !ValidHandle(handle) {
		handle = ""
	}
	s := &session{e: e, handle: handle, socket: DefaultSocket(e.Environ), cautious: cautious}
	if err := s.serve(); err != nil {
		return 1
	}
	return 0
}

func realPinentry(environ []string, self string) (string, error) {
	selfInfo, selfErr := os.Stat(self)
	isSelf := func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && selfErr == nil && os.SameFile(fi, selfInfo)
	}
	if p := lookup(environ, RealPinentry); p != "" {
		if !filepath.IsAbs(p) {
			return "", fmt.Errorf("%s must be an absolute path", RealPinentry)
		}
		if isSelf(p) {
			return "", fmt.Errorf("%s points at the wrapper itself", RealPinentry)
		}
		return p, nil
	}
	path := lookup(environ, "PATH")
	for _, dir := range filepath.SplitList(path) {
		if !filepath.IsAbs(dir) {
			continue
		}
		p := filepath.Join(dir, defaultBackend)
		fi, err := os.Stat(p)
		if err != nil || !fi.Mode().IsRegular() || fi.Mode().Perm()&0o111 == 0 || isSelf(p) {
			continue
		}
		return p, nil
	}
	return "", errors.New("no pinentry found on PATH; set " + RealPinentry)
}

type session struct {
	e      WrapperEnv
	handle string
	socket string
	desc   string

	cautious bool
}

func (s *session) reply(lines ...string) error {
	_, err := io.WriteString(s.e.Stdout, strings.Join(lines, "\n")+"\n")
	return err
}

func (s *session) serve() error {
	if err := s.reply("OK Pleased to meet you, process " + strconv.Itoa(s.e.PID)); err != nil {
		return err
	}
	r := bufio.NewReaderSize(s.e.Stdin, maxLine+1)
	for {
		line, err := r.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			for errors.Is(err, bufio.ErrBufferFull) {
				_, err = r.ReadSlice('\n')
			}
			if err != nil {
				return readEnd(err)
			}
			if err := s.reply(errTooLong); err != nil {
				return err
			}
			continue
		}
		if err != nil {
			return readEnd(err)
		}
		done, err := s.command(strings.TrimRight(string(line), "\r\n"))
		if err != nil || done {
			return err
		}
	}
}

func readEnd(err error) error {
	if errors.Is(err, io.EOF) {
		return nil
	}
	return err
}

func (s *session) command(line string) (bool, error) {
	if line == "" || line[0] == '#' {
		return false, nil
	}
	verb, arg, _ := strings.Cut(line, " ")
	switch strings.ToUpper(verb) {
	case "BYE":
		return true, s.reply("OK closing connection")
	case "GETPIN":
		return false, s.getPIN()
	case "CONFIRM":
		if strings.Contains(arg, "--one-button") {
			return false, s.reply("OK")
		}
		s.ask(EventConfirm)
		return false, s.reply(errCanceled)
	case "SETDESC":
		d, err := unescape(arg)
		if err != nil {
			return false, s.reply(errSyntax)
		}
		s.desc = string(d)
		return false, s.reply("OK")
	case "GETINFO":
		return false, s.getInfo(arg)
	case "RESET":
		s.desc = ""
		return false, s.reply("OK")
	case "OPTION", "NOP", "SETKEYINFO", "MESSAGE", "CLEARPASSPHRASE", "SETPROMPT", "SETTITLE", "SETOK", "SETCANCEL",
		"SETNOTOK", "SETERROR", "SETREPEAT", "SETREPEATERROR", "SETREPEATOK", "SETQUALITYBAR",
		"SETQUALITYBAR_TT", "SETGENPIN", "SETGENPIN_TT", "SETTIMEOUT", "SETCONSTRAINTS":
		return false, s.reply("OK")
	}
	return false, s.reply(errUnknown)
}

func (s *session) getInfo(what string) error {
	switch strings.TrimSpace(what) {
	case "flavor":
		return s.reply("D gatekeeper", "OK")
	case "version":
		return s.reply("D 1", "OK")
	case "pid":
		return s.reply("D "+strconv.Itoa(s.e.PID), "OK")
	case "ttyinfo":
		return s.reply("D - - - - 0/0 -", "OK")
	}
	return s.reply(errUnknown)
}

func (s *session) getPIN() error {
	if s.cautious && !fullTries(s.desc) {
		return s.reply(errCanceled)
	}
	pin := s.ask(EventGetPIN)
	if pin == nil {
		return s.reply(errCanceled)
	}
	defer clear(pin)
	if err := writeData(s.e.Stdout, pin); err != nil {
		return err
	}
	return s.reply("OK")
}

func (s *session) ask(ev Event) []byte {
	if s.handle == "" || s.socket == "" {
		return nil
	}
	return Ask(s.e.Dial, s.socket, request{
		V: protoVersion, Handle: s.handle, Event: ev,
		Serial: PromptSerial(s.desc),
	})
}

func Notify(dial func(string) (net.Conn, error), environ []string, ev Event) bool {
	handle, ours := OurHandle(environ)
	sock := DefaultSocket(environ)
	if !ours || !ValidHandle(handle) || sock == "" {
		return false
	}
	Ask(dial, sock, request{V: protoVersion, Handle: handle, Event: ev})
	return true
}

func Ask(dial func(string) (net.Conn, error), socket string, req request) []byte {
	if dial == nil {
		dial = DialSocket
	}
	conn, err := dial(socket)
	if err != nil {
		return nil
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(answerTimeout))
	b, err := json.Marshal(req)
	if err != nil {
		return nil
	}
	if _, err := conn.Write(append(b, '\n')); err != nil {
		return nil
	}
	buf, err := io.ReadAll(io.LimitReader(conn, maxAnswer))
	defer clear(buf)
	if err != nil {
		return nil
	}
	line, _, ok := bytes.Cut(buf, []byte{'\n'})
	if !ok {
		return nil
	}
	var resp response
	if err := json.Unmarshal(line, &resp); err != nil || len(resp.PIN) == 0 || len(resp.PIN) > maxPIN {
		clear(resp.PIN)
		return nil
	}
	return resp.PIN
}

func DialSocket(socket string) (net.Conn, error) {
	conn, err := net.DialTimeout("unix", socket, dialTimeout)
	if err != nil {
		return nil, err
	}
	if _, uid, err := peerCred(conn); err != nil || uid != os.Getuid() {
		_ = conn.Close()
		return nil, errors.New("the pinentry socket is not owned by this user")
	}
	return conn, nil
}

func PeerCred(c net.Conn) (pid, uid int, err error) { return peerCred(c) }

func PromptSerial(desc string) string {
	for l := range strings.SplitSeq(desc, "\n") {
		v, ok := strings.CutPrefix(strings.TrimSpace(l), "Number:")
		if !ok {
			continue
		}
		n := strings.Join(strings.Fields(v), "")
		if len(n) == 12 {
			n = n[4:]
		}
		if len(n) == 8 && isHex(n) {
			return strings.ToUpper(n)
		}
	}
	return ""
}

func aidSerial(aid string) string {
	if len(aid) != 32 || !isHex(aid) || !strings.HasPrefix(strings.ToUpper(aid), "D27600012401") {
		return ""
	}
	return strings.ToUpper(aid[20:28])
}

func CardSerial(aid string) string { return aidSerial(aid) }

func isHex(s string) bool {
	for i := range len(s) {
		if _, ok := unhex(s[i]); !ok {
			return false
		}
	}
	return s != ""
}
