package phonesign

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/cwrau/gatekeeper-mcp/internal/pgpsig"
	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const (
	gpgTimeout = 15 * time.Second
	keyCache   = 5 * time.Minute
	maxGPGOut  = 1 << 20
)

type GPG struct {
	Program      string
	AgentProgram string
	Env          []string
	CardKeys     func() []string
	Now          func() time.Time

	mu    sync.Mutex
	cache map[string]cachedKeys
}

type cachedKeys struct {
	keys []pgpsig.Key
	at   time.Time
}

func (g *GPG) program() string {
	if g.Program != "" {
		return g.Program
	}
	return "gpg"
}

func (g *GPG) now() time.Time {
	if g.Now != nil {
		return g.Now()
	}
	return time.Now()
}

type limitedBuffer struct {
	bytes.Buffer
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	if b.Len()+len(p) > maxGPGOut {
		return 0, errors.New("gpg output too large")
	}
	return b.Buffer.Write(p)
}

func (g *GPG) run(ctx context.Context, stdin []byte, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, gpgTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, g.program(), append([]string{"--batch", "--no-tty"}, args...)...) //nolint:gosec // fixed gpg program, no shell; key args are refused when they start with "-"
	if g.Env != nil {
		cmd.Env = g.Env
	}
	cmd.Stdin = bytes.NewReader(stdin)
	var out, errb limitedBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return out.Bytes(), fmt.Errorf("%w: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.Bytes(), nil
}

func (g *GPG) Keys(ctx context.Context, keyArg string) ([]pgpsig.Key, error) {
	var cards []string
	if g.CardKeys != nil {
		cards = g.CardKeys()
	}
	if len(cards) == 0 || keyArg == "" || strings.HasPrefix(keyArg, "-") {
		return nil, nil
	}
	cacheKey := keyArg + "\x00" + strings.Join(cards, ",")
	g.mu.Lock()
	if c, ok := g.cache[cacheKey]; ok && g.now().Sub(c.at) < keyCache {
		g.mu.Unlock()
		return c.keys, nil
	}
	g.mu.Unlock()
	out, err := g.run(ctx, nil, "--with-colons", "--with-subkey-fingerprint", "--list-keys", "--", keyArg)
	if err != nil {
		if _, ok := errors.AsType[*exec.ExitError](err); ok {
			return nil, nil
		}
		return nil, err
	}
	var keys []pgpsig.Key
	for l := range strings.SplitSeq(string(out), "\n") {
		if !strings.HasPrefix(l, "fpr:") {
			continue
		}
		f := strings.Split(l, ":")
		if len(f) < 10 || !slices.Contains(cards, strings.ToUpper(f[9])) {
			continue
		}
		fpr, err := hex.DecodeString(f[9])
		if err != nil {
			continue
		}
		exported, err := g.run(ctx, nil, "--export", "--", strings.ToUpper(f[9]))
		if err != nil {
			return nil, err
		}
		k, err := pgpsig.FindKey(exported, fpr)
		if err != nil {
			return nil, fmt.Errorf("card key %s: %w", strings.ToUpper(f[9]), err)
		}
		keys = append(keys, k)
	}
	g.mu.Lock()
	if g.cache == nil {
		g.cache = map[string]cachedKeys{}
	}
	g.cache[cacheKey] = cachedKeys{keys: keys, at: g.now()}
	g.mu.Unlock()
	return keys, nil
}

func (g *GPG) Verify(ctx context.Context, armor string, payload []byte) error {
	dir, err := os.MkdirTemp("", "gatekeeper-verify-")
	if err != nil {
		return err
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sig := filepath.Join(dir, "sig.asc")
	if err := os.WriteFile(sig, []byte(armor), 0o600); err != nil {
		return err
	}
	out, err := g.run(ctx, payload, "--status-fd", "1", "--verify", sig, "-")
	if err != nil {
		return err
	}
	var cards []string
	if g.CardKeys != nil {
		cards = g.CardKeys()
	}
	good := false
	for l := range strings.SplitSeq(string(out), "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[0] == "[GNUPG:]" && f[1] == "VALIDSIG" && slices.Contains(cards, strings.ToUpper(f[2])) {
			good = true
		}
		if len(f) >= 2 && f[0] == "[GNUPG:]" && (f[1] == "BADSIG" || f[1] == "ERRSIG" || f[1] == "EXPKEYSIG" || f[1] == "REVKEYSIG") {
			return fmt.Errorf("gpg reported %s", f[1])
		}
	}
	if !good {
		return errors.New("gpg did not report a valid signature by a card key")
	}
	return nil
}

func (g *GPG) agentProgram() string {
	if g.AgentProgram != "" {
		return g.AgentProgram
	}
	return "gpg-connect-agent"
}

func (g *GPG) PINTries(ctx context.Context, serial string) (int, error) {
	ctx, cancel := context.WithTimeout(ctx, gpgTimeout)
	defer cancel()
	_, out, err := g.cardAttr(ctx, serial, "CHV-STATUS")
	if err != nil {
		return 0, err
	}
	return parseCHVStatus(out)
}

func (g *GPG) PINProof(ctx context.Context, serial string, signs int, silent string) (bool, error) {
	if signs < 0 {
		return false, errors.New("the prompt had no usable signature counter")
	}
	ctx, cancel := context.WithTimeout(ctx, gpgTimeout)
	defer cancel()
	aid, out, err := g.cardAttr(ctx, serial, "SIG-COUNTER")
	if err != nil {
		return false, err
	}
	if signs > 0 {
		n, err := parseSignCounter(out)
		return err == nil && n > signs, err
	}
	if silent == "" {
		return false, errors.New("the PIN state cannot be checked without a dialog")
	}
	return g.scdOK(ctx, silent, "SCD SWITCHCARD "+aid, "SCD CHECKPIN "+aid)
}

func (g *GPG) VerifyPIN(ctx context.Context, handles *pinunlock.Handles, serial string, pin []byte) (bool, error) {
	ctx, cancel := context.WithTimeout(ctx, gpgTimeout)
	defer cancel()
	aid, out, err := g.cardAttr(ctx, serial, "CHV-STATUS")
	if err != nil {
		return false, err
	}
	tries, err := parseCHVStatus(out)
	if err != nil {
		return false, err
	}
	if tries < pinunlock.TriesShownBelow {
		return false, fmt.Errorf("the card has too few PIN tries left for a second check: %d", tries)
	}
	run, err := handles.Begin()
	if err != nil {
		return false, err
	}
	defer run.End()
	if err := run.Offer(pin, serial, gpgTimeout); err != nil {
		return false, err
	}
	ok, err := g.scdOK(ctx, run.CautiousEnv(), "SCD SWITCHCARD "+aid, "SCD PASSWD --clear 2", "SCD CHECKPIN "+aid)
	return ok && run.Seen().Handed, err
}

func (g *GPG) scdOK(ctx context.Context, env string, commands ...string) (bool, error) {
	out, err := g.scd(ctx, env, commands...)
	if err != nil {
		return false, err
	}
	ok := 0
	for l := range strings.Lines(out) {
		if strings.HasPrefix(l, "ERR ") {
			return false, nil
		}
		if strings.TrimSpace(l) == "OK" {
			ok++
		}
	}
	return ok == len(commands), nil
}

func parseSignCounter(out string) (int, error) {
	for l := range strings.Lines(out) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "S SIG-COUNTER "); ok {
			return strconv.Atoi(strings.TrimSpace(v))
		}
	}
	return 0, errors.New("the card did not report its signature counter")
}

func (g *GPG) cardAttr(ctx context.Context, serial, attr string) (aid, out string, err error) {
	cards, err := g.scd(ctx, "", "SCD SERIALNO", "SCD GETINFO card_list")
	if err != nil {
		return "", "", err
	}
	aid = cardWithSerial(cards, serial)
	if aid == "" {
		return "", "", errors.New("the card that asked for the PIN is not among the cards scdaemon reports")
	}
	out, err = g.scd(ctx, "", "SCD SWITCHCARD "+aid, "SCD GETATTR SERIALNO", "SCD GETATTR "+attr)
	if err != nil {
		return "", "", err
	}
	if !sameCard(currentCard(out), serial) {
		return "", "", errors.New("the card scdaemon reports is not the card that asked for the PIN")
	}
	return aid, out, nil
}

func (g *GPG) scd(ctx context.Context, extraEnv string, commands ...string) (string, error) {
	args := append(append([]string{"--no-autostart"}, commands...), "/bye")
	cmd := exec.CommandContext(ctx, g.agentProgram(), args...) //nolint:gosec // fixed program; the only variable argument is a card id checked to be hex, no shell
	cmd.Env = g.Env
	if extraEnv != "" {
		cmd.Env = append(cmd.Environ(), extraEnv)
	}
	var out, errb limitedBuffer
	cmd.Stdout, cmd.Stderr = &out, &errb
	if err := cmd.Run(); err != nil {
		return "", fmt.Errorf("%w: %s", err, strings.TrimSpace(errb.String()))
	}
	return out.String(), nil
}

func serialNumbers(out string) []string {
	var ids []string
	for l := range strings.Lines(out) {
		if v, ok := strings.CutPrefix(strings.TrimSpace(l), "S SERIALNO "); ok {
			ids = append(ids, strings.TrimSpace(v))
		}
	}
	return ids
}

func sameCard(aid, serial string) bool {
	return serial != "" && aid != "" && (strings.EqualFold(aid, serial) || pinunlock.CardSerial(aid) == strings.ToUpper(serial))
}

func cardWithSerial(out, serial string) string {
	for _, id := range serialNumbers(out) {
		if _, err := hex.DecodeString(id); err == nil && sameCard(id, serial) {
			return id
		}
	}
	return ""
}

func currentCard(out string) string {
	ids := serialNumbers(out)
	if len(ids) == 0 {
		return ""
	}
	return ids[len(ids)-1]
}

func parseCHVStatus(out string) (int, error) {
	for l := range strings.Lines(out) {
		v, ok := strings.CutPrefix(strings.TrimSpace(l), "S CHV-STATUS ")
		if !ok {
			continue
		}
		f := strings.Split(strings.TrimPrefix(v, "+"), "+")
		if len(f) < 7 {
			break
		}
		n, err := strconv.Atoi(f[4])
		if err != nil || n < 0 || n > 15 {
			break
		}
		return n, nil
	}
	return 0, errors.New("the card did not report its PIN tries")
}
