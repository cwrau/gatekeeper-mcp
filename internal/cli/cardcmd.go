package cli

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/pinunlock"
)

const unlockPayload = "gatekeeper card unlock\n"

type Command func(name string, args []string, stdin io.Reader, stdout, stderr io.Writer, env []string) (int, error)

func cardCmd(args []string, env Env) error {
	if len(args) == 0 {
		return usageErr("card: missing subcommand")
	}
	if args[0] != "unlock" {
		return usageErr("card: unknown subcommand %q", args[0])
	}
	return cardUnlock(args[1:], env)
}

func validFingerprint(s string) bool {
	if len(s) != 40 && len(s) != 64 {
		return false
	}
	for i := range len(s) {
		c := s[i]
		if (c < '0' || c > '9') && (c < 'A' || c > 'F') {
			return false
		}
	}
	return true
}

func cardUnlock(args []string, env Env) error {
	fs := newFlags("card unlock")
	key := fs.String("key", "", "fingerprint of the card signing key (default: the signing key of the connected card)")
	pos, err := parse(fs, args)
	if err != nil {
		return err
	}
	if len(pos) != 0 {
		return usageErr("card unlock: no positional arguments")
	}
	if env.Command == nil || env.Environ == nil {
		return errors.New("card unlock is not available here")
	}
	genv := userGPGEnv(env.Environ())
	fpr := strings.ToUpper(*key)
	if fpr == "" {
		if fpr, err = cardSigningKey(env, genv); err != nil {
			return err
		}
	} else if !validFingerprint(fpr) {
		return usageErr("card unlock: -key must be a full hex fingerprint")
	}
	fmt.Fprintln(env.Stderr, "unlocking the card with signing key "+fpr+" (use -key when several cards are connected)")
	code, err := env.Command("gpg", []string{"--armor", "--detach-sign", "--local-user", fpr + "!", "--output", "/dev/null"},
		strings.NewReader(unlockPayload), io.Discard, env.Stderr, genv)
	if err != nil {
		return fmt.Errorf("running gpg: %w", err)
	}
	if code != 0 {
		return errors.New("the card was not unlocked: gpg failed (cancelled, wrong PIN or card removed)")
	}
	fmt.Fprintln(env.Stdout, "card unlocked: gatekeeper can sign until gpg-agent's PIN cache ends")
	return nil
}

func userGPGEnv(environ []string) []string {
	out := make([]string, 0, len(environ))
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		if k == pinunlock.EnvUserData && strings.HasPrefix(v, pinunlock.UserDataPrefix) {
			continue
		}
		out = append(out, kv)
	}
	return out
}

func cardSigningKey(env Env, genv []string) (string, error) {
	var out, stderr bytes.Buffer
	code, err := env.Command("gpg", []string{"--batch", "--with-colons", "--card-status"}, strings.NewReader(""), &out, &stderr, genv)
	if err != nil {
		return "", fmt.Errorf("running gpg: %w", err)
	}
	if code != 0 {
		return "", errors.New("no OpenPGP card found: plug the card in, or name the key with -key")
	}
	for l := range strings.SplitSeq(out.String(), "\n") {
		f := strings.Split(l, ":")
		if len(f) >= 2 && f[0] == "fpr" {
			if fpr := strings.ToUpper(f[1]); validFingerprint(fpr) {
				return fpr, nil
			}
		}
	}
	return "", errors.New("the connected card has no signing key")
}
