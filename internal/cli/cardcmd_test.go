package cli

import (
	"bytes"
	"io"
	"slices"
	"strings"
	"testing"
)

type gpgCall struct {
	args  []string
	stdin string
	env   []string
}

func cardEnv(status string, statusCode, signCode int) (Env, *[]gpgCall, *bytes.Buffer, *bytes.Buffer) {
	var calls []gpgCall
	var out, errb bytes.Buffer
	env := Env{
		Stdout: &out, Stderr: &errb, Getenv: func(string) string { return "" },
		Environ: func() []string {
			return []string{"HOME=/h", "PINENTRY_USER_DATA=gatekeeper:" + strings.Repeat("a", 32), "GPG_TTY=/dev/pts/3"}
		},
		Command: func(name string, args []string, stdin io.Reader, stdout, stderr io.Writer, env []string) (int, error) {
			b, _ := io.ReadAll(stdin)
			calls = append(calls, gpgCall{args: args, stdin: string(b), env: env})
			if slices.Contains(args, "--card-status") {
				_, _ = io.WriteString(stdout, status)
				return statusCode, nil
			}
			return signCode, nil
		},
	}
	return env, &calls, &out, &errb
}

const cardStatus = "Reader:Yubico YubiKey:AID:D2760001240100000006332618210000:openpgp-card\n" +
	"version:0304:\nserial:33261821:\nfpr:3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7:1111111111111111111111111111111111111111::\n"

func TestCardUnlockSignsWithTheCardSigningKey(t *testing.T) {
	env, calls, out, _ := cardEnv(cardStatus, 0, 0)
	if code := Run([]string{"card", "unlock"}, env); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if len(*calls) != 2 {
		t.Fatalf("calls %+v", *calls)
	}
	sign := (*calls)[1]
	if !slices.Equal(sign.args, []string{"--armor", "--detach-sign", "--local-user", "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7!", "--output", "/dev/null"}) || sign.stdin != unlockPayload {
		t.Fatalf("sign call %+v", sign)
	}
	for _, c := range *calls {
		if slices.ContainsFunc(c.env, func(s string) bool { return strings.HasPrefix(s, "PINENTRY_USER_DATA=") }) || !slices.Contains(c.env, "GPG_TTY=/dev/pts/3") {
			t.Fatalf("env %v", c.env)
		}
	}
	if !strings.Contains(out.String(), "card unlocked") {
		t.Fatalf("out %q", out.String())
	}
}

func TestCardUnlockKeepsForeignPinentryUserData(t *testing.T) {
	got := userGPGEnv([]string{"PINENTRY_USER_DATA=USE_CURSES=1", "PINENTRY_USER_DATA=gatekeeper:x"})
	if !slices.Equal(got, []string{"PINENTRY_USER_DATA=USE_CURSES=1"}) {
		t.Fatalf("got %v", got)
	}
}

func TestCardUnlockWithExplicitKey(t *testing.T) {
	env, calls, _, _ := cardEnv("", 2, 0)
	if code := Run([]string{"card", "unlock", "-key", "3617e57aa4b7cd3637a93dcd80ec99a7f9b1bbf7"}, env); code != ExitOK {
		t.Fatalf("exit %d", code)
	}
	if len(*calls) != 1 || (*calls)[0].args[3] != "3617E57AA4B7CD3637A93DCD80EC99A7F9B1BBF7!" {
		t.Fatalf("calls %+v", *calls)
	}
}

func TestCardUnlockFailures(t *testing.T) {
	for name, tc := range map[string]struct {
		args             []string
		status           string
		statusCode, sign int
		code             int
		msg              string
	}{
		"no card":     {[]string{"card", "unlock"}, "", 2, 0, ExitError, "no OpenPGP card found"},
		"no sig key":  {[]string{"card", "unlock"}, "fpr::::\n", 0, 0, ExitError, "no signing key"},
		"cancelled":   {[]string{"card", "unlock"}, cardStatus, 0, 2, ExitError, "was not unlocked"},
		"bad key":     {[]string{"card", "unlock", "-key", "nothex"}, "", 0, 0, ExitUsage, "full hex fingerprint"},
		"extra arg":   {[]string{"card", "unlock", "x"}, "", 0, 0, ExitUsage, "no positional"},
		"unknown sub": {[]string{"card", "lock"}, "", 0, 0, ExitUsage, "unknown subcommand"},
	} {
		env, _, _, errb := cardEnv(tc.status, tc.statusCode, tc.sign)
		if code := Run(tc.args, env); code != tc.code || !strings.Contains(errb.String(), tc.msg) {
			t.Errorf("%s: exit %d stderr %q", name, code, errb.String())
		}
	}
}
