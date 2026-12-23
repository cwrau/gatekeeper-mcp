package pinremote

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/phonesign"
)

const KindTerminal = "terminal"

type TerminalPrompt struct {
	Program   string `json:"program"`
	Command   string `json:"command"`
	Directory string `json:"directory"`
	Caller    string `json:"caller"`
}

type TerminalCall struct {
	Serial string
	Tries  int
	Prompt TerminalPrompt
}

func terminalContentHash(p TerminalPrompt) ([32]byte, error) {
	b, err := json.Marshal(p)
	if err != nil {
		return [32]byte{}, err
	}
	return sha256.Sum256(append([]byte("gatekeeper pin terminal v1\x00"), b...)), nil
}

func (s *Service) UnlockTerminal(ctx context.Context, call TerminalCall) ([]byte, string, error) {
	if s.o.Reachable == nil || !s.o.Reachable() || s.o.Key == nil {
		return nil, "", notApplicable("no device can take it")
	}
	if !validSerial(call.Serial) {
		return nil, "", notApplicable("the card serial is unknown")
	}
	if call.Tries < MinTries {
		return nil, "", notApplicable(fmt.Sprintf("the card has %d PIN tries left; the phone asks only with at least %d", call.Tries, MinTries))
	}
	content, err := terminalContentHash(call.Prompt)
	if err != nil {
		return nil, "", err
	}
	if err := ctx.Err(); err != nil {
		return nil, "", err
	}
	prompt := call.Prompt
	return s.ask(ctx, &request{
		serial: call.Serial, tries: call.Tries, terminal: &prompt, payload: []byte{}, content: content,
		desc: phonesign.Description{Ctx: phonesign.Context{Repo: prompt.Directory}, Entries: []phonesign.Entry{}},
	}, actions.NameFor(prompt.Directory, "pin_unlock"))
}
