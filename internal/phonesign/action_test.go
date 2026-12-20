package phonesign

import (
	"testing"

	"github.com/cwrau/gatekeeper-mcp/internal/actions"
	"github.com/cwrau/gatekeeper-mcp/internal/approval"
)

type noLog struct{}

func (noLog) PutAction(approval.ActionView) {}

func (noLog) DoneAction(string, string) {}

func TestTheRequestRaisesAnActionTheRegistryTakes(t *testing.T) {
	for _, repo := range []string{"example/repo", ""} {
		f := newFixture(t)
		reg := actions.New(noLog{}, nil, func(string) string { return "" })
		f.s.o.Actions = reg
		done := f.start(Call{KeyArg: "card", Payload: payload(treeA, nil, "", "m\n"), Ctx: Context{Repo: repo}})
		id := f.waitPending(t, 0).ID
		f.s.mu.Lock()
		action := f.s.reqs[id].actionID
		f.s.mu.Unlock()
		if a, ok := reg.Lookup(action); !ok || a.Kind != actions.PhoneSign {
			t.Errorf("repo %q: no action for the request: %+v %v", repo, a, ok)
		}
		f.s.Stop()
		<-done
		_ = reg.Stop()
	}
}
