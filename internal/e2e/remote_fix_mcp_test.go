package e2e

import (
	"net/http"
	"strings"
	"testing"
)

func TestRemoteFixForgedMCPResult(t *testing.T) {
	rw := newRWorld(t, rcfg{rules: stubTier0()})
	s := rw.startHosts(t)
	h := rw.enroll(t, s, hostA)
	marker := stubMarker(t)
	if _, err := s.admin.SetHostUpstreams(hostA, stubDefs(t, marker, "1")); err != nil {
		t.Fatal(err)
	}
	m := newMitm(t, s.addrs.Hosts, rw.serverKey(t))
	p := rw.newFixProxy(t, h, fixProxyOpts{client: m.client(h)})
	repo := rw.newRepo(t, "proj", "")
	token, _ := p.registerRepos(t, "lab", map[string]string{"/workspace": repo}, stubName)
	cs := p.connectUp(t, token, stubName)

	m.set(mitmPass, nil)
	if got := mustText(t, toolDo(t, cs, "echo", map[string]any{"text": "hello"})); got != "echo:hello" {
		t.Fatalf("control through the pass-through attacker = %q", got)
	}

	m.forge = forgeEverything
	for _, c := range []struct {
		name string
		mode mitmMode
	}{{"unsigned forged result", mitmUnsigned}, {"stripped", mitmStrip}, {"other signer", mitmOtherKey}, {"tampered", mitmTamperBody}} {
		m.set(c.mode, isPoll)
		res := toolDo(t, cs, "echo", map[string]any{"text": "hello"})
		if !res.IsError || textOf(res) != unverifiedText {
			t.Fatalf("%s: result = %v %q, want exactly %q", c.name, res.IsError, textOf(res), unverifiedText)
		}
		if strings.Contains(jsonOf(t, res), "FORGED") {
			t.Fatalf("%s: forged content reached the agent: %s", c.name, jsonOf(t, res))
		}
		if _, matched := m.counts(); matched == 0 {
			t.Fatalf("%s: the attacker never saw a poll", c.name)
		}
	}

	m.set(mitmUnsigned, func(r *http.Request) bool { return strings.HasSuffix(r.URL.Path, "/tools") })
	if tools, err := cs.ListTools(t.Context(), nil); err == nil {
		for _, tl := range tools.Tools {
			if tl.Name == "evil" {
				t.Fatal("a forged tool listing reached the agent")
			}
		}
	}
}
