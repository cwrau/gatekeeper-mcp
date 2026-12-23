package sshagent

import (
	"regexp"
	"strings"

	"github.com/cwrau/gatekeeper-mcp/internal/agentid"
)

const (
	maxCaller     = 128
	unknownCaller = "unknown program"
)

var transientUnit = regexp.MustCompile(`^run-[up]?r?[0-9a-f]+(?:-i[0-9]+)?\.service$`)

type Caller struct {
	Name    string
	Service bool
	Agent   bool
}

func (c Caller) own() bool { return !c.Agent && !c.Service }

func (c Caller) Group() string { return c.group() }

func (c Caller) group() string {
	if transientUnit.MatchString(c.Name) {
		return "run-*.service"
	}
	if name, _, ok := strings.Cut(c.Name, "@"); ok && c.Service {
		return name + "@*.service"
	}
	return c.Name
}

func CallerOf(pid int) Caller { return callerFrom(agentid.Process(pid)) }

func callerFrom(environ []string, cgroup string) Caller {
	agent := agentid.Is(environ, cgroup)
	if id := agentid.Session(cgroup); id != "" {
		return Caller{Name: "aoe session " + id, Agent: agent}
	}
	unit := ""
	for part := range strings.SplitSeq(agentid.Path(cgroup), "/") {
		if strings.HasPrefix(part, "user@") {
			continue
		}
		if strings.HasSuffix(part, ".service") || strings.HasSuffix(part, ".scope") {
			unit = part
		}
	}
	if unit == "" {
		return Caller{Name: unknownCaller, Agent: agent}
	}
	return Caller{Name: printable(unit, maxCaller), Service: strings.HasSuffix(unit, ".service"), Agent: agent}
}
