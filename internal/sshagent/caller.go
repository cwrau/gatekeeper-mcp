package sshagent

import (
	"os"
	"regexp"
	"strconv"
	"strings"
)

const (
	maxCaller     = 128
	unknownCaller = "unknown program"
)

var sessionUnit = regexp.MustCompile(`^(?:background-aoe-.+-([0-9a-f]{16})\.slice|aoe-session-([0-9a-f]{16})-.+\.scope)$`)

var transientUnit = regexp.MustCompile(`^run-[up]?r?[0-9a-f]+(?:-i[0-9]+)?\.service$`)

type Caller struct {
	Name    string
	Service bool
}

func (c Caller) group() string {
	if transientUnit.MatchString(c.Name) {
		return "run-*.service"
	}
	if name, _, ok := strings.Cut(c.Name, "@"); ok && c.Service {
		return name + "@*.service"
	}
	return c.Name
}

func CallerOf(pid int) Caller {
	b, err := os.ReadFile("/proc/" + strconv.Itoa(pid) + "/cgroup")
	if err != nil {
		return Caller{Name: unknownCaller}
	}
	return callerFrom(string(b))
}

func callerFrom(cgroup string) Caller {
	path := ""
	for l := range strings.Lines(cgroup) {
		if p, ok := strings.CutPrefix(strings.TrimSpace(l), "0::"); ok {
			path = p
		}
	}
	unit := ""
	for part := range strings.SplitSeq(path, "/") {
		if m := sessionUnit.FindStringSubmatch(part); m != nil {
			return Caller{Name: "aoe session " + m[1] + m[2]}
		}
		if strings.HasPrefix(part, "user@") {
			continue
		}
		if strings.HasSuffix(part, ".service") || strings.HasSuffix(part, ".scope") {
			unit = part
		}
	}
	if unit == "" {
		return Caller{Name: unknownCaller}
	}
	return Caller{Name: printable(unit, maxCaller), Service: strings.HasSuffix(unit, ".service")}
}
