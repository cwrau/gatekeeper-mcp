package agentid

import (
	"os"
	"regexp"
	"strconv"
	"strings"
)

const Env = "GATEKEEPER_AGENT"

var sessionUnit = regexp.MustCompile(`^(?:background-aoe-.+-([0-9a-f]{16})\.slice|aoe-session-([0-9a-f]{16})-.+\.scope|agent-([0-9a-f]{16})-.+\.service)$`)

func Path(cgroup string) string {
	path := ""
	for l := range strings.Lines(cgroup) {
		if p, ok := strings.CutPrefix(strings.TrimSpace(l), "0::"); ok {
			path = p
		}
	}
	return path
}

func Session(cgroup string) string {
	for part := range strings.SplitSeq(Path(cgroup), "/") {
		if m := sessionUnit.FindStringSubmatch(part); m != nil {
			return m[1] + m[2] + m[3]
		}
	}
	return ""
}

func Is(environ []string, cgroup string) bool {
	marked, forced := false, ""
	for _, kv := range environ {
		k, v, _ := strings.Cut(kv, "=")
		switch k {
		case Env:
			forced = v
		case "AOE_SESSION_ID", "AOE_ARTIFACT_DIR", "CLAUDECODE":
			marked = marked || v != ""
		}
	}
	switch forced {
	case "1":
		return true
	case "0":
		return false
	}
	return marked || Session(cgroup) != ""
}

func Process(pid int) (environ []string, cgroup string) {
	dir := "/proc/" + strconv.Itoa(pid)
	if b, err := os.ReadFile(dir + "/environ"); err == nil && len(b) > 0 {
		environ = strings.Split(strings.TrimRight(string(b), "\x00"), "\x00")
	}
	if b, err := os.ReadFile(dir + "/cgroup"); err == nil {
		cgroup = string(b)
	}
	return environ, cgroup
}

func Self(environ []string) bool {
	_, cgroup := Process(os.Getpid())
	return Is(environ, cgroup)
}
