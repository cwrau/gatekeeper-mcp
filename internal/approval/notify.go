package approval

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"strconv"
)

// Notification is what a Notifier delivers to the human. URL may carry the
// single-use approval secret (always does by default; only when the
// approval.notify_url_template has {secret} otherwise) and must never be logged
// or shown to the agent.
type Notification struct {
	Kind, ID, Summary, URL string
	Action                 string
	Tier                   int
}

type Notifier interface {
	Notify(ctx context.Context, n Notification) error
}

// ExecNotifier runs Argv with the notification data in GATEKEEPER_* environment
// variables. Nothing from the Notification ever reaches argv.
type ExecNotifier struct{ Argv []string }

func (e ExecNotifier) Notify(ctx context.Context, n Notification) error {
	if len(e.Argv) == 0 {
		return nil
	}
	cmd := exec.CommandContext(ctx, e.Argv[0], e.Argv[1:]...) //nolint:gosec // Argv is the operator-configured notify_command; notification data only travels in env vars
	approvalID, actionID := n.ID, ""
	if n.Kind == "action" {
		approvalID, actionID = "", n.ID
	}
	cmd.Env = append(os.Environ(),
		"GATEKEEPER_KIND="+n.Kind,
		"GATEKEEPER_APPROVAL_ID="+approvalID,
		"GATEKEEPER_ACTION="+n.Action,
		"GATEKEEPER_ACTION_ID="+actionID,
		"GATEKEEPER_SUMMARY="+n.Summary,
		"GATEKEEPER_TIER="+strconv.Itoa(n.Tier),
		"GATEKEEPER_URL="+n.URL,
	)
	if err := cmd.Run(); err != nil {
		return fmt.Errorf("notifier %q: %w", e.Argv[0], err)
	}
	return nil
}
