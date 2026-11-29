package scratch

import (
	"errors"
	"fmt"

	"github.com/cwrau/gatekeeper-mcp/internal/gitexec"
)

var ErrUnsignable = errors.New("commit cannot be re-signed")

type UnsignableError struct {
	SHA   string
	Cause error
}

func (e *UnsignableError) Error() string {
	return fmt.Sprintf("%v: %s: %v", ErrUnsignable, e.SHA, e.Cause)
}

func (e *UnsignableError) Is(target error) bool { return target == ErrUnsignable }

func (e *UnsignableError) Unwrap() error { return e.Cause }

func checkRecreatable(c PlanCommit) error {
	if c.Encoded {
		return errors.New("the commit has an encoding header")
	}
	return gitexec.CheckCommitTreeInput(gitexec.CommitTreeInput{
		Tree: c.Tree, Parents: c.Parents, Message: c.Message,
		AuthorName: c.AuthorName, AuthorEmail: c.AuthorEmail, AuthorDate: c.AuthorDate,
	})
}
