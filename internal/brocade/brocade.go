// Package brocade defines how the app reads from and writes to the ICX switch.
// Implementations live in subpackages: snmp (operational reads), ssh (CLI), fake (fixtures).
package brocade

import (
	"context"
	"io"

	"github.com/CS-5/brocadectl/internal/model"
)

// Collector polls operational state.
type Collector interface {
	Collect(ctx context.Context) (*model.Snapshot, error)
}

// CLI runs commands on the switch over an interactive session.
type CLI interface {
	// Exec runs privileged-exec commands (show ..., write memory) and returns the combined output.
	Exec(ctx context.Context, cmds ...string) (string, error)
	// Configure runs cmds inside "configure terminal" ... "end" and returns the combined output.
	// FastIron reports errors inline, so callers should show the output to the user.
	Configure(ctx context.Context, cmds ...string) (string, error)
}

// Terminal opens interactive CLI sessions for the browser console.
type Terminal interface {
	// OpenShell starts an interactive session with a PTY of the given size. Reads return the
	// switch's raw output; writes send keystrokes. Close ends the session.
	OpenShell(ctx context.Context, cols, rows int) (Shell, error)
}

type Shell interface {
	io.ReadWriteCloser
	Resize(cols, rows int) error
}
