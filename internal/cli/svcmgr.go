package cli

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"strings"
)

// errNoService is State's error for a service that is not installed.
var errNoService = errors.New("the service does not exist")

// svcManager is the part of the Service Control Manager that upgrade uses.
type svcManager interface {
	// State is "stopped", "running" or "pending" (any start, stop, pause
	// or continue in progress, or paused); errNoService when name is not
	// installed.
	State(name string) (string, error)
	// Stop stops a service and waits up to 30 s until it is stopped. A
	// stopped service is left as it is.
	Stop(ctx context.Context, name string) error
	// Start starts a stopped service and waits while it is start-pending.
	Start(ctx context.Context, name string) error
	// BinaryPath is the exe path from the service's configuration, with
	// quotes and arguments removed.
	BinaryPath(name string) (string, error)
}

// runExecutable runs path with args and returns what it wrote.
func runExecutable(ctx context.Context, path string, args ...string) (stdout, stderr string, err error) {
	var o, e bytes.Buffer
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.Stdout, cmd.Stderr = &o, &e
	err = cmd.Run()
	return o.String(), e.String(), err
}

// copyFileSync copies src to dst, which must not exist (so a new file
// inherits its folder's ACL and nothing is overwritten in place), and
// flushes it to disk.
func copyFileSync(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()
	out, err := os.OpenFile(dst, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		os.Remove(dst)
		return err
	}
	if err := out.Close(); err != nil {
		os.Remove(dst)
		return err
	}
	return nil
}

// restartVia restarts name only if it is not stopped: stop (waiting for
// stopped), then start. A stopped service is left stopped.
func restartVia(ctx context.Context, m svcManager, name string) (restarted bool, err error) {
	st, err := m.State(name)
	if err != nil {
		return false, err
	}
	if st == "stopped" {
		return false, nil
	}
	if err := m.Stop(ctx, name); err != nil {
		return false, err
	}
	if err := m.Start(ctx, name); err != nil {
		return false, err
	}
	return true, nil
}

// exePath is the executable in a service command line: the quoted part or,
// unquoted, up to and including ".exe" (else up to the first space).
func exePath(cmd string) string {
	cmd = strings.TrimSpace(cmd)
	if rest, ok := strings.CutPrefix(cmd, `"`); ok {
		p, _, _ := strings.Cut(rest, `"`)
		return p
	}
	if i := strings.Index(strings.ToLower(cmd), ".exe"); i >= 0 {
		return cmd[:i+len(".exe")]
	}
	p, _, _ := strings.Cut(cmd, " ")
	return p
}
