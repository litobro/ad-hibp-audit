package cli

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
)

// noSecrets stands in for the sync service's DPAPI store, which only the sync
// identity can open.
type noSecrets struct{}

func (noSecrets) SMTPPassword() (string, error) {
	return "", errors.New("the SMTP password is held by the sync service and cannot be read from the CLI; test with auth none, or wait for the digest")
}

// Test runs `adhibp test email|syslog`.
func Test(args []string, out, errOut io.Writer) int { return runTest(args, defaultEnv(out, errOut)) }

func runTest(args []string, e *env) int {
	if len(args) == 0 || (args[0] != "email" && args[0] != "syslog") {
		return e.finish("test", usagef("usage: adhibp test email|syslog\n\ntest email sends a sample digest and works from the CLI only with outputs.email.auth: none; with plain or login the password is held by the sync service, which the CLI cannot read."))
	}
	var c common
	fs := e.newFlags("test " + args[0])
	c.add(fs, false)
	if _, err := parse(fs, args[1:]); err != nil {
		return 2
	}
	cfg, _, _, err := c.loadConfig()
	if err != nil {
		return e.finish("test", err)
	}
	var oc config.Outputs
	oc.AccountNames = "plain"
	switch args[0] {
	case "email":
		if cfg.Outputs.Email == nil {
			return e.finish("test", errors.New("outputs.email is not configured"))
		}
		oc.Email = cfg.Outputs.Email
	case "syslog":
		if len(cfg.Outputs.Syslog) == 0 {
			return e.finish("test", errors.New("outputs.syslog is not configured"))
		}
		oc.Syslog = cfg.Outputs.Syslog
	}
	spool := filepath.Join(c.root, "spool", "cli")
	if err := os.MkdirAll(spool, 0o750); err != nil {
		return e.finish("test", err)
	}
	bus, err := outputs.NewBus(oc, spool, noSecrets{})
	if err != nil {
		return e.finish("test", err)
	}
	defer bus.Close()
	switch args[0] {
	case "email":
		if err := bus.Digest(e.now(), outputs.DigestData{Counts: map[int]int{}, NextRuns: map[string]time.Time{}}); err != nil {
			return e.finish("test", fmt.Errorf("sending the sample digest: %w", err))
		}
		fmt.Fprintf(e.out, "sample digest sent to %v\n", cfg.Outputs.Email.AdminTo)
	case "syslog":
		ev, err := events.New(events.EvJobStart, map[string]string{"job": "test"})
		if err != nil {
			return e.finish("test", err)
		}
		bus.Emit(ev)
		if err := bus.Close(); err != nil {
			return e.finish("test", err)
		}
		fmt.Fprintf(e.out, "sample event 1000 sent to %d syslog target(s); delivery is asynchronous, so confirm it arrived (undelivered events wait in %s)\n", len(oc.Syslog), spool)
	}
	return 0
}
