package service

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
)

// options are the command-line settings of `adhibp service`. They come from
// the service's configured binary path (set by apply), never from SCM start
// arguments, which both services ignore.
type options struct {
	root string
	// statusGroup is the SID of the help-desk group allowed to read the
	// status pipe, in addition to Administrators. Empty: Administrators only.
	statusGroup string
}

// Main runs `adhibp service sync|audit` and returns the process exit code.
func Main(args []string, out, errOut io.Writer) int {
	if len(args) == 0 || (args[0] != "sync" && args[0] != "audit") {
		fmt.Fprintln(errOut, "usage: adhibp service sync|audit [--root dir] [--status-group SID]")
		return 2
	}
	fs := flag.NewFlagSet("service "+args[0], flag.ContinueOnError)
	fs.SetOutput(errOut)
	var o options
	fs.StringVar(&o.root, "root", DefaultRoot, "state directory")
	if args[0] == "sync" {
		fs.StringVar(&o.statusGroup, "status-group", "", "SID of the help-desk group that may read the status pipe")
	}
	if err := fs.Parse(args[1:]); err != nil {
		return 2
	}
	var err error
	if args[0] == "sync" {
		err = runSyncService(o)
	} else {
		err = runAuditService(o)
	}
	if err != nil {
		fmt.Fprintf(errOut, "service %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

// stderrLogf logs to stderr. Under the SCM this goes nowhere; events are
// the operator channel.
var stderrLogf = log.New(os.Stderr, "adhibp: ", log.LstdFlags).Printf

// svcRuntime is what both services build at start.
type svcRuntime struct {
	cfg   *config.Config
	paths Paths
	loc   *time.Location
	bus   *outputs.Bus
}

// setup loads the config and builds the event bus. If the Event Log output
// cannot be opened (the source is installed by apply), it carries on without
// it and logs to stderr.
func setup(root, svc string, secrets outputs.SecretSource) (*svcRuntime, error) {
	p := Paths{Root: root}
	cfg, err := config.Load(p.Config())
	if err != nil {
		return nil, err
	}
	loc, err := Location(cfg)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(p.Spool(svc), 0o750); err != nil {
		return nil, err
	}
	bus, err := outputs.NewBus(cfg.Outputs, p.Spool(svc), secrets)
	if err != nil && cfg.Outputs.EventLog {
		stderrLogf("outputs: %v; continuing without the Event Log", err)
		o := cfg.Outputs
		o.EventLog = false
		bus, err = outputs.NewBus(o, p.Spool(svc), secrets)
	}
	if err != nil {
		return nil, fmt.Errorf("outputs: %w", err)
	}
	return &svcRuntime{cfg: cfg, paths: p, loc: loc, bus: bus}, nil
}

// runAudit is the body of the audit service: one run, then stop.
func runAudit(ctx context.Context, o options) error {
	rt, err := setup(o.root, "audit", newSecretStore(Paths{Root: o.root}.Secret()))
	if err != nil {
		return err
	}
	defer rt.bus.Close()
	a := NewAuditService(rt.cfg, rt.paths, rt.bus, rt.loc, stderrLogf)
	err = a.RunOnce(ctx)
	if errors.Is(err, ErrOutsideWindow) {
		return nil // reported as 1302; not a service failure
	}
	return err
}

// runSync is the body of the sync service: the scheduler plus the status
// pipe, until ctx is done.
func runSync(ctx context.Context, o options, starter Starter) error {
	secrets := newSecretStore(Paths{Root: o.root}.Secret())
	rt, err := setup(o.root, "sync", secrets)
	if err != nil {
		return err
	}
	defer rt.bus.Close()
	s := NewSyncService(rt.cfg, rt.paths, rt.bus, starter, rt.loc, stderrLogf)
	pipeDone := make(chan struct{})
	go func() {
		defer close(pipeDone)
		if err := servePipe(ctx, o.statusGroup, s.Handler(secrets), stderrLogf); err != nil && ctx.Err() == nil {
			stderrLogf("status pipe: %v", err)
		}
	}()
	s.Serve(ctx, RealClock)
	<-pipeDone
	return nil
}
