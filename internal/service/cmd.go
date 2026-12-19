package service

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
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
	// logf is the diagnostic logger: the service's log file plus stderr
	// (set by runSyncService and runAuditService). Nil means stderr only.
	logf func(format string, args ...any)
	// guard, when set, is told the service's event bus so a stop that
	// hangs can still be reported (test-run fix item 3).
	guard *stopGuard
}

func (o options) logger() func(string, ...any) {
	if o.logf != nil {
		return o.logf
	}
	return stderrLogf
}

// Main runs `adhibp service sync|audit|pso` and returns the process exit
// code.
func Main(args []string, out, errOut io.Writer) int {
	if len(args) == 0 || (args[0] != "sync" && args[0] != "audit" && args[0] != "pso") {
		fmt.Fprintln(errOut, "usage: adhibp service sync|audit|pso [--root dir] [--status-group SID]")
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
	switch args[0] {
	case "sync":
		err = runSyncService(o)
	case "audit":
		err = runAuditService(o)
	default:
		err = runPSOService(o)
	}
	if err != nil {
		fmt.Fprintf(errOut, "service %s: %v\n", args[0], err)
		return 1
	}
	return 0
}

// stderrLogf logs to stderr. Under the SCM stderr goes nowhere, so the
// services log through options.logf, which also writes
// <root>\logs\<service>\service.log; stderrLogf is the fallback.
var stderrLogf = log.New(os.Stderr, "adhibp: ", log.LstdFlags).Printf

// jobDrainGrace bounds the wait for pipe-started jobs at shutdown.
const jobDrainGrace = 30 * time.Second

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
func setup(root, svc string, secrets outputs.SecretSource, edit func(*config.Outputs) []outputs.Option, logf func(string, ...any)) (*svcRuntime, error) {
	p := Paths{Root: root}
	cfg, err := config.Load(p.Config())
	if err != nil {
		return nil, err
	}
	loc, err := Location(cfg)
	if err != nil {
		return nil, err
	}
	// The PSO service has no syslog output (runPSO drops it), so it needs
	// no spool, which its gMSA could not create.
	if svc != "pso" {
		if err := os.MkdirAll(p.Spool(svc), 0o750); err != nil {
			return nil, err
		}
	}
	oc := cfg.Outputs
	// Under the SCM stderr goes nowhere: an output's notices (an Event Log
	// channel not registered) go to the service's diagnostic log.
	extra := []outputs.Option{outputs.WithNotice(func(s string) { logf("outputs: %s", s) })}
	if oc.JSONL != nil && oc.JSONL.Dir != "" {
		extra = append(extra, outputs.WithJSONLDir(oc.JSONL.Dir))
	}
	if edit != nil {
		extra = append(extra, edit(&oc)...) // later options win
	}
	bus, err := outputs.NewBus(oc, p.Spool(svc), secrets, extra...)
	if err != nil && oc.EventLog.Enabled {
		logf("outputs: %v; continuing without the Event Log", err)
		oc.EventLog.Enabled = false
		bus, err = outputs.NewBus(oc, p.Spool(svc), secrets, extra...)
	}
	if err != nil {
		return nil, fmt.Errorf("outputs: %w", err)
	}
	return &svcRuntime{cfg: cfg, paths: p, loc: loc, bus: bus}, nil
}

// runAudit is the body of the audit service: one run, then stop.
func runAudit(ctx context.Context, o options) error {
	// The audit service sends no email (the SMTP secret is the sync
	// identity's); it writes its events to a JSON lines file that the sync
	// service relays from.
	logf := o.logger()
	rt, err := setup(o.root, "audit", nil, func(oc *config.Outputs) []outputs.Option {
		oc.Email = nil
		return []outputs.Option{outputs.WithJSONLDir(Paths{Root: o.root}.AuditEvents())}
	}, logf)
	if err != nil {
		return err
	}
	defer rt.bus.Close()
	o.guard.setEmitter(rt.bus)
	a := NewAuditService(rt.cfg, rt.paths, rt.bus, rt.loc, logf)
	err = a.RunOnce(ctx)
	if errors.Is(err, ErrOutsideWindow) {
		return nil // reported as 1302; not a service failure
	}
	return err
}

// runPSO is the body of the PSO service: apply the due staged PSO changes
// once, then stop. Like the audit it sends no email; it writes its events
// to a JSON lines file that the sync service relays from. It has no syslog
// output (no spool).
func runPSO(ctx context.Context, o options) error {
	logf := o.logger()
	rt, err := setup(o.root, "pso", nil, func(oc *config.Outputs) []outputs.Option {
		oc.Email = nil
		oc.Syslog = nil
		return []outputs.Option{outputs.WithJSONLDir(Paths{Root: o.root}.PSOEvents())}
	}, logf)
	if err != nil {
		return err
	}
	defer rt.bus.Close()
	o.guard.setEmitter(rt.bus)
	return NewPSOService(rt.cfg, rt.paths, rt.bus, logf).RunOnce(ctx)
}

// psoRelayOutputs is the outputs the sync relays adhibp-pso's events to:
// email and syslog (adhibp-pso writes the Event Log and JSON lines
// itself). ok is false when staging is off or there is neither.
func psoRelayOutputs(cfg *config.Config) (oc config.Outputs, ok bool) {
	if !cfg.Domain().Policies.Staging || cfg.Outputs.Email == nil && len(cfg.Outputs.Syslog) == 0 {
		return config.Outputs{}, false
	}
	return config.Outputs{Email: cfg.Outputs.Email, Syslog: cfg.Outputs.Syslog, AccountNames: "plain"}, true
}

// runSync is the body of the sync service: the scheduler plus the status
// pipe, until ctx is done.
func runSync(ctx context.Context, o options, starter Starter) error {
	logf := o.logger()
	secrets := newSecretStore(Paths{Root: o.root}.Secret())
	rt, err := setup(o.root, "sync", secrets, nil, logf)
	if err != nil {
		return err
	}
	defer rt.bus.Close()
	o.guard.setEmitter(rt.bus)
	s := NewSyncService(rt.cfg, rt.paths, rt.bus, starter, rt.loc, logf)
	if rt.cfg.Outputs.Email != nil {
		// Email-only bus for relayed audit alerts. Names were already
		// treated by the audit's bus, so they pass through unchanged here.
		relay, err := outputs.NewBus(config.Outputs{Email: rt.cfg.Outputs.Email, AccountNames: "plain"}, rt.paths.Spool("sync"), secrets)
		if err != nil {
			return fmt.Errorf("relay output: %w", err)
		}
		defer relay.Close()
		s.Relay = busSink{relay}
	}
	if oc, ok := psoRelayOutputs(rt.cfg); ok {
		// adhibp-pso has no email or syslog output: the sync relays its
		// events to both. Its own spool, apart from the sync bus's.
		relay, err := outputs.NewBus(oc, filepath.Join(rt.paths.Spool("sync"), "pso"), secrets,
			outputs.WithNotice(func(s string) { logf("outputs (pso relay): %s", s) }))
		if err != nil {
			return fmt.Errorf("pso relay output: %w", err)
		}
		defer relay.Close()
		s.PSORelay = busSink{relay}
	}
	s.SetRunContext(ctx) // before the pipe is served: pipe jobs stop with the service
	pipeDone := make(chan struct{})
	go func() {
		defer close(pipeDone)
		if err := servePipe(ctx, o.statusGroup, s.Handler(secrets), logf); err != nil && ctx.Err() == nil {
			// Not silent under the SCM: status and secrets set are down.
			logf("status pipe: %v", err)
			emit(s, logf, events.EvPipeUnavailable, map[string]string{"detail": "pipe_unavailable"})
		}
	}()
	s.Serve(ctx, RealClock)
	<-pipeDone
	// Let pipe-started jobs finish or notice the cancelled context and flush
	// their events before the buses close.
	if !s.WaitJobsTimeout(jobDrainGrace) {
		logf("jobs started over the pipe were still running after %s", jobDrainGrace)
	}
	return nil
}
