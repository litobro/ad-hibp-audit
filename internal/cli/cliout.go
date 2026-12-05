package cli

import (
	"fmt"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
	"github.com/litobro/ad-hibp-audit/internal/service"
)

// cliCloseWait bounds how long a command waits for its events to be
// delivered. Whatever a syslog target has not taken by then stays in
// spool\cli and goes out with the next command's events.
const cliCloseWait = 3 * time.Second

// outputLocation is the state root and config file of the running command,
// read from its own --root and --config flags, or the defaults.
func (e *env) outputLocation() (root, cfgPath string) {
	root = service.DefaultRoot
	if e.flags != nil {
		if f := e.flags.Lookup("root"); f != nil && f.Value.String() != "" {
			root = f.Value.String()
		}
		if f := e.flags.Lookup("config"); f != nil && f.Value.String() != "" {
			return root, f.Value.String()
		}
	}
	return root, service.Paths{Root: root}.Config()
}

// siemOutputs reads the syslog targets and JSON lines folder from the
// config. An unreadable config gives none: the platform channel still
// records the event.
func siemOutputs(cfgPath string) (config.Outputs, string) {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return config.Outputs{AccountNames: "plain"}, ""
	}
	oc := config.Outputs{Syslog: cfg.Outputs.Syslog, AccountNames: cfg.Outputs.AccountNames}
	dir := ""
	if cfg.Outputs.JSONL != nil {
		dir = cfg.Outputs.JSONL.Dir
	}
	return oc, dir
}

// deliverEvent records a CLI event (design section 8). The Event Log is the
// primary channel on Windows (stderr elsewhere); the same event also goes to
// the configured syslog targets and JSON lines folder so admin actions reach
// the SIEM. Delivery is best effort and bounded by cliCloseWait: it never
// fails or blocks the action, and a broken output never takes the others
// down.
func (e *env) deliverEvent(ev events.Event) {
	root, cfgPath := e.outputLocation()
	spool := service.Paths{Root: root}.Spool("cli")
	siem, jsonlDir := siemOutputs(cfgPath)
	hasSIEM := len(siem.Syslog) > 0 || jsonlDir != ""
	if !platformEventLog {
		fmt.Fprintln(e.errOut, events.CEF(ev, "cli"))
	}
	all := siem
	all.EventLog = platformEventLog
	if sendEvent(ev, all, spool, jsonlDir) == nil {
		return
	}
	if platformEventLog {
		if err := sendEvent(ev, config.Outputs{EventLog: true, AccountNames: siem.AccountNames}, "", ""); err != nil {
			fmt.Fprintf(e.errOut, "adhibp: event log unavailable (%v); event %d: %s\n", err, ev.ID, ev.Name)
		}
	}
	if hasSIEM {
		if err := sendEvent(ev, siem, spool, jsonlDir); err != nil {
			fmt.Fprintf(e.errOut, "adhibp: event %d not sent to syslog or JSON lines: %v\n", ev.ID, err)
		}
	}
}

// sendEvent delivers ev through a bus built from oc and closes it within
// cliCloseWait. Only a bus that cannot be built is an error; once built,
// delivery is best effort.
func sendEvent(ev events.Event, oc config.Outputs, spool, jsonlDir string) error {
	if !oc.EventLog && len(oc.Syslog) == 0 && jsonlDir == "" {
		return nil
	}
	opts := []outputs.Option{outputs.WithCloseTimeout(cliCloseWait)}
	if jsonlDir != "" {
		opts = append(opts, outputs.WithJSONLDir(jsonlDir))
	}
	bus, err := outputs.NewBus(oc, spool, nil, opts...)
	if err != nil {
		return err
	}
	bus.Emit(ev)
	_ = bus.Close()
	return nil
}
