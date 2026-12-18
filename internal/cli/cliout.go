package cli

import (
	"fmt"
	"path/filepath"
	"sync/atomic"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
	"github.com/litobro/ad-hibp-audit/internal/plan"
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

// syslogOutputs reads the syslog targets from the config. An unreadable
// config gives none: the platform channel still records the event.
func syslogOutputs(cfgPath string) config.Outputs {
	cfg, err := config.Load(cfgPath)
	if err != nil {
		return config.Outputs{AccountNames: "plain", EventLog: config.EventLogConfig{LegacyApplicationLog: true}}
	}
	return config.Outputs{Syslog: cfg.Outputs.Syslog, AccountNames: cfg.Outputs.AccountNames, EventLog: cfg.Outputs.EventLog}
}

// deliverEvent records a CLI event (design section 8). The Event Log is the
// primary channel on Windows (stderr elsewhere); the same event also goes to
// the configured syslog targets and, as a JSON line, to the CLI's own
// events\cli folder, so admin actions reach the SIEM. JSON lines are never
// written into outputs.jsonl.dir or a service's events folder: a gMSA may be
// able to write there and redirect the administrator's write. Delivery is
// best effort and bounded by cliCloseWait: it never fails or blocks the
// action, and a broken output never takes the others down.
func (e *env) deliverEvent(ev events.Event) {
	root, cfgPath := e.outputLocation()
	spool := service.Paths{Root: root}.Spool("cli")
	sys := syslogOutputs(cfgPath)
	if !platformEventLog {
		fmt.Fprintln(e.errOut, events.CEF(ev, "cli"))
	}
	all := sys
	all.EventLog.Enabled = platformEventLog
	if sendEvent(ev, all, spool, e.channelNotice) != nil {
		if platformEventLog {
			if err := sendEvent(ev, config.Outputs{EventLog: config.EventLogConfig{Enabled: true, LegacyApplicationLog: sys.EventLog.LegacyApplicationLog}, AccountNames: sys.AccountNames}, "", e.channelNotice); err != nil {
				fmt.Fprintf(e.errOut, "adhibp: event log unavailable (%v); event %d: %s\n", err, ev.ID, ev.Name)
			}
		}
		if len(sys.Syslog) > 0 {
			if err := sendEvent(ev, sys, spool, e.channelNotice); err != nil {
				fmt.Fprintf(e.errOut, "adhibp: event %d not sent to syslog: %v\n", ev.ID, err)
			}
		}
	}
	if err := e.writeCLIJSONL(root, events.ApplyNames(ev, sys.AccountNames, nil)); err != nil {
		fmt.Fprintf(e.errOut, "adhibp: event %d: JSON lines skipped: %v\n", ev.ID, err)
	}
}

// writeCLIJSONL appends ev to events\cli\events-YYYY-MM-DD.jsonl after
// checking the folder with the plan host's rules (trusted owner, no reparse
// point, no untrusted writer). The file is opened without following a
// reparse point.
func (e *env) writeCLIJSONL(root string, ev events.Event) error {
	if e.newHost == nil {
		return fmt.Errorf("no host checks available")
	}
	h, err := e.newHost(root)
	if err != nil {
		return err
	}
	if err := plan.CheckAdminFolder(h, plan.CLIEventsDir(root)); err != nil {
		return err
	}
	name := filepath.Join(service.Paths{Root: root}.CLIEvents(), "events-"+ev.Time.UTC().Format("2006-01-02")+".jsonl")
	return appendNoFollow(name, append(events.JSON(ev), '\n'))
}

// sendEvent delivers ev through a bus built from oc and closes it within
// cliCloseWait. Only a bus that cannot be built is an error; once built,
// delivery is best effort.
func sendEvent(ev events.Event, oc config.Outputs, spool string, notice func(string)) error {
	if !oc.EventLog.Enabled && len(oc.Syslog) == 0 {
		return nil
	}
	bus, err := outputs.NewBus(oc, spool, nil, outputs.WithCloseTimeout(cliCloseWait), outputs.WithNotice(notice))
	if err != nil {
		return err
	}
	bus.Emit(ev)
	_ = bus.Close()
	return nil
}

// channelNoticed makes the bus notice (the Event Log channels are not
// registered) print once per process: every event builds its own bus.
var channelNoticed atomic.Bool

// channelNotice writes a bus notice to the command's errOut, which the
// dashboard buffers, once per process.
func (e *env) channelNotice(s string) {
	if channelNoticed.CompareAndSwap(false, true) {
		fmt.Fprintln(e.errOut, "adhibp: "+s)
	}
}
