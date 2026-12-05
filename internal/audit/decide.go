// Package audit holds the pure decision engine for the breached-password
// audit (design section 6.4). Decide does no I/O and never reads the clock.
package audit

import (
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// Action is what the runner should do for one account.
type Action int

const (
	None         Action = iota // nothing to do
	Flag                       // record orig pwdLastSet, write -1, add to group
	FlagNoGrace                // add to group only (privileged: expires now)
	ReportOnly                 // cannot or must not enforce; report it
	Repeat                     // flagged account changed password, still breached
	Clear                      // remove from group, close the flag as cleared
	Adopt                      // in group with no ledger row: create a flag, no write
	Close                      // account disabled: close the ledger row, remove from group
	EnforceRetry               // flag is enforce_failed and still breached: retry the -1 write
)

// Severity of a privileged account's finding (section 6.4: kept even when the
// row is report-only).
const privilegedSeverity = 9

// Event IDs used by the table (see internal/events).
const (
	evFlagged    = 1100
	evCleared    = 1101
	evPrivileged = 1102
	evNoExpire   = 1103
	evSPN        = 1104
	evException  = 1105
	evRepeat     = 1106
	evEnforceErr = 1107
)

// Input is everything Decide needs about one account.
type Input struct {
	User          ad.User
	Privileged    bool // adminCount=1 or member of a privileged group
	Breached      bool
	Excepted      bool // covered by a valid, unexpired exception
	InRotateGroup bool
	RunComplete   bool // the run was not partial
	Flag          *state.Flag
}

// Decision is the engine's verdict. Severity 0 means the event's default.
type Decision struct {
	Action   Action
	Event    int
	Reason   string
	Severity int
}

// changeTolerance is added to the flag time before comparing. The tool's own
// "-1" write sets pwdLastSet to the moment it ran, which is at or just after
// FlaggedAt; without the margin that reset would look like a user change.
const changeTolerance = 5 * time.Second

const filetimeEpochOffset = 116444736000000000 // 100ns ticks from 1601 to 1970

// FileTime converts t to a Windows FILETIME (100ns ticks since 1601-01-01 UTC).
func FileTime(t time.Time) int64 {
	return t.UTC().UnixNano()/100 + filetimeEpochOffset
}

// passwordChanged reports whether the user changed the password after the flag
// was raised: pwdLastSet strictly greater than the flag time plus 5s.
func passwordChanged(u ad.User, f *state.Flag) bool {
	return u.PwdLastSet > FileTime(f.FlaggedAt)+int64(changeTolerance/(100*time.Nanosecond))
}

// Decide applies the section 6.4 table. Precedence: close, flagged-state
// rules, adoption, report-only, then new flag.
//
// Report-only rows apply only to accounts with no ledger row and not already
// in the rotate group; a flagged or adopted account follows its flag rules.
// Among report-only rows the order is exception (1105), password never
// expires (1103), SPN (1104).
//
// Deleted accounts are not visible as ad.User; the runner handles them.
func Decide(in Input) Decision {
	flag := in.Flag
	if flag != nil && flag.Status == "closed" {
		flag = nil
	}

	// 1. Disabled accounts are closed and leave the group.
	if !in.User.Enabled {
		if flag != nil || in.InRotateGroup {
			return Decision{Action: Close, Event: evCleared, Reason: "disabled"}
		}
		return Decision{Action: None}
	}

	// 2. Flagged-state rules.
	if flag != nil {
		return decideFlagged(in, flag)
	}

	// 3. In the group with no ledger row.
	if in.InRotateGroup {
		if in.Breached {
			return Decision{Action: Adopt, Event: evFlagged, Reason: "adopted"}
		}
		if in.RunComplete {
			return Decision{Action: Clear, Event: evCleared, Reason: "adopted account clean"}
		}
		return Decision{Action: None}
	}

	if !in.Breached {
		return Decision{Action: None}
	}

	// 4. Report-only rows.
	sev := 0
	if in.Privileged {
		sev = privilegedSeverity
	}
	switch {
	case in.Excepted:
		return Decision{Action: ReportOnly, Event: evException, Reason: "exception", Severity: sev}
	case in.User.PwdNeverExpires:
		return Decision{Action: ReportOnly, Event: evNoExpire, Reason: "password never expires", Severity: sev}
	case in.User.HasSPN:
		return Decision{Action: ReportOnly, Event: evSPN, Reason: "has SPN", Severity: sev}
	}

	// 5. New flag.
	if in.Privileged {
		return Decision{Action: FlagNoGrace, Event: evPrivileged, Reason: "privileged", Severity: privilegedSeverity}
	}
	d := Decision{Action: Flag, Event: evFlagged}
	if in.User.PwdLastSet == 0 {
		d.Reason = "no-reset: pwdLastSet already 0, group add only"
	}
	return d
}

func decideFlagged(in Input, f *state.Flag) Decision {
	if f.Status == "enforce_failed" {
		switch {
		case in.Breached:
			return Decision{Action: EnforceRetry, Event: evEnforceErr, Reason: "enforce failed, retrying"}
		case in.RunComplete:
			return Decision{Action: Clear, Event: evCleared, Reason: "clean"}
		}
		return Decision{Action: None}
	}
	if !passwordChanged(in.User, f) {
		return Decision{Action: None} // stays flagged
	}
	if in.Breached {
		return Decision{Action: Repeat, Event: evRepeat, Reason: "password changed, still breached"}
	}
	if in.RunComplete {
		return Decision{Action: Clear, Event: evCleared, Reason: "clean"}
	}
	return Decision{Action: None}
}
