package config

import (
	"regexp"
)

// Reader says which process reads a config key, and so whether changing it
// needs the sync service restarted. The sync service reads the config once at
// start; the audit service is started by sync for every run and so always
// reads the current file; plan and apply read it per invocation.
type Reader int

const (
	// ReaderCLI keys are read only by plan/apply/status commands.
	ReaderCLI Reader = iota
	// ReaderSync keys are read by the long-running sync service at start.
	ReaderSync
	// ReaderAudit keys are read only by the audit service at its start.
	ReaderAudit
	// ReaderBoth keys are read by both services (or are of unknown owner).
	ReaderBoth
)

// readerTable classifies every LeafPaths entry. TestEveryKeyClassified fails
// when a config key is added without an entry here. When unsure use
// ReaderBoth: a needless sync restart is cheap, a missed one leaves a stale
// setting.
var readerTable = map[string]Reader{
	"version": ReaderCLI,

	// Domain identity, DC choice: both services pick a DC (service/sync.go,
	// service/audit.go); dc.replicate is read by the audit but must also
	// take effect on the sync service's own DC selection.
	"domains[].name":           ReaderBoth,
	"domains[].dc.prefer":      ReaderBoth,
	"domains[].dc.fallbacks[]": ReaderBoth,
	"domains[].dc.replicate":   ReaderBoth,

	// Identities: the audit reads the sync gMSA name (snapshot grant) and
	// its own; the sync service reads its gMSA. Host names are used by
	// plan/apply only.
	"domains[].identities.sync.gmsa":  ReaderBoth,
	"domains[].identities.sync.host":  ReaderCLI,
	"domains[].identities.audit.gmsa": ReaderAudit,
	"domains[].identities.audit.host": ReaderCLI,

	// Staged PSO changes: plan/apply and the PSO service read the PSO
	// identity. The sync service adds its start-pso job and relays
	// events\pso only when policies.staging is on at its start, so turning
	// staging on or off restarts it.
	"domains[].identities.pso.gmsa": ReaderCLI,
	"domains[].identities.pso.host": ReaderCLI,
	"domains[].policies.staging":    ReaderSync,

	// Policies: the PSOs are written to AD by apply; only the audit reads
	// the rotate group name (service/audit.go).
	"domains[].policies.baseline.group":             ReaderCLI,
	"domains[].policies.baseline.precedence":        ReaderCLI,
	"domains[].policies.baseline.min_length":        ReaderCLI,
	"domains[].policies.baseline.complexity":        ReaderCLI,
	"domains[].policies.baseline.history":           ReaderCLI,
	"domains[].policies.baseline.max_age":           ReaderCLI,
	"domains[].policies.baseline.min_age":           ReaderCLI,
	"domains[].policies.baseline.lockout.threshold": ReaderCLI,
	"domains[].policies.baseline.lockout.duration":  ReaderCLI,
	"domains[].policies.baseline.lockout.window":    ReaderCLI,
	"domains[].policies.rotate.group":               ReaderAudit,
	"domains[].policies.rotate.precedence":          ReaderCLI,
	"domains[].policies.rotate.inherit":             ReaderCLI,
	"domains[].policies.rotate.max_age":             ReaderCLI,
	"domains[].policies.rotate.min_age":             ReaderCLI,

	// Shadow rules: the sync service runs them (internal/syncer).
	"domains[].shadow[].group":               ReaderSync,
	"domains[].shadow[].include[].ou":        ReaderSync,
	"domains[].shadow[].exclude[].ou":        ReaderSync,
	"domains[].shadow[].enabled_only":        ReaderSync,
	"domains[].shadow[].max_removed_per_run": ReaderSync,

	// Audit settings read by the audit service (internal/audit,
	// service/audit.go).
	"domains[].audit.grace_days":              ReaderAudit,
	"domains[].audit.replication_concurrency": ReaderAudit,

	// Read by both: scope feeds the syncer's WouldBeMembersOf and the
	// audit; window bounds the audit start in sync and the audit itself.
	"domains[].audit.scope[]": ReaderBoth,
	"domains[].audit.window":  ReaderBoth,

	// Enforcement: read by the audit run (internal/audit/enforce.go).
	"domains[].enforcement.mode":             ReaderAudit,
	"domains[].enforcement.report_only_runs": ReaderAudit,
	"domains[].enforcement.backlog.mode":     ReaderAudit,
	"domains[].enforcement.backlog.per_day":  ReaderAudit,
	"domains[].enforcement.max_new_per_run":  ReaderAudit,

	// Passed by apply to the sync service as --status-group.
	"domains[].status_group": ReaderSync,

	// Schedule: the sync service schedules its jobs from these; the audit
	// reads the timezone and audit time to decide its run kind.
	"schedule.timezone": ReaderBoth,
	"schedule.sync":     ReaderSync,
	"schedule.hashes":   ReaderSync,
	"schedule.audit":    ReaderBoth,

	// Hash store: sync downloads (mode, concurrency); the audit checks the
	// store age (max_age) and mode.
	"hashes.mode":        ReaderBoth,
	"hashes.max_age":     ReaderBoth,
	"hashes.concurrency": ReaderSync,

	// Outputs: both services build an event bus from them (service/cmd.go),
	// and sync relays the audit's email.
	"outputs.eventlog.enabled":                ReaderBoth,
	"outputs.eventlog.legacy_application_log": ReaderBoth,
	"outputs.syslog[].target":                 ReaderBoth,
	"outputs.syslog[].format":                 ReaderBoth,
	"outputs.email.smtp":                      ReaderBoth,
	"outputs.email.tls":                       ReaderBoth,
	"outputs.email.auth":                      ReaderBoth,
	"outputs.email.from":                      ReaderBoth,
	"outputs.email.username":                  ReaderBoth,
	"outputs.email.ca_file":                   ReaderBoth,
	"outputs.email.admin_to[]":                ReaderBoth,
	"outputs.email.digest":                    ReaderBoth,
	"outputs.email.alerts":                    ReaderBoth,
	"outputs.email.names":                     ReaderBoth,
	"outputs.jsonl.dir":                       ReaderBoth,
	"outputs.account_names":                   ReaderBoth,
}

var indexRE = regexp.MustCompile(`\[\d+\]`)

// ReaderOf returns who reads the key at path (indexes allowed, such as
// "domains[0].dc.replicate"). An unknown path is ReaderBoth.
func ReaderOf(path string) Reader {
	if r, ok := readerTable[indexRE.ReplaceAllString(path, "[]")]; ok {
		return r
	}
	return ReaderBoth
}

// NeedsSyncRestart reports whether any change is to a key the sync service
// reads at start.
func NeedsSyncRestart(changes []KeyChange) bool {
	for _, c := range changes {
		if r := ReaderOf(c.Path); r == ReaderSync || r == ReaderBoth {
			return true
		}
	}
	return false
}
