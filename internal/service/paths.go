package service

import (
	"fmt"
	"path/filepath"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/schedule"
)

// Service names.
const (
	SyncServiceName  = "adhibp-sync"
	AuditServiceName = "adhibp-audit"
	// PSOServiceName applies due staged PSO changes (policies.staging).
	PSOServiceName = "adhibp-pso"
)

// DefaultRoot is the state directory on the host (design section 5.2).
const DefaultRoot = `C:\ProgramData\adhibp`

// Paths locates the files under the state directory.
type Paths struct{ Root string }

func (p Paths) Config() string { return filepath.Join(p.Root, "adhibp.yaml") }

// SyncDir holds everything only the sync service writes; AuditDir holds
// what only the audit service writes. Neither service opens the other's
// database: the audit publishes Snapshot, the one file in AuditDir the
// sync gMSA may read (apply and the audit service set the ACLs).
func (p Paths) SyncDir() string  { return filepath.Join(p.Root, "state", "sync") }
func (p Paths) AuditDir() string { return filepath.Join(p.Root, "state", "audit") }
func (p Paths) StateDB() string  { return filepath.Join(p.SyncDir(), "state.db") }
func (p Paths) AuditDB() string  { return filepath.Join(p.AuditDir(), "audit.db") }

// Desired is the desired state apply writes for the hourly drift check
// (Administrators write, the sync gMSA reads).
func (p Paths) Desired() string { return filepath.Join(p.Root, "state", "desired.json") }

// DriftState is the sync service's record of the drift findings it has
// reported.
func (p Paths) DriftState() string { return filepath.Join(p.SyncDir(), "drift.json") }

// Override is the one-shot permission to run the audit outside its window.
func (p Paths) Override() string { return filepath.Join(p.AuditDir(), "override.json") }

func (p Paths) Snapshot() string { return filepath.Join(p.AuditDir(), "snapshot.json") }

// AdminDir holds apply.db, apply's registry: SYSTEM and Administrators
// only. Neither service reads it.
func (p Paths) AdminDir() string { return filepath.Join(p.Root, "admin") }
func (p Paths) ApplyDB() string  { return filepath.Join(p.AdminDir(), "apply.db") }
func (p Paths) Secret() string   { return filepath.Join(p.SyncDir(), "smtp.secret") }
func (p Paths) Reports() string  { return filepath.Join(p.Root, "reports") }

// AuditEvents holds the audit service's event JSON lines, which the sync
// service reads to relay alerts by email.
func (p Paths) AuditEvents() string { return filepath.Join(p.Root, "events", "audit") }

// CLIEvents is the CLI's own JSON lines folder (SYSTEM and Administrators
// only). The CLI never writes into a service's events folder or
// outputs.jsonl.dir, which a gMSA may be able to write.
func (p Paths) CLIEvents() string { return filepath.Join(p.Root, "events", "cli") }

// RelayCursor is the sync service's position in AuditEvents.
func (p Paths) RelayCursor() string { return filepath.Join(p.SyncDir(), "relay.cursor") }

// PSODir holds the staged PSO change files (policies.staging). The CLI
// writes staged.json, due.json and pause.json (Administrators write); the
// PSO service reads staged.json and pause.json and appends to
// results.jsonl; the sync service reads due.json only.
func (p Paths) PSODir() string     { return filepath.Join(p.Root, "state", "pso") }
func (p Paths) PSOStaged() string  { return filepath.Join(p.PSODir(), "staged.json") }
func (p Paths) PSODue() string     { return filepath.Join(p.PSODir(), "due.json") }
func (p Paths) PSOResults() string { return filepath.Join(p.PSODir(), "results.jsonl") }
func (p Paths) PSOPause() string   { return filepath.Join(p.PSODir(), "pause.json") }

// PSOEvents holds the PSO service's event JSON lines, which the sync
// service relays like AuditEvents.
func (p Paths) PSOEvents() string { return filepath.Join(p.Root, "events", "pso") }

// PSORelayCursor is the sync service's position in PSOEvents.
func (p Paths) PSORelayCursor() string { return filepath.Join(p.SyncDir(), "relay-pso.cursor") }

// Spool is the syslog spool of one service. Each service gets its own
// directory so the two processes never share a spool file.
func (p Paths) Spool(svc string) string { return filepath.Join(p.Root, "spool", svc) }

// Location loads schedule.timezone.
func Location(cfg *config.Config) (*time.Location, error) {
	loc, err := time.LoadLocation(cfg.Schedule.Timezone)
	if err != nil {
		return nil, fmt.Errorf("schedule.timezone: %w", err)
	}
	return loc, nil
}

// AuditWindow parses audit.window ("HH:MM-HH:MM") in loc. A malformed value
// gives an empty window, which contains no time (fail closed).
func AuditWindow(dom *config.Domain, loc *time.Location) schedule.Window {
	// config.ParseWindow accepts a hyphen or an en dash.
	start, end, _ := strings.Cut(strings.ReplaceAll(strings.TrimSpace(dom.Audit.Window), "–", "-"), "-")
	return schedule.Window{Start: strings.TrimSpace(start), End: strings.TrimSpace(end), Loc: loc}
}

// windowStart returns the start of the window occurrence containing t, and
// false if t is outside the window. A window crossing midnight that is
// entered before its end belongs to the previous day's occurrence.
func windowStart(w schedule.Window, t time.Time) (time.Time, bool) {
	if !w.Contains(t) {
		return time.Time{}, false
	}
	s, err := time.Parse("15:04", w.Start)
	if err != nil {
		return time.Time{}, false
	}
	loc := w.Loc
	if loc == nil {
		loc = time.UTC
	}
	l := t.In(loc)
	y, mo, d := l.Date()
	if l.Hour()*60+l.Minute() < s.Hour()*60+s.Minute() {
		d-- // after midnight in a window that started yesterday
	}
	// Resolve, not time.Date: a start inside the spring-forward gap must
	// land where the audit schedule's own resolution puts it.
	return schedule.Resolve(y, mo, d, s.Hour(), s.Minute(), loc), true
}

// domainDN turns corp.contoso.com into DC=corp,DC=contoso,DC=com.
func domainDN(realm string) string {
	parts := strings.Split(strings.Trim(realm, "."), ".")
	for i, p := range parts {
		parts[i] = "DC=" + p
	}
	return strings.Join(parts, ",")
}

// Logs is the diagnostic log folder of one service ("sync" or "audit"):
// service.log and its rotations, and stop-hang-*.txt stack dumps. Each
// service writes only its own; Administrators read both.
func (p Paths) Logs(svc string) string { return filepath.Join(p.Root, "logs", svc) }
