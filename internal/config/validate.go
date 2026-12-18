package config

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"time"
)

// MaxGMSANameLen is the longest gMSA sAMAccountName (without the $) allowed.
const MaxGMSANameLen = 15

var (
	hhmm = regexp.MustCompile(`^([01]\d|2[0-3]):[0-5]\d$`)
)

// Validate checks the whole config and returns every problem joined.
func (c *Config) Validate() error {
	var errs []error
	add := func(format string, a ...any) { errs = append(errs, fmt.Errorf(format, a...)) }

	if c.Version != 2 {
		add("version: must be 2, got %d", c.Version)
	}
	if len(c.Domains) != 1 {
		add("domains: exactly one domain is supported in v2, got %d", len(c.Domains))
	}
	for i := range c.Domains {
		c.Domains[i].validate(fmt.Sprintf("domains[%d]", i), c.Schedule, add)
	}

	if c.Schedule.Timezone == "" {
		add("schedule.timezone: required (IANA name, for example America/Vancouver)")
	} else if _, err := time.LoadLocation(c.Schedule.Timezone); err != nil {
		add("schedule.timezone: %v", err)
	}
	for name, v := range map[string]string{"hashes": c.Schedule.Hashes, "audit": c.Schedule.Audit} {
		if v != "" && !hhmm.MatchString(v) {
			add("schedule.%s: must be HH:MM, got %q", name, v)
		}
	}
	if c.Schedule.Sync != "" && c.Schedule.Sync != "hourly" && !hhmm.MatchString(c.Schedule.Sync) {
		add("schedule.sync: must be hourly or HH:MM, got %q", c.Schedule.Sync)
	}

	if c.Hashes.Mode != "full" {
		add("hashes.mode: must be full, got %q", c.Hashes.Mode)
	}
	if c.Hashes.MaxAge <= 0 {
		add("hashes.max_age: required (default 7d, for example hashes: { mode: full, max_age: 7d })")
	}
	if c.Hashes.Concurrency < 1 {
		add("hashes.concurrency: must be at least 1")
	}

	switch c.Outputs.AccountNames {
	case "", "plain":
	default:
		add("outputs.account_names: unsupported value %q", c.Outputs.AccountNames)
	}
	if e := c.Outputs.Email; e != nil {
		if e.SMTP == "" || e.From == "" || len(e.AdminTo) == 0 {
			add("outputs.email: smtp, from and admin_to are required")
		}
		if e.Username != "" && (strings.TrimSpace(e.Username) != e.Username || hasControl(e.Username)) {
			add("outputs.email.username: must not have surrounding spaces or control characters")
		}
		if e.CAFile != "" && !isAbsPath(e.CAFile) {
			add("outputs.email.ca_file: must be an absolute path, got %q", e.CAFile)
		}
	}
	if j := c.Outputs.JSONL; j != nil && !isAbsPath(j.Dir) {
		add("outputs.jsonl.dir: must be an absolute path, got %q", j.Dir)
	}
	for i, s := range c.Outputs.Syslog {
		if s.Target == "" {
			add("outputs.syslog[%d].target: required", i)
		}
	}
	return errors.Join(errs...)
}

func (d *Domain) validate(p string, sch Schedule, add func(string, ...any)) {
	if d.Name == "" {
		add("%s.name: required", p)
	}
	roles := map[string]Identity{"sync": d.Identities.Sync, "audit": d.Identities.Audit}
	if d.Policies.Staging {
		if d.Identities.PSO == (Identity{}) {
			add("%s.identities.pso: required when policies.staging is true (for example gmsa: %s)", p, DefaultPSOGMSA)
		} else {
			roles["pso"] = d.Identities.PSO
		}
	}
	for role, id := range roles {
		name := strings.TrimSuffix(id.GMSA, "$")
		switch {
		case name == "":
			add("%s.identities.%s.gmsa: required", p, role)
		case len(name) > MaxGMSANameLen:
			add("%s.identities.%s.gmsa: %q is %d characters, the limit is %d", p, role, name, len(name), MaxGMSANameLen)
		}
		if id.Host == "" {
			add("%s.identities.%s.host: required", p, role)
		}
	}

	if d.Policies.Staging {
		pso := strings.TrimSuffix(d.Identities.PSO.GMSA, "$")
		for _, o := range []struct{ role, gmsa string }{{"sync", d.Identities.Sync.GMSA}, {"audit", d.Identities.Audit.GMSA}} {
			if pso != "" && strings.EqualFold(pso, strings.TrimSuffix(o.gmsa, "$")) {
				add("%s.identities.pso.gmsa: must differ from identities.%s.gmsa", p, o.role)
			}
		}
	}

	b, r := d.Policies.Baseline, d.Policies.Rotate
	if b.Group == "" {
		add("%s.policies.baseline.group: required", p)
	}
	// Group names are sAMAccountNames. The groups the tool writes members of
	// are never privileged groups.
	checkGroup(p+".policies.baseline.group", b.Group, true, add)
	checkGroup(p+".policies.rotate.group", r.Group, true, add)
	checkGroup(p+".status_group", d.StatusGroup, false, add)
	for i, g := range d.Audit.Scope {
		checkGroup(fmt.Sprintf("%s.audit.scope[%d]", p, i), g, false, add)
	}
	if b.MinLength < 1 {
		add("%s.policies.baseline.min_length: must be at least 1", p)
	}
	if r.Group == "" {
		add("%s.policies.rotate.group: required", p)
	}
	if r.Group != "" && r.Group == b.Group {
		add("%s.policies.rotate.group: must differ from baseline group", p)
	}
	if r.Inherit != "baseline" {
		add("%s.policies.rotate.inherit: must be baseline, got %q", p, r.Inherit)
	}
	if r.MaxAge != "grace_days" {
		add("%s.policies.rotate.max_age: must be grace_days, got %q", p, r.MaxAge)
	}
	if r.MinAge != 0 {
		add("%s.policies.rotate.min_age: must be 0", p)
	}

	if len(d.Shadow) == 0 {
		add("%s.shadow: at least one shadow group is required", p)
	}
	for i, s := range d.Shadow {
		if s.Group == "" {
			add("%s.shadow[%d].group: required", p, i)
		}
		checkGroup(fmt.Sprintf("%s.shadow[%d].group", p, i), s.Group, true, add)
		if s.Group != "" && strings.EqualFold(s.Group, r.Group) {
			// The sync identity writes member on shadow groups; it must never
			// be able to add accounts to the short-expiry group.
			add("%s.shadow[%d].group: must not be the rotate group %s", p, i, r.Group)
		}
		if len(s.Include) == 0 {
			add("%s.shadow[%d].include: at least one OU is required", p, i)
		}
		if s.MaxRemovedPerRun < 0 {
			add("%s.shadow[%d].max_removed_per_run: must not be negative", p, i)
		}
	}

	switch r := d.DC.Replicate; {
	case strings.EqualFold(r, "nearest"), strings.EqualFold(r, "pdc"):
	case !ValidHostName(r):
		add("%s.dc.replicate: must be nearest, pdc or a DC host name, got %q", p, r)
	}

	a := d.Audit
	if a.ReplicationConcurrency < 1 || a.ReplicationConcurrency > MaxReplicationConcurrency {
		add("%s.audit.replication_concurrency: must be 1 to %d, got %d", p, MaxReplicationConcurrency, a.ReplicationConcurrency)
	}
	if len(a.Scope) == 0 {
		add("%s.audit.scope: at least one group is required", p)
	}
	if a.GraceDays < 1 {
		add("%s.audit.grace_days: must be at least 1", p)
	}
	// Both are required: an empty window contains no time, so no audit
	// would ever run, and without schedule.audit no nightly is started.
	if a.Window == "" {
		add("%s.audit.window: required (HH:MM-HH:MM, for example 01:00-05:00)", p)
	}
	if sch.Audit == "" {
		add("schedule.audit: required (HH:MM inside audit.window, for example 01:30)")
	}
	if a.Window != "" {
		ws, we, err := ParseWindow(a.Window)
		if err != nil {
			add("%s.audit.window: %v", p, err)
		} else if ws == we {
			add("%s.audit.window: start and end are equal, so the window is empty", p)
		}
		if sch.Audit != "" && err == nil && ws != we && hhmm.MatchString(sch.Audit) && !inWindow(minutes(sch.Audit), ws, we) {
			// The nightly audit starts at schedule.audit and only runs inside
			// the window: outside it the nightly would never run.
			add("%s.audit.window: schedule.audit %s falls outside the window %s", p, sch.Audit, a.Window)
		}
	}

	e := d.Enforcement
	switch e.Mode {
	case "report-only", "auto", "enforced":
	default:
		add("%s.enforcement.mode: must be report-only, auto or enforced, got %q", p, e.Mode)
	}
	if e.ReportOnlyRuns < 1 {
		add("%s.enforcement.report_only_runs: must be at least 1", p)
	}
	switch e.Backlog.Mode {
	case "all":
	case "waves":
		if e.Backlog.PerDay <= 0 {
			add("%s.enforcement.backlog.per_day: must be greater than 0 for waves", p)
		}
	default:
		add("%s.enforcement.backlog.mode: must be all or waves, got %q", p, e.Backlog.Mode)
	}
	if e.MaxNewPerRun < 1 {
		add("%s.enforcement.max_new_per_run: must be at least 1", p)
	}
}

// ParseWindow parses "HH:MM-HH:MM" (a hyphen or en dash) into start and end
// as minutes after midnight.
func ParseWindow(s string) (start, end int, err error) {
	s = strings.ReplaceAll(s, "–", "-")
	from, to, ok := strings.Cut(s, "-")
	if !ok || !hhmm.MatchString(from) || !hhmm.MatchString(to) {
		return 0, 0, fmt.Errorf("must look like HH:MM-HH:MM, got %q", s)
	}
	return minutes(from), minutes(to), nil
}

// inWindow reports whether minute m is in [start, end), wrapping midnight.
func inWindow(m, start, end int) bool {
	if start < end {
		return m >= start && m < end
	}
	return m >= start || m < end
}

func minutes(hm string) int {
	var h, m int
	fmt.Sscanf(hm, "%d:%d", &h, &m)
	return h*60 + m
}

// notSAM are characters a group sAMAccountName cannot hold. Distinguished-name
// syntax (= and ,) is among them: group names in the config are
// sAMAccountNames, never DNs.
const notSAM = "\"/\\[]:;|=,+*?<>"

// privilegedGroups are groups the tool must never write members of, by their
// default sAMAccountName (lower case). plan also refuses them by RID.
var privilegedGroups = map[string]bool{
	"domain admins": true, "enterprise admins": true, "schema admins": true,
	"administrators": true, "account operators": true, "server operators": true,
	"print operators": true, "backup operators": true,
	"group policy creator owners": true, "dnsadmins": true,
	"key admins": true, "enterprise key admins": true, "cert publishers": true,
	"domain controllers": true, "read-only domain controllers": true,
	"enterprise read-only domain controllers": true, "replicator": true,
}

// checkGroup validates one configured group name. target marks groups the tool
// writes to, which must not be privileged.
func checkGroup(path, name string, target bool, add func(string, ...any)) {
	if name == "" {
		return // required-ness is reported by the caller
	}
	switch {
	case strings.TrimSpace(name) == "":
		add("%s: must not be blank", path)
		return
	case strings.TrimSpace(name) != name:
		add("%s: %q has leading or trailing spaces", path, name)
	case strings.ContainsAny(name, notSAM) || hasControl(name):
		add("%s: %q must be a group sAMAccountName, not a distinguished name (no = , / \\ [ ] : ; | + * ? < > or control characters)", path, name)
	case len(name) > 256:
		add("%s: longer than 256 characters", path)
	}
	if target && privilegedGroups[strings.ToLower(strings.TrimSpace(name))] {
		add("%s: %q is a privileged group; the tool never writes members of it", path, name)
	}
}

func hasControl(s string) bool {
	for _, r := range s {
		if r < 0x20 || r == 0x7f {
			return true
		}
	}
	return false
}

// isAbsPath accepts a Windows drive or UNC path or a POSIX absolute path, on
// any build platform.
func isAbsPath(p string) bool {
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, `\\`) {
		return true
	}
	return len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') &&
		(p[0] >= 'A' && p[0] <= 'Z' || p[0] >= 'a' && p[0] <= 'z')
}

// hostLabel is one DNS label: letters, digits and inner hyphens.
var hostLabel = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?$`)

// ValidHostName reports whether s is a DNS host name (no port, no scheme).
func ValidHostName(s string) bool {
	s = strings.TrimSuffix(s, ".")
	if s == "" || len(s) > 253 {
		return false
	}
	for _, l := range strings.Split(s, ".") {
		if !hostLabel.MatchString(l) {
			return false
		}
	}
	return true
}
