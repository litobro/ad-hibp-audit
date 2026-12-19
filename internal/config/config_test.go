package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

func example(t *testing.T) string {
	t.Helper()
	b, err := os.ReadFile("testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// loadMutated applies a single string replacement to the example and loads it.
func loadMutated(t *testing.T, old, repl string) (*Config, error) {
	t.Helper()
	src := example(t)
	if !strings.Contains(src, old) {
		t.Fatalf("example does not contain %q", old)
	}
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(strings.Replace(src, old, repl, 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func wantErr(t *testing.T, old, repl, substr string) {
	t.Helper()
	_, err := loadMutated(t, old, repl)
	if err == nil || !strings.Contains(err.Error(), substr) {
		t.Fatalf("want error containing %q, got %v", substr, err)
	}
}

func TestLoadExample(t *testing.T) {
	c, err := Load("testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	d := c.Domain()
	if d.Enforcement.Mode != "report-only" || d.Audit.GraceDays != 14 {
		t.Fatalf("mode=%q grace=%d", d.Enforcement.Mode, d.Audit.GraceDays)
	}
	if got := c.Outputs.Email.Alerts; got != 7 {
		t.Fatalf("alerts threshold %d", got)
	}
	if d.Policies.Baseline.Lockout.Duration.Std() != 15*time.Minute {
		t.Fatal("lockout duration")
	}
	if c.Hashes.MaxAge.Std() != 7*24*time.Hour {
		t.Fatal("hashes.max_age")
	}
}

func TestRotateInheritsBaseline(t *testing.T) {
	c, err := Load("testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	b, r := c.Domain().ResolvedPolicies()
	if r.MinLength != 15 || r.History != 24 || r.Lockout.Threshold != 10 {
		t.Fatalf("rotate not inherited: %+v", r)
	}
	if r.MaxAge.Std() != 14*24*time.Hour || r.MinAge != 0 {
		t.Fatalf("max_age=%v min_age=%v", r.MaxAge.Std(), r.MinAge.Std())
	}
	if r.Group != "PSO-Rotate" || r.Precedence != 10 || b.Group != "PSO-Baseline" || b.MaxAge != 0 {
		t.Fatalf("group/precedence wrong: %+v %+v", b, r)
	}
}

func TestRejectTwoDomains(t *testing.T) {
	src := example(t)
	start := strings.Index(src, "  - name:")
	end := strings.Index(src, "schedule:")
	two := src[:end] + src[start:end] + src[end:]
	p := filepath.Join(t.TempDir(), "c.yaml")
	os.WriteFile(p, []byte(two), 0o600)
	if _, err := Load(p); err == nil || !strings.Contains(err.Error(), "exactly one domain") {
		t.Fatalf("got %v", err)
	}
}

func TestRejectMissingTimezone(t *testing.T) {
	wantErr(t, "timezone: America/Vancouver, ", "", "schedule.timezone: required")
	wantErr(t, "America/Vancouver", "Mars/Olympus", "schedule.timezone")
}

func TestRejectLongGMSA(t *testing.T) {
	wantErr(t, "gmsa-hibp-sync", "gmsa-hibp-sync-xx", "limit is 15")
	// exactly 16 characters
	wantErr(t, "gmsa-hibp-sync", "gmsa-hibp-sync-1", "16 characters")
}

// TestRequireWindowAndAuditTime: without audit.window the window is empty
// (no audit ever runs) and without schedule.audit no nightly is scheduled.
// Both are required; init writes both.
func TestRequireWindowAndAuditTime(t *testing.T) {
	wantErr(t, `      window: "01:00-05:00"`+"\n", "", "audit.window: required")
	wantErr(t, `, audit: "01:30"`, "", "schedule.audit: required")
}

func TestRequireHashesMaxAge(t *testing.T) {
	wantErr(t, "hashes: { mode: full, max_age: 7d }", "hashes: { mode: full }", "hashes.max_age: required (default 7d")
	wantErr(t, "hashes: { mode: full, max_age: 7d }", "hashes: { mode: full, max_age: 0s }", "hashes.max_age: required (default 7d")
}

func TestRejectAuditTimeOutsideWindow(t *testing.T) {
	wantErr(t, `audit: "01:30"`, `audit: "06:00"`, "falls outside the window")
	wantErr(t, `audit: "01:30"`, `audit: "05:00"`, "falls outside the window") // end is exclusive
	wantErr(t, `window: "01:00-05:00"`, `window: "05:00-05:00"`, "window is empty")
	if _, err := loadMutated(t, `audit: "01:30"`, `audit: "01:00"`); err != nil {
		t.Fatalf("start of window rejected: %v", err)
	}
	// A window crossing midnight.
	if _, err := loadMutated(t, `window: "01:00-05:00"`, `window: "23:00-03:00"`); err != nil {
		t.Fatalf("01:30 in 23:00-03:00 rejected: %v", err)
	}
	wantErr(t, `window: "01:00-05:00"`, `window: "22:00-01:00"`, "falls outside the window")
}

func TestDefaults(t *testing.T) {
	c, err := loadMutated(t, "        max_removed_per_run: 50\n", "")
	if err != nil {
		t.Fatal(err)
	}
	c2, err := loadMutated(t, "                   max_new_per_run: 200 }", "                   }")
	if err != nil {
		t.Fatal(err)
	}
	c3, err := loadMutated(t, "hashes: { mode: full, max_age: 7d }", "hashes: { max_age: 7d }")
	if err != nil {
		t.Fatal(err)
	}
	if c.Domain().Shadow[0].MaxRemovedPerRun != 50 ||
		c2.Domain().Enforcement.MaxNewPerRun != 200 ||
		c3.Hashes.Concurrency != 32 || c3.Hashes.Mode != "full" {
		t.Fatal("defaults not applied")
	}
}

func TestRejectUnknownKey(t *testing.T) {
	wantErr(t, "version: 2\n", "version: 2\nbogus: 1\n", "bogus")
	wantErr(t, "version: 2\n", "version: 2\nexceptions: []\n", "exceptions")
}

func TestRotateMaxAgeMustBeGraceDays(t *testing.T) {
	wantErr(t, "max_age: grace_days", "max_age: 30d", "rotate.max_age")
}

func TestEnforcementValidation(t *testing.T) {
	wantErr(t, "mode: report-only", "mode: sometimes", "enforcement.mode")
	wantErr(t, "backlog: { mode: waves, per_day: 100 }", "backlog: { mode: waves }", "per_day")
	wantErr(t, "backlog: { mode: waves, per_day: 100 }", "backlog: { mode: x }", "backlog.mode")
}

func TestHash(t *testing.T) {
	h, err := Hash("testdata/example.yaml")
	if err != nil || len(h) != 64 {
		t.Fatalf("%q %v", h, err)
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"15m": 15 * time.Minute, "14d": 14 * 24 * time.Hour, "7d": 7 * 24 * time.Hour, "0": 0} {
		if got, err := ParseDuration(in); err != nil || got != want {
			t.Errorf("%s: %v %v", in, got, err)
		}
	}
	if _, err := ParseDuration("xd"); err == nil {
		t.Error("want error")
	}
}

func TestShadowEnabledOnlyDefault(t *testing.T) {
	c, err := loadMutated(t, "        enabled_only: true\n", "")
	if err != nil {
		t.Fatal(err)
	}
	if s := c.Domain().Shadow[0]; s.EnabledOnly == nil || !*s.EnabledOnly || !s.OnlyEnabled() {
		t.Fatalf("omitted enabled_only: %v", s.EnabledOnly)
	}
	c, err = loadMutated(t, "enabled_only: true", "enabled_only: false")
	if err != nil {
		t.Fatal(err)
	}
	if s := c.Domain().Shadow[0]; s.EnabledOnly == nil || *s.EnabledOnly || s.OnlyEnabled() {
		t.Fatalf("explicit false not honoured: %v", s.EnabledOnly)
	}
	if !(Shadow{}).OnlyEnabled() {
		t.Fatal("nil EnabledOnly must mean true")
	}
}

func TestDurationMarshalRoundTrip(t *testing.T) {
	c, err := loadMutated(t, "version: 2", "version: 2")
	if err != nil {
		t.Fatal(err)
	}
	c.Domains[0].StatusGroup = "HelpDesk"
	b, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"max_age: 7d", "duration: 15m0s", "status_group: HelpDesk"} {
		if !strings.Contains(string(b), want) {
			t.Errorf("marshalled config lacks %q:\n%s", want, b)
		}
	}
	p := filepath.Join(t.TempDir(), "r.yaml")
	if err := os.WriteFile(p, b, 0o600); err != nil {
		t.Fatal(err)
	}
	back, err := Load(p)
	if err != nil {
		t.Fatalf("reload: %v\n%s", err, b)
	}
	if back.Hashes.MaxAge != c.Hashes.MaxAge || back.Domain().Policies.Baseline.Lockout != c.Domain().Policies.Baseline.Lockout ||
		back.Domain().StatusGroup != "HelpDesk" {
		t.Fatal("round trip changed values")
	}
}

func TestRejectShadowGroupEqualToRotate(t *testing.T) {
	src := example(t)
	if !strings.Contains(src, "- group: PSO-Baseline") {
		t.Fatal("example shape changed")
	}
	wantErr(t, "- group: PSO-Baseline", "- group: pso-rotate", "must not be the rotate group")
}

func TestRejectEqualWindow(t *testing.T) {
	wantErr(t, `window: "01:00-05:00"`, `window: "01:30-01:30"`, "window is empty")
}

func TestGroupNamesAreSAMAccountNames(t *testing.T) {
	wantErr(t, `group: PSO-Rotate,`, `group: "CN=PSO-Rotate,OU=x,DC=corp,DC=contoso,DC=com",`, "sAMAccountName, not a distinguished name")
	wantErr(t, `scope: [PSO-Baseline]`, `scope: ["   "]`, "must not be blank")
	wantErr(t, `scope: [PSO-Baseline]`, `scope: [" PSO-Baseline"]`, "leading or trailing spaces")
	wantErr(t, `- group: PSO-Baseline
        include`, `- group: "a=b"
        include`, "sAMAccountName")
}

func TestRejectPrivilegedTargets(t *testing.T) {
	wantErr(t, `- group: PSO-Baseline
        include`, `- group: DnsAdmins
        include`, "privileged group")
	wantErr(t, `group: PSO-Rotate,`, `group: "Domain Admins",`, "privileged group")
	// A privileged group may be read as an audit scope; only targets are barred.
	if _, err := loadMutated(t, `scope: [PSO-Baseline]`, `scope: [Domain Admins]`); err != nil {
		t.Fatalf("scope read of a privileged group should load: %v", err)
	}
}

func TestOutputsNewKeys(t *testing.T) {
	c, err := loadMutated(t, `from: adhibp@corp.contoso.com,`, `from: adhibp@corp.contoso.com, username: svc-mail, ca_file: 'C:\certs\ca.pem',`)
	if err != nil {
		t.Fatal(err)
	}
	e := c.Outputs.Email
	if e.SMTPUsername() != "svc-mail" || e.CAFile != `C:\certs\ca.pem` {
		t.Fatalf("username=%q ca=%q", e.SMTPUsername(), e.CAFile)
	}
	d, err := Load("testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if got := d.Outputs.Email.SMTPUsername(); got != "adhibp@corp.contoso.com" {
		t.Fatalf("username defaults to From, got %q", got)
	}
	wantErr(t, `from: adhibp@corp.contoso.com,`, `from: adhibp@corp.contoso.com, ca_file: relative.pem,`, "ca_file: must be an absolute path")
	wantErr(t, `from: adhibp@corp.contoso.com,`, `from: adhibp@corp.contoso.com, username: " x",`, "outputs.email.username")

	j, err := loadMutated(t, "  account_names: plain", "  jsonl: { dir: 'C:\\ProgramData\\adhibp\\events\\out' }\n  account_names: plain")
	if err != nil {
		t.Fatal(err)
	}
	if j.Outputs.JSONL == nil || j.Outputs.JSONL.Dir != `C:\ProgramData\adhibp\events\out` {
		t.Fatalf("jsonl = %+v", j.Outputs.JSONL)
	}
	wantErr(t, "  account_names: plain", "  jsonl: { dir: events }\n  account_names: plain", "outputs.jsonl.dir")
}

func TestRejectMorePrivilegedTargets(t *testing.T) {
	for _, g := range []string{"Key Admins", "Enterprise Key Admins", "Cert Publishers", "Domain Controllers",
		"Read-only Domain Controllers", "Enterprise Read-only Domain Controllers", "Replicator", "key admins"} {
		wantErr(t, `- group: PSO-Baseline
        include`, `- group: "`+g+`"
        include`, "privileged group")
	}
}

// dc.replicate selects the DC the audit replicates hashes from (test-run
// fix item 1): nearest by default, pdc, or a DC host name.
func TestDCReplicateDefaultAndValues(t *testing.T) {
	c, err := Load("testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Domain().DC.Replicate; got != "nearest" {
		t.Fatalf("default dc.replicate %q, want nearest", got)
	}
	for _, v := range []string{"nearest", "pdc", "PDC", "dc03.corp.contoso.com", "dc03"} {
		c, err := loadMutated(t, "dc: { prefer: pdc,", "dc: { replicate: "+v+", prefer: pdc,")
		if err != nil {
			t.Fatalf("%s: %v", v, err)
		}
		if c.Domain().DC.Replicate != v {
			t.Fatalf("%s: got %q", v, c.Domain().DC.Replicate)
		}
	}
	for _, v := range []string{`"dc 03"`, `"-dc03"`, `"dc03..corp"`, `"ldap://dc03"`, `"dc03:389"`} {
		wantErr(t, "dc: { prefer: pdc,", "dc: { replicate: "+v+", prefer: pdc,", "dc.replicate")
	}
}

// audit.replication_concurrency: default 4, valid 1..16 (item 2).
func TestReplicationConcurrency(t *testing.T) {
	c, err := Load("testdata/example.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if got := c.Domain().Audit.ReplicationConcurrency; got != 4 {
		t.Fatalf("default %d, want 4", got)
	}
	for _, n := range []string{"1", "16"} {
		c, err := loadMutated(t, "      grace_days: 14\n", "      grace_days: 14\n      replication_concurrency: "+n+"\n")
		if err != nil {
			t.Fatalf("%s: %v", n, err)
		}
		if got := c.Domain().Audit.ReplicationConcurrency; got < 1 || got > 16 {
			t.Fatalf("%s: got %d", n, got)
		}
	}
	for _, n := range []string{"-1", "17"} {
		wantErr(t, "      grace_days: 14\n", "      grace_days: 14\n      replication_concurrency: "+n+"\n", "audit.replication_concurrency")
	}
}

func TestEventLogConfigBoolAndMapping(t *testing.T) {
	cases := []struct {
		name, yaml string
		want       EventLogConfig
	}{
		{"bool true", "eventlog: true", EventLogConfig{Enabled: true, LegacyApplicationLog: true}},
		{"bool false", "eventlog: false", EventLogConfig{Enabled: false, LegacyApplicationLog: true}},
		{"mapping legacy off", "eventlog: {enabled: true, legacy_application_log: false}", EventLogConfig{Enabled: true}},
		{"mapping no legacy", "eventlog: {enabled: true}", EventLogConfig{Enabled: true, LegacyApplicationLog: true}},
	}
	for _, c := range cases {
		var o Outputs
		if err := yaml.Unmarshal([]byte(c.yaml), &o); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if o.EventLog != c.want {
			t.Errorf("%s: got %+v, want %+v", c.name, o.EventLog, c.want)
		}
	}
	var bad Outputs
	if err := yaml.Unmarshal([]byte("eventlog: [1]"), &bad); err == nil {
		t.Error("a sequence must be rejected")
	}
	// The mapping form round-trips (init writes it).
	b, err := yaml.Marshal(Outputs{EventLog: EventLogConfig{Enabled: true}})
	if err != nil {
		t.Fatal(err)
	}
	var back Outputs
	if err := yaml.Unmarshal(b, &back); err != nil || back.EventLog != (EventLogConfig{Enabled: true}) {
		t.Fatalf("round trip %q: %+v %v", b, back.EventLog, err)
	}
	// The existing example config (eventlog: true) still parses.
	cfg, err := Parse([]byte(example(t)))
	if err != nil || !cfg.Outputs.EventLog.Enabled || !cfg.Outputs.EventLog.LegacyApplicationLog {
		t.Fatalf("example config: %+v %v", cfg.Outputs.EventLog, err)
	}
}

// A config with no eventlog key, or a null one, keeps the Application log
// (the struct comment and README promise it): the CLI forces the output on
// and must not drop admin events from the log a SIEM still reads.
func TestEventLogAbsentKeepsLegacy(t *testing.T) {
	for name, repl := range map[string]string{"absent": "", "null": "  eventlog:\n"} {
		cfg, err := Parse([]byte(strings.Replace(example(t), "  eventlog: true\n", repl, 1)))
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if got := cfg.Outputs.EventLog; got != (EventLogConfig{LegacyApplicationLog: true}) {
			t.Errorf("%s: got %+v, want legacy on and the output off", name, got)
		}
	}
}

// Keys under the eventlog mapping are checked like every other key: a typo
// must not silently turn an output off.
func TestEventLogMappingRejectsUnknownKeys(t *testing.T) {
	for _, bad := range []string{"{enabeld: true}", "{enabled: true, legacy_aplication_log: false}"} {
		_, err := Parse([]byte(strings.Replace(example(t), "eventlog: true", "eventlog: "+bad, 1)))
		if err == nil {
			t.Errorf("eventlog: %s accepted", bad)
		}
	}
}

const (
	auditLine = "      audit: { gmsa: gmsa-hibp-aud,  host: PWAUDIT01$ }\n"
	psoLine   = "      pso:   { gmsa: gmsa-hibp-pso, host: HOST$ }\n"
)

// loadStaging loads the example with policies.staging on, the pso identity
// line (when pso is non-empty, replacing the default) and the extra edits.
func loadStaging(t *testing.T, pso string, staging bool) (*Config, error) {
	t.Helper()
	src := example(t)
	if staging {
		src = strings.Replace(src, "    policies:\n", "    policies:\n      staging: true\n", 1)
	}
	src = strings.Replace(src, auditLine, auditLine+pso, 1)
	p := filepath.Join(t.TempDir(), "c.yaml")
	if err := os.WriteFile(p, []byte(src), 0o600); err != nil {
		t.Fatal(err)
	}
	return Load(p)
}

func TestStagingKeys(t *testing.T) {
	c, err := loadStaging(t, psoLine, true)
	if err != nil {
		t.Fatal(err)
	}
	d := c.Domain()
	if !d.Policies.Staging || d.Identities.PSO.GMSA != DefaultPSOGMSA || d.Identities.PSO.Host != "HOST$" {
		t.Fatalf("%+v %+v", d.Policies, d.Identities.PSO)
	}

	_, err = loadStaging(t, "", true)
	if err == nil || !strings.Contains(err.Error(), "identities.pso") {
		t.Fatalf("staging without pso identity: %v", err)
	}
	for _, same := range []string{"gmsa-hibp-sync", "gmsa-hibp-aud"} {
		_, err = loadStaging(t, strings.Replace(psoLine, "gmsa-hibp-pso", same, 1), true)
		if err == nil || !strings.Contains(err.Error(), "must differ") {
			t.Fatalf("pso gmsa equal to %s: %v", same, err)
		}
	}
	_, err = loadStaging(t, strings.Replace(psoLine, "gmsa-hibp-pso", "gmsa-hibp-pso-xx", 1), true)
	if err == nil || !strings.Contains(err.Error(), "limit is 15") {
		t.Fatalf("long pso gmsa: %v", err)
	}

	// Absent is false, and a config marshalled back has neither key.
	c, err = loadStaging(t, "", false)
	if err != nil {
		t.Fatal(err)
	}
	if c.Domain().Policies.Staging {
		t.Fatal("staging defaults to true")
	}
	b, err := yaml.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "staging") || strings.Contains(string(b), "pso:") {
		t.Fatalf("keys marshalled:\n%s", b)
	}
}
