// Package config loads, defaults and validates the adhibp configuration file.
package config

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// DefaultHashesMaxAge is the hash store age limit that init and import-v1
// write. It is required, not defaulted on load.
const DefaultHashesMaxAge = Duration(7 * 24 * time.Hour)

// Default values applied by Load.
const (
	DefaultMaxRemovedPerRun = 50
	DefaultMaxNewPerRun     = 200
	DefaultConcurrency      = 32
	DefaultReportOnlyRuns   = 7
	DefaultHashesMode       = "full"
	// DefaultReplicate is dc.replicate when absent; init writes it.
	DefaultReplicate = "nearest"
	// DefaultReplicationConcurrency is audit.replication_concurrency when
	// absent; MaxReplicationConcurrency is its upper limit.
	DefaultReplicationConcurrency = 4
	MaxReplicationConcurrency     = 16
	// DefaultAuditWindow and DefaultAuditTime are what init and import-v1
	// write; both keys are required.
	DefaultAuditWindow = "01:00-05:00"
	DefaultAuditTime   = "01:30"
)

// Duration is a time.Duration that also accepts a "d" suffix (24h) and a bare 0.
type Duration time.Duration

// ParseDuration parses values such as 15m, 14d, 7d and 0.
func ParseDuration(s string) (time.Duration, error) {
	s = strings.TrimSpace(s)
	if s == "0" {
		return 0, nil
	}
	if n, ok := strings.CutSuffix(s, "d"); ok {
		days, err := strconv.ParseFloat(n, 64)
		if err != nil || days < 0 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	d, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	if d < 0 {
		return 0, fmt.Errorf("negative duration %q", s)
	}
	return d, nil
}

// UnmarshalYAML implements yaml.Unmarshaler.
func (d *Duration) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.ScalarNode {
		return fmt.Errorf("line %d: duration must be a scalar", n.Line)
	}
	v, err := ParseDuration(n.Value)
	if err != nil {
		return fmt.Errorf("line %d: %w", n.Line, err)
	}
	*d = Duration(v)
	return nil
}

// MarshalYAML implements yaml.Marshaler: 0, whole days as Nd, otherwise a
// Go duration string, so the output loads back through UnmarshalYAML.
func (d Duration) MarshalYAML() (any, error) {
	v := time.Duration(d)
	switch {
	case v == 0:
		return "0", nil
	case v%(24*time.Hour) == 0:
		return strconv.FormatInt(int64(v/(24*time.Hour)), 10) + "d", nil
	default:
		return v.String(), nil
	}
}

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

// Severity is a minimum-severity threshold written as "severity>=N".
type Severity int

// UnmarshalYAML implements yaml.Unmarshaler.
func (s *Severity) UnmarshalYAML(n *yaml.Node) error {
	rest, ok := strings.CutPrefix(strings.ReplaceAll(n.Value, " ", ""), "severity>=")
	if !ok {
		return fmt.Errorf("line %d: alerts must look like severity>=N", n.Line)
	}
	v, err := strconv.Atoi(rest)
	if err != nil || v < 0 {
		return fmt.Errorf("line %d: alerts must look like severity>=N", n.Line)
	}
	*s = Severity(v)
	return nil
}

// MarshalYAML implements yaml.Marshaler so the value loads back.
func (s Severity) MarshalYAML() (any, error) { return "severity>=" + strconv.Itoa(int(s)), nil }

// Config is the top-level configuration (design section 7.2).
type Config struct {
	Version  int      `yaml:"version"`
	Domains  []Domain `yaml:"domains"`
	Schedule Schedule `yaml:"schedule"`
	Hashes   Hashes   `yaml:"hashes"`
	Outputs  Outputs  `yaml:"outputs"`
}

// Domain is one audited AD domain. Exactly one is accepted in v2.
type Domain struct {
	Name        string      `yaml:"name"`
	DC          DC          `yaml:"dc"`
	Identities  Identities  `yaml:"identities"`
	Policies    Policies    `yaml:"policies"`
	Shadow      []Shadow    `yaml:"shadow"`
	Audit       Audit       `yaml:"audit"`
	Enforcement Enforcement `yaml:"enforcement"`
	// StatusGroup is the sAMAccountName of the help-desk group allowed to
	// read the status pipe (optional; Administrators always can). apply
	// passes its SID to the sync service as --status-group.
	StatusGroup string `yaml:"status_group,omitempty"`
}

// DC selects domain controllers.
type DC struct {
	// Prefer is the DC for every LDAP read and write: pdc (the default)
	// or a host name, then Fallbacks in order.
	Prefer    string   `yaml:"prefer"`
	Fallbacks []string `yaml:"fallbacks"`
	// Replicate is the DC the audit replicates hashes from over DRSR:
	// nearest (the default: DC locator, a DC in this host's site, falling
	// back to Prefer), pdc, or a DC host name. LDAP writes and the reads
	// they depend on always use Prefer.
	Replicate string `yaml:"replicate,omitempty"`
}

// DefaultPSOGMSA is the suggested name of the PSO service gMSA.
const DefaultPSOGMSA = "gmsa-hibp-pso"

// Identities names the service gMSAs. PSO is set only when staged PSO changes
// are enabled (policies.staging).
type Identities struct {
	Sync  Identity `yaml:"sync"`
	Audit Identity `yaml:"audit"`
	PSO   Identity `yaml:"pso,omitempty"`
}

// Identity is a gMSA and the host that retrieves its password.
type Identity struct {
	GMSA string `yaml:"gmsa"`
	Host string `yaml:"host"`
}

// Policies holds the baseline and rotate password policies.
type Policies struct {
	Baseline PSO    `yaml:"baseline"`
	Rotate   Rotate `yaml:"rotate"`
	// Staging enables staged PSO changes (identities.pso is then required).
	Staging bool `yaml:"staging,omitempty"`
}

// Lockout is the account lockout setting of a PSO.
type Lockout struct {
	Threshold int      `yaml:"threshold"`
	Duration  Duration `yaml:"duration"`
	Window    Duration `yaml:"window"`
}

// PSO is a fully resolved fine-grained password policy.
type PSO struct {
	Group      string   `yaml:"group"`
	Precedence int      `yaml:"precedence"`
	MinLength  int      `yaml:"min_length"`
	Complexity bool     `yaml:"complexity"`
	History    int      `yaml:"history"`
	MaxAge     Duration `yaml:"max_age"`
	MinAge     Duration `yaml:"min_age"`
	Lockout    Lockout  `yaml:"lockout"`
}

// Rotate is the rotate PSO as written in the file: it inherits the baseline.
// MaxAge is the symbolic value "grace_days" (resolved by ResolvedPolicies).
type Rotate struct {
	Group      string   `yaml:"group"`
	Precedence int      `yaml:"precedence"`
	Inherit    string   `yaml:"inherit"`
	MaxAge     string   `yaml:"max_age"`
	MinAge     Duration `yaml:"min_age"`
}

// OURef references an OU by distinguished name.
type OURef struct {
	OU string `yaml:"ou"`
}

// Shadow describes membership of one shadow group.
type Shadow struct {
	Group            string  `yaml:"group"`
	Include          []OURef `yaml:"include"`
	Exclude          []OURef `yaml:"exclude"`
	EnabledOnly      *bool   `yaml:"enabled_only"` // nil until defaults: true
	MaxRemovedPerRun int     `yaml:"max_removed_per_run"`
}

// OnlyEnabled reports whether the rule selects enabled users only. An omitted
// enabled_only means true (design section 6.1); an explicit false is honoured.
func (s Shadow) OnlyEnabled() bool { return s.EnabledOnly == nil || *s.EnabledOnly }

// Audit configures the nightly audit.
type Audit struct {
	Scope     []string `yaml:"scope"`
	GraceDays int      `yaml:"grace_days"`
	Window    string   `yaml:"window"`
	// ReplicationConcurrency is how many accounts the audit replicates at
	// once, each on its own DRSR connection (default 4, 1..16).
	ReplicationConcurrency int `yaml:"replication_concurrency,omitempty"`
}

// Backlog configures the first enforced run.
type Backlog struct {
	Mode   string `yaml:"mode"`
	PerDay int    `yaml:"per_day"`
}

// Enforcement configures enforcement mode.
type Enforcement struct {
	Mode           string  `yaml:"mode"`
	ReportOnlyRuns int     `yaml:"report_only_runs"`
	Backlog        Backlog `yaml:"backlog"`
	MaxNewPerRun   int     `yaml:"max_new_per_run"`
}

// Schedule holds the job times, all in Timezone.
type Schedule struct {
	Timezone string `yaml:"timezone"`
	Sync     string `yaml:"sync"`
	Hashes   string `yaml:"hashes"`
	Audit    string `yaml:"audit"`
}

// Hashes configures the local hash store.
type Hashes struct {
	Mode        string   `yaml:"mode"`
	MaxAge      Duration `yaml:"max_age"`
	Concurrency int      `yaml:"concurrency"`
}

// Syslog is one syslog target.
type Syslog struct {
	Target string `yaml:"target"`
	Format string `yaml:"format"`
}

// Email configures SMTP output.
type Email struct {
	SMTP string `yaml:"smtp"`
	TLS  string `yaml:"tls"`
	Auth string `yaml:"auth"`
	From string `yaml:"from"`
	// Username is the SMTP login for auth plain or login; empty means From.
	Username string `yaml:"username,omitempty"`
	// CAFile is a PEM bundle added to the system roots to verify the SMTP
	// server's certificate (internal CA).
	CAFile  string   `yaml:"ca_file,omitempty"`
	AdminTo []string `yaml:"admin_to"`
	Digest  string   `yaml:"digest"`
	Alerts  Severity `yaml:"alerts"`
	Names   bool     `yaml:"names"`
}

// JSONL configures the JSON lines file output.
type JSONL struct {
	// Dir is the folder the sync service writes its event files to.
	Dir string `yaml:"dir"`
}

// EventLogConfig configures the Windows Event Log output. In the config file
// it is either the plain boolean (`eventlog: true`, an existing install) or
// a mapping; both decode into this struct.
type EventLogConfig struct {
	Enabled bool `yaml:"enabled"`
	// LegacyApplicationLog also writes every event to the Application log
	// (source adhibp), as releases before the dedicated channels did. It
	// defaults to true while the setting is absent.
	LegacyApplicationLog bool `yaml:"legacy_application_log"`
}

// UnmarshalYAML implements yaml.Unmarshaler: a boolean or a mapping.
func (c *EventLogConfig) UnmarshalYAML(n *yaml.Node) error {
	switch n.Kind {
	case yaml.ScalarNode:
		var b bool
		if err := n.Decode(&b); err != nil {
			return fmt.Errorf("line %d: eventlog must be true, false or a mapping", n.Line)
		}
		*c = EventLogConfig{Enabled: b, LegacyApplicationLog: true}
		return nil
	case yaml.MappingNode:
		// n.Decode does not inherit the parent decoder's KnownFields: check
		// the keys here so a typo cannot silently turn an output off.
		for i := 0; i+1 < len(n.Content); i += 2 {
			if k := n.Content[i].Value; k != "enabled" && k != "legacy_application_log" {
				return fmt.Errorf("line %d: field %s not found in eventlog (want enabled, legacy_application_log)", n.Content[i].Line, k)
			}
		}
		type plain EventLogConfig
		v := plain{LegacyApplicationLog: true}
		if err := n.Decode(&v); err != nil {
			return err
		}
		*c = EventLogConfig(v)
		return nil
	}
	return fmt.Errorf("line %d: eventlog must be true, false or a mapping", n.Line)
}

// Outputs configures event sinks.
type Outputs struct {
	EventLog     EventLogConfig `yaml:"eventlog"`
	Syslog       []Syslog       `yaml:"syslog"`
	Email        *Email         `yaml:"email"`
	JSONL        *JSONL         `yaml:"jsonl,omitempty"`
	AccountNames string         `yaml:"account_names"`
}

// SMTPUsername is the SMTP login: Username, or From when it is empty.
func (e Email) SMTPUsername() string {
	if e.Username != "" {
		return e.Username
	}
	return e.From
}

// Parse decodes raw config bytes, rejects unknown keys, applies defaults and
// validates. It is Load without the file read.
func Parse(raw []byte) (*Config, error) { return parse(raw, "config") }

// parse is Parse with name used in error messages (the file path for Load).
func parse(raw []byte, name string) (*Config, error) {
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	var c Config
	// A missing outputs.eventlog keeps the Application log (decoding an
	// absent key leaves this default alone; a null one is handled in
	// UnmarshalYAML).
	c.Outputs.EventLog.LegacyApplicationLog = true
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("parse %s: %w", name, err)
	}
	c.applyDefaults()
	if err := c.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config %s: %w", name, err)
	}
	return &c, nil
}

// Read reads path once and returns the parsed config, the raw bytes and their
// hex SHA-256 (the same value Hash returns).
func Read(path string) (cfg *Config, raw []byte, sha string, err error) {
	raw, err = os.ReadFile(path)
	if err != nil {
		return nil, nil, "", err
	}
	sum := sha256.Sum256(raw)
	sha = hex.EncodeToString(sum[:])
	cfg, err = parse(raw, path)
	if err != nil {
		return nil, raw, sha, err
	}
	return cfg, raw, sha, nil
}

// Load reads path, rejects unknown keys, applies defaults and validates.
func Load(path string) (*Config, error) {
	cfg, _, _, err := Read(path)
	return cfg, err
}

// Hash returns the hex SHA-256 of the file bytes.
func Hash(path string) (string, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

func (c *Config) applyDefaults() {
	if c.Hashes.Mode == "" {
		c.Hashes.Mode = DefaultHashesMode
	}
	if c.Hashes.Concurrency == 0 {
		c.Hashes.Concurrency = DefaultConcurrency
	}
	for i := range c.Domains {
		d := &c.Domains[i]
		if d.DC.Prefer == "" {
			d.DC.Prefer = "pdc"
		}
		if d.DC.Replicate == "" {
			d.DC.Replicate = DefaultReplicate
		}
		if d.Audit.ReplicationConcurrency == 0 {
			d.Audit.ReplicationConcurrency = DefaultReplicationConcurrency
		}
		if d.Policies.Rotate.Inherit == "" {
			d.Policies.Rotate.Inherit = "baseline"
		}
		if d.Policies.Rotate.MaxAge == "" {
			d.Policies.Rotate.MaxAge = "grace_days"
		}
		for j := range d.Shadow {
			if d.Shadow[j].EnabledOnly == nil {
				t := true
				d.Shadow[j].EnabledOnly = &t
			}
			if d.Shadow[j].MaxRemovedPerRun == 0 {
				d.Shadow[j].MaxRemovedPerRun = DefaultMaxRemovedPerRun
			}
		}
		e := &d.Enforcement
		if e.Mode == "" {
			e.Mode = "report-only"
		}
		if e.ReportOnlyRuns == 0 {
			e.ReportOnlyRuns = DefaultReportOnlyRuns
		}
		if e.Backlog.Mode == "" {
			e.Backlog.Mode = "all"
		}
		if e.MaxNewPerRun == 0 {
			e.MaxNewPerRun = DefaultMaxNewPerRun
		}
	}
}

// Domain returns the single configured domain. Load guarantees there is one.
func (c *Config) Domain() *Domain { return &c.Domains[0] }

// ResolvedPolicies returns the baseline PSO and the rotate PSO. Rotate copies
// every baseline field, then applies its own precedence and group,
// max_age = audit.grace_days and min_age = 0.
func (d *Domain) ResolvedPolicies() (baseline, rotate PSO) {
	baseline = d.Policies.Baseline
	rotate = baseline
	rotate.Group = d.Policies.Rotate.Group
	rotate.Precedence = d.Policies.Rotate.Precedence
	rotate.MaxAge = Duration(time.Duration(d.Audit.GraceDays) * 24 * time.Hour)
	rotate.MinAge = 0
	return baseline, rotate
}
