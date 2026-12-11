package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/cli/wizard"
	"github.com/litobro/ad-hibp-audit/internal/config"
)

// kdsWait is how long a new KDS root key takes to become usable for gMSAs.
const kdsWait = 10 * time.Hour

// initOptions is everything `init` needs. The flags and the wizard both fill
// it, and buildConfig turns it into the config, so one set of tests covers both.
type initOptions struct {
	Domain, Server, Timezone, Host string
	IncludeOUs, ExcludeOUs         []string
	BaselineGroup, RotateGroup     string
	SyncGMSA, AuditGMSA            string
	GraceDays                      int
	Window, AuditTime              string
	SMTP, MailFrom, MailTo, Syslog string
	Preset                         string
	NoChecks, Force, Wizard        bool
	Reason                         string
}

func defaultInitOptions() initOptions {
	host := ""
	if h, err := os.Hostname(); err == nil && h != "" {
		host = strings.ToUpper(strings.SplitN(h, ".", 2)[0]) + "$"
	}
	return initOptions{
		Host: host, BaselineGroup: "PSO-Baseline", RotateGroup: "PSO-Rotate",
		SyncGMSA: "gmsa-hibp-sync", AuditGMSA: "gmsa-hibp-aud",
		GraceDays: 14, Window: config.DefaultAuditWindow, AuditTime: config.DefaultAuditTime, Preset: "nist",
	}
}

// listFlag collects a repeatable flag.
type listFlag struct{ v *[]string }

func (l listFlag) String() string {
	if l.v == nil {
		return ""
	}
	return strings.Join(*l.v, ";")
}
func (l listFlag) Set(s string) error { *l.v = append(*l.v, s); return nil }

const ouSep = ";"

func splitList(s, sep string) []string {
	var out []string
	for _, p := range strings.Split(s, sep) {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

// fields are the wizard's questions, prefilled from the flags.
func (o *initOptions) fields() []wizard.Field {
	return []wizard.Field{
		{Key: "domain", Label: "AD domain DNS name", Help: "for example corp.contoso.com", Value: o.Domain, Required: true},
		{Key: "timezone", Label: "Schedule time zone", Help: "IANA name, for example America/Vancouver", Value: o.Timezone, Required: true},
		{Key: "include", Label: "OUs to keep in the baseline group", Help: "distinguished names separated by ;", Value: strings.Join(o.IncludeOUs, ouSep), Required: true},
		{Key: "exclude", Label: "OUs to exclude", Help: "distinguished names separated by ; (optional)", Value: strings.Join(o.ExcludeOUs, ouSep)},
		{Key: "host", Label: "This host's computer account", Help: "sAMAccountName with the trailing $", Value: o.Host, Required: true},
		{Key: "baseline", Label: "Baseline group (sAMAccountName)", Value: o.BaselineGroup, Required: true},
		{Key: "rotate", Label: "Rotate group (sAMAccountName)", Value: o.RotateGroup, Required: true},
		{Key: "grace", Label: "Grace days before a flagged password expires", Value: strconv.Itoa(o.GraceDays), Required: true},
		{Key: "smtp", Label: "SMTP relay host:port (optional)", Value: o.SMTP},
		{Key: "mailfrom", Label: "Mail from address (optional)", Value: o.MailFrom},
		{Key: "mailto", Label: "Admin mail address(es), comma separated (optional)", Value: o.MailTo},
		{Key: "syslog", Label: "Syslog target (optional)", Help: "for example tls://siem.corp.contoso.com:6514", Value: o.Syslog},
		{Key: "reason", Label: "Reason (recorded in the audit event)", Value: o.Reason, Required: true},
	}
}

func (o *initOptions) setFields(fs []wizard.Field) error {
	for _, f := range fs {
		switch f.Key {
		case "domain":
			o.Domain = f.Value
		case "timezone":
			o.Timezone = f.Value
		case "include":
			o.IncludeOUs = splitList(f.Value, ouSep)
		case "exclude":
			o.ExcludeOUs = splitList(f.Value, ouSep)
		case "host":
			o.Host = f.Value
		case "baseline":
			o.BaselineGroup = f.Value
		case "rotate":
			o.RotateGroup = f.Value
		case "grace":
			n, err := strconv.Atoi(f.Value)
			if err != nil || n < 1 {
				return fmt.Errorf("grace days: %q is not a whole number of days (1 or more)", f.Value)
			}
			o.GraceDays = n
		case "smtp":
			o.SMTP = f.Value
		case "mailfrom":
			o.MailFrom = f.Value
		case "mailto":
			o.MailTo = f.Value
		case "syslog":
			o.Syslog = f.Value
		case "reason":
			o.Reason = f.Value
		}
	}
	return nil
}

// buildConfig turns the options into a config in report-only mode. The preset
// is NIST SP 800-63B-4: 15+ characters, no expiry, no composition rules.
func buildConfig(o *initOptions) (*config.Config, error) {
	if o.Preset != "nist" {
		return nil, usagef("unknown preset %q (only nist is available)", o.Preset)
	}
	yes := true
	host := o.Host
	if host != "" && !strings.HasSuffix(host, "$") {
		host += "$"
	}
	var shadowEx []config.OURef
	for _, ou := range o.ExcludeOUs {
		shadowEx = append(shadowEx, config.OURef{OU: ou})
	}
	var shadowIn []config.OURef
	for _, ou := range o.IncludeOUs {
		shadowIn = append(shadowIn, config.OURef{OU: ou})
	}
	dom := config.Domain{
		Name: o.Domain,
		DC:   config.DC{Prefer: "pdc", Replicate: config.DefaultReplicate},
		Identities: config.Identities{
			Sync:  config.Identity{GMSA: o.SyncGMSA, Host: host},
			Audit: config.Identity{GMSA: o.AuditGMSA, Host: host},
		},
		Policies: config.Policies{
			Baseline: config.PSO{Group: o.BaselineGroup, Precedence: 20, MinLength: 15, History: 24,
				Lockout: config.Lockout{Threshold: 10, Duration: config.Duration(15 * time.Minute), Window: config.Duration(15 * time.Minute)}},
			Rotate: config.Rotate{Group: o.RotateGroup, Precedence: 10, Inherit: "baseline", MaxAge: "grace_days"},
		},
		Shadow: []config.Shadow{{Group: o.BaselineGroup, Include: shadowIn, Exclude: shadowEx,
			EnabledOnly: &yes, MaxRemovedPerRun: config.DefaultMaxRemovedPerRun}},
		Audit: config.Audit{Scope: []string{o.BaselineGroup}, GraceDays: o.GraceDays, Window: o.Window,
			ReplicationConcurrency: config.DefaultReplicationConcurrency},
		Enforcement: config.Enforcement{Mode: "report-only", ReportOnlyRuns: config.DefaultReportOnlyRuns,
			Backlog: config.Backlog{Mode: "waves", PerDay: 100}, MaxNewPerRun: config.DefaultMaxNewPerRun},
	}
	cfg := &config.Config{
		Version:  2,
		Domains:  []config.Domain{dom},
		Schedule: config.Schedule{Timezone: o.Timezone, Sync: "hourly", Hashes: "00:15", Audit: o.AuditTime},
		Hashes:   config.Hashes{Mode: config.DefaultHashesMode, MaxAge: config.DefaultHashesMaxAge, Concurrency: config.DefaultConcurrency},
		Outputs:  config.Outputs{EventLog: config.EventLogConfig{Enabled: true, LegacyApplicationLog: true}, AccountNames: "plain"},
	}
	if o.Syslog != "" {
		cfg.Outputs.Syslog = []config.Syslog{{Target: o.Syslog, Format: "cef"}}
	}
	if o.SMTP != "" {
		cfg.Outputs.Email = &config.Email{SMTP: o.SMTP, TLS: "starttls", Auth: "none", From: o.MailFrom,
			AdminTo: splitList(o.MailTo, ","), Digest: "daily", Alerts: 7, Names: true}
	}
	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("the answers do not make a valid config:\n%w", err)
	}
	return cfg, nil
}

const configHeader = `# adhibp configuration, written by "adhibp init".
# Group names are sAMAccountNames (for example PSO-Baseline), never distinguished names.
# Enforcement starts in report-only mode; switch with "adhibp enforce on -m <reason>".
`

// marshalConfig renders cfg as YAML that config.Load accepts.
func marshalConfig(cfg *config.Config) ([]byte, error) {
	b, err := yaml.Marshal(cfg)
	if err != nil {
		return nil, err
	}
	return append([]byte(configHeader), b...), nil
}

// writeNew writes b to path, refusing to replace an existing file unless force.
func writeNew(path string, b []byte, force bool) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	flags := os.O_WRONLY | os.O_CREATE | os.O_EXCL
	if force {
		flags = os.O_WRONLY | os.O_CREATE | os.O_TRUNC
	}
	f, err := os.OpenFile(path, flags, 0o640)
	if errors.Is(err, os.ErrExist) {
		return fmt.Errorf("%s already exists; use --force to replace it", path)
	}
	if err != nil {
		return err
	}
	if _, err := f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

// Init runs `adhibp init`.
func Init(args []string, out, errOut io.Writer) int { return runInit(args, defaultEnv(out, errOut)) }

func runInit(args []string, e *env) int {
	var c common
	o := defaultInitOptions()
	fs := e.newFlags("init")
	c.add(fs, true)
	fs.StringVar(&o.Domain, "domain", "", "AD domain DNS name, for example corp.contoso.com")
	fs.StringVar(&o.Server, "server", "", "domain controller to check against (default: the PDC emulator)")
	fs.StringVar(&o.Timezone, "timezone", "", "IANA time zone for the schedules, for example America/Vancouver")
	fs.StringVar(&o.Host, "host", o.Host, "this host's computer account, with the trailing $")
	fs.Var(listFlag{&o.IncludeOUs}, "include-ou", "OU DN whose users go in the baseline group (repeatable)")
	fs.Var(listFlag{&o.ExcludeOUs}, "exclude-ou", "OU DN to leave out (repeatable)")
	fs.StringVar(&o.BaselineGroup, "baseline-group", o.BaselineGroup, "baseline group, as a sAMAccountName (not a DN)")
	fs.StringVar(&o.RotateGroup, "rotate-group", o.RotateGroup, "rotate group, as a sAMAccountName (not a DN)")
	fs.StringVar(&o.SyncGMSA, "sync-gmsa", o.SyncGMSA, "sync service gMSA name (15 characters or fewer)")
	fs.StringVar(&o.AuditGMSA, "audit-gmsa", o.AuditGMSA, "audit service gMSA name (15 characters or fewer)")
	fs.IntVar(&o.GraceDays, "grace-days", o.GraceDays, "days a flagged user has to change the password")
	fs.StringVar(&o.Window, "window", o.Window, "audit window HH:MM-HH:MM")
	fs.StringVar(&o.AuditTime, "audit-time", o.AuditTime, "nightly audit start HH:MM, inside the window")
	fs.StringVar(&o.SMTP, "smtp", "", "SMTP relay host:port (optional)")
	fs.StringVar(&o.MailFrom, "mail-from", "", "sender address")
	fs.StringVar(&o.MailTo, "mail-to", "", "admin address(es), comma separated")
	fs.StringVar(&o.Syslog, "syslog", "", "syslog target, for example tls://siem.corp.contoso.com:6514")
	fs.StringVar(&o.Preset, "preset", o.Preset, "policy preset: nist (15+ characters, no expiry, no composition rules)")
	fs.BoolVar(&o.NoChecks, "no-checks", false, "skip the prerequisite checks (writes the config without reading the directory)")
	fs.BoolVar(&o.Force, "force", false, "replace an existing config file")
	fs.BoolVar(&o.Wizard, "wizard", false, "ask the questions in a terminal wizard")
	modify := fs.Bool("modify", false, "edit the existing config with validated answers (never applies)")
	if _, err := parse(fs, args); err != nil {
		return 2
	}
	if *modify {
		var stray []string
		fs.Visit(func(f *flag.Flag) {
			switch f.Name {
			case "modify", "m", "root", "config":
			default:
				stray = append(stray, "--"+f.Name)
			}
		})
		if len(stray) > 0 {
			return e.finish("init", usagef("--modify takes only -m, --root and --config, not %s", strings.Join(stray, ", ")))
		}
		return runModify(&c, e)
	}
	o.Reason = c.reason
	if o.Wizard || (len(args) == 0 && e.isTTY()) {
		if err := e.wizard(&o, e.in, e.out); err != nil {
			return e.finish("init", err)
		}
		c.reason = o.Reason
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("init", err)
	}
	if o.Domain == "" || o.Timezone == "" || len(o.IncludeOUs) == 0 {
		return e.finish("init", usagef("--domain, --timezone and at least one --include-ou are required (or run with --wizard)"))
	}
	cfg, err := buildConfig(&o)
	if err != nil {
		return e.finish("init", err)
	}
	ctx := context.Background()
	if !o.NoChecks {
		if err := e.preflight(ctx, cfg, &o, c.root); err != nil {
			return e.finish("init", err)
		}
	}
	b, err := marshalConfig(cfg)
	if err != nil {
		return e.finish("init", err)
	}
	if err := writeNew(c.configPath(), b, o.Force); err != nil {
		return e.finish("init", err)
	}
	if _, err := config.Load(c.configPath()); err != nil { // what we wrote must load
		e.adminAction("init", reason, "outcome", "partial")
		return e.finish("init", fmt.Errorf("wrote %s but it does not load: %w", c.configPath(), err))
	}
	e.adminAction("init", reason)
	fmt.Fprintf(e.out, "wrote %s (enforcement mode: report-only)\nnext: adhibp plan\n", c.configPath())
	return 0
}

// preflight checks the prerequisites and prints what it finds. Problems that
// would make the config useless are errors; everything else is a warning.
func (e *env) preflight(ctx context.Context, cfg *config.Config, o *initOptions, root string) error {
	warn := func(f string, a ...any) { fmt.Fprintf(e.out, "WARN: "+f+"\n", a...) }
	okf := func(f string, a ...any) { fmt.Fprintf(e.out, "ok:   "+f+"\n", a...) }

	if d, err := e.joined(); err != nil {
		warn("domain join: %v", err)
	} else {
		okf("domain join: %s", d)
	}
	dom := cfg.Domain()
	server := o.Server
	if server == "" {
		s, err := e.pickDC(ctx, dom.Name, dom.DC.Prefer, nil)
		if err != nil {
			return fmt.Errorf("pick DC for %s: %w (use --server, or --no-checks to write the config anyway)", dom.Name, err)
		}
		server = s
	}
	if err := e.checkLDAPS(ctx, server); err != nil {
		warn("%v", err)
	} else {
		okf("LDAPS %s:636 reachable, certificate trusted", server)
	}
	adm, err := e.openAdmin(ctx, server, dom.Name)
	if err != nil {
		return fmt.Errorf("connect %s: %w", server, err)
	}
	defer adm.Close()

	e.checkFunctionalLevel(ctx, adm, warn, okf)
	e.checkKDS(ctx, adm, warn, okf)
	e.checkEntraConnect(ctx, adm, warn, okf)
	if host, err := e.newHost(root); err == nil {
		if others, err := host.OtherServices(); err == nil && len(others) > 0 {
			warn("this host runs other services (%s); it is tier 0 once apply grants it the gMSAs", strings.Join(others, ", "))
		}
		if admins, err := host.LocalAdministrators(); err == nil {
			var extra []string
			for _, a := range admins {
				if !expectedLocalAdmin(a) {
					extra = append(extra, a)
				}
			}
			if len(extra) > 0 {
				warn("the local Administrators group has extra members (%s); this host is tier 0, so keep it to the people who must administer it", strings.Join(extra, ", "))
			}
		}
	}
	return e.coverage(ctx, adm, dom)
}

func (e *env) checkKDS(ctx context.Context, adm ad.Admin, warn, okf func(string, ...any)) {
	keys, err := adm.KDSRootKeys(ctx)
	if err != nil {
		warn("could not read the KDS root keys: %v", err)
		return
	}
	now := e.now()
	var soonest time.Time
	for _, k := range keys {
		ready := k.UseStart
		if ready.IsZero() {
			ready = k.Created.Add(kdsWait)
		}
		if !ready.After(now) {
			okf("KDS root key present and usable")
			return
		}
		if soonest.IsZero() || ready.Before(soonest) {
			soonest = ready
		}
	}
	if len(keys) == 0 {
		warn("no KDS root key: run Add-KdsRootKey -EffectiveImmediately on a domain controller, then wait 10 hours before apply creates the gMSAs")
		return
	}
	warn("the KDS root key is too new: gMSAs cannot be created until 10 hours after it was made (about %s from now)", soonest.Sub(now).Round(time.Minute))
}

func (e *env) checkEntraConnect(ctx context.Context, adm ad.Admin, warn, okf func(string, ...any)) {
	us, err := adm.SearchUsers(ctx, adm.DomainDN(), "(|(sAMAccountName=MSOL_*)(sAMAccountName=Sync_*))", false)
	if err != nil {
		warn("could not look for Entra Connect accounts: %v", err)
		return
	}
	for _, u := range us {
		s := strings.ToLower(u.SAM)
		if strings.HasPrefix(s, "msol_") || strings.HasPrefix(s, "sync_") {
			warn("Entra Connect appears to be installed (account %s): on-premises password expiry may not reach cloud sign-in", u.SAM)
			return
		}
	}
	okf("no Entra Connect account found")
}

// coverage shows the include OUs with their enabled-user counts and how many
// enabled users no rule covers.
func (e *env) coverage(ctx context.Context, adm ad.Admin, dom *config.Domain) error {
	sh := dom.Shadow[0]
	for _, ou := range sh.Include {
		if _, err := adm.GUIDOf(ctx, ou.OU); err != nil {
			return fmt.Errorf("include OU %q: %w", ou.OU, err)
		}
		us, err := adm.SearchUsers(ctx, ou.OU, "", true)
		if err != nil {
			return fmt.Errorf("count users in %q: %w", ou.OU, err)
		}
		fmt.Fprintf(e.out, "include %s: %d enabled users\n", ou.OU, len(us))
	}
	all, err := adm.SearchUsers(ctx, adm.DomainDN(), "(&(objectCategory=person)(objectClass=user))", true)
	if err != nil {
		return fmt.Errorf("count enabled users: %w", err)
	}
	under := func(dn string, ous []config.OURef) bool {
		for _, ou := range ous {
			d, o := strings.ToLower(dn), strings.ToLower(ou.OU)
			// The OU itself or an object under it: a "," must precede the OU's DN.
			if d == o || strings.HasSuffix(d, ","+o) {
				return true
			}
		}
		return false
	}
	covered := 0
	for _, u := range all {
		if under(u.DN, sh.Include) && !under(u.DN, sh.Exclude) {
			covered++
		}
	}
	fmt.Fprintf(e.out, "coverage: %d of %d enabled users are in scope; %d are not covered by any rule\n", covered, len(all), len(all)-covered)
	return nil
}

// expectedLocalAdmin reports whether a local Administrators member is one
// every domain-joined host has: the built-in Administrator and Domain Admins.
func expectedLocalAdmin(name string) bool {
	n := strings.ToLower(name)
	if i := strings.LastIndex(n, `\`); i >= 0 {
		n = n[i+1:]
	}
	return n == "administrator" || n == "domain admins"
}

// minFunctionalLevel is Windows Server 2016, the oldest platform the design
// supports (section 3).
const minFunctionalLevel = 7

func (e *env) checkFunctionalLevel(ctx context.Context, adm ad.Admin, warn, okf func(string, ...any)) {
	n, err := adm.DomainFunctionality(ctx)
	switch {
	case err != nil:
		warn("could not read the domain functional level: %v", err)
	case n < minFunctionalLevel:
		warn("domain functional level %d is below Windows Server 2016 (7): the design supports 2016 or later", n)
	default:
		okf("domain functional level %d", n)
	}
}
