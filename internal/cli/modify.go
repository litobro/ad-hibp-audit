package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"strconv"
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/cli/wizard"
	"github.com/litobro/ad-hibp-audit/internal/config"
)

type fieldKind int

const (
	kString     fieldKind = iota
	kInt                  // whole number, 0 or more
	kDuration             // config.ParseDuration
	kOUList               // OU distinguished names separated by ;, each must exist
	kGroup                // a group sAMAccountName that exists
	kHHMMWindow           // HH:MM-HH:MM
	kHHMM                 // HH:MM
	kCSV                  // comma separated strings
	kPrecedence           // a PSO precedence no other PSO uses
)

// modField is one question of `init --modify`. Path is the key path in the
// config file; it is also the wizard field key.
type modField struct {
	Path, Label string
	Kind        fieldKind
}

const (
	pBaselinePrec = "domains[0].policies.baseline.precedence"
	pRotatePrec   = "domains[0].policies.rotate.precedence"
)

// modFields are the settings `init --modify` offers. Group names, gMSA
// names and the domain are not offered: renaming them is a reinstall.
var modFields = []modField{
	{"domains[0].dc.prefer", "Preferred DC (pdc, nearest or a host name)", kString},
	{"domains[0].dc.fallbacks", "Fallback DCs, comma separated", kCSV},
	{"domains[0].dc.replicate", "DC to replicate hashes from (nearest or a host name)", kString},
	{"domains[0].shadow[0].include", "OUs to keep in the baseline group, separated by ;", kOUList},
	{"domains[0].shadow[0].exclude", "OUs to exclude, separated by ;", kOUList},
	{"domains[0].policies.baseline.min_length", "Baseline minimum password length", kInt},
	{"domains[0].policies.baseline.history", "Baseline password history", kInt},
	{"domains[0].policies.baseline.lockout.threshold", "Baseline lockout threshold", kInt},
	{"domains[0].policies.baseline.lockout.duration", "Baseline lockout duration (for example 15m)", kDuration},
	{"domains[0].policies.baseline.lockout.window", "Baseline lockout observation window (for example 15m)", kDuration},
	{pBaselinePrec, "Baseline PSO precedence (higher than rotate, unused by other PSOs)", kPrecedence},
	{pRotatePrec, "Rotate PSO precedence (lower than baseline, unused by other PSOs)", kPrecedence},
	{"domains[0].audit.grace_days", "Grace days before a flagged password expires", kInt},
	{"domains[0].audit.window", "Audit window HH:MM-HH:MM", kHHMMWindow},
	{"domains[0].enforcement.max_new_per_run", "Most users flagged per run", kInt},
	{"schedule.sync", "Sync schedule", kString},
	{"schedule.hashes", "Hash refresh time HH:MM", kHHMM},
	{"schedule.audit", "Audit start time HH:MM", kHHMM},
	{"outputs.email.admin_to", "Admin mail address(es), comma separated", kCSV},
	{"outputs.syslog[0].target", "Syslog target", kString},
}

var hhmmRe = regexp.MustCompile(`^([01]?[0-9]|2[0-3]):[0-5][0-9]$`)

// modValue reads the current value of f as the text the wizard shows.
func (f modField) current(raw []byte) (string, bool) {
	switch f.Kind {
	case kOUList:
		l, ok := config.GetList(raw, f.Path)
		return strings.Join(l, ouSep), ok
	case kCSV:
		l, ok := config.GetList(raw, f.Path)
		return strings.Join(l, ", "), ok
	}
	return config.GetPath(raw, f.Path)
}

// value converts an answer to what SetPath writes.
func (f modField) value(s string) (any, error) {
	s = strings.TrimSpace(s)
	switch f.Kind {
	case kInt, kPrecedence:
		return strconv.Atoi(s)
	case kOUList:
		refs := []config.OURef{}
		for _, ou := range splitList(s, ouSep) {
			refs = append(refs, config.OURef{OU: ou})
		}
		return refs, nil
	case kCSV:
		return append([]string{}, splitList(s, ",")...), nil
	}
	return s, nil
}

func normAnswer(f modField, s string) string {
	switch f.Kind {
	case kOUList:
		return strings.Join(splitList(s, ouSep), ouSep)
	case kCSV:
		return strings.Join(splitList(s, ","), ", ")
	}
	return strings.TrimSpace(s)
}

// modifier validates answers against the config and the directory.
type modifier struct {
	ctx    context.Context
	adm    ad.Admin
	cfg    *config.Config
	fields map[string]modField
	latest map[string]string // accepted answers, for the baseline/rotate cross-check
	orig   map[string]string // the config's current values, normalised
	psos   []ad.PSOInfo
	psoErr error
	psoOK  bool
}

func (m *modifier) validate(key, value string) error {
	f, ok := m.fields[key]
	if !ok {
		return fmt.Errorf("unknown setting %q", key)
	}
	v := normAnswer(f, value)
	// An unchanged answer is accepted as it is: what it names may have
	// gone from the directory since (a deleted OU), and modify must still
	// let the operator change everything else. It is not written either.
	if o, ok := m.orig[key]; !ok || v != o {
		if err := m.check(f, v); err != nil {
			return err
		}
	}
	m.latest[key] = v
	return nil
}

func (m *modifier) check(f modField, v string) error {
	empty := func() error {
		if v == "" {
			return errors.New("a value is required")
		}
		return nil
	}
	switch f.Kind {
	case kString:
		return empty()
	case kInt:
		n, err := strconv.Atoi(v)
		if err != nil || n < 0 {
			return fmt.Errorf("%q is not a whole number (0 or more)", v)
		}
	case kDuration:
		if _, err := config.ParseDuration(v); err != nil {
			return err
		}
	case kHHMMWindow:
		if _, _, err := config.ParseWindow(v); err != nil {
			return err
		}
	case kHHMM:
		if !hhmmRe.MatchString(v) {
			return fmt.Errorf("must look like HH:MM, got %q", v)
		}
	case kGroup:
		if err := empty(); err != nil {
			return err
		}
		if _, err := m.adm.FindGroup(m.ctx, v); err != nil {
			return fmt.Errorf("group %q: %w", v, err)
		}
	case kOUList:
		for _, ou := range splitList(v, ouSep) {
			if _, err := m.adm.GUIDOf(m.ctx, ou); err != nil {
				return fmt.Errorf("OU %q: %w", ou, err)
			}
		}
	case kPrecedence:
		return m.checkPrecedence(f, v)
	}
	return nil
}

func (m *modifier) checkPrecedence(f modField, v string) error {
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 {
		return fmt.Errorf("%q is not a precedence (1 or more)", v)
	}
	other := func(path string) int {
		s, ok := m.latest[path]
		if !ok {
			if m.cfg != nil {
				if path == pBaselinePrec {
					return m.cfg.Domain().Policies.Baseline.Precedence
				}
				return m.cfg.Domain().Policies.Rotate.Precedence
			}
		}
		x, _ := strconv.Atoi(s)
		return x
	}
	if f.Path == pBaselinePrec {
		if r := other(pRotatePrec); n <= r {
			return fmt.Errorf("baseline precedence %d must be higher than rotate (%d), or flagged users keep the baseline policy", n, r)
		}
	} else if b := other(pBaselinePrec); n >= b {
		return fmt.Errorf("rotate precedence %d must be lower than baseline (%d), or flagged users keep the baseline policy", n, b)
	}
	if !m.psoOK {
		m.psos, m.psoErr = m.adm.ListPSOs(m.ctx)
		m.psoOK = true
	}
	if m.psoErr != nil {
		return fmt.Errorf("list PSOs: %w", m.psoErr)
	}
	pol := m.cfg.Domain().Policies
	managed := []string{pol.Baseline.Group, pol.Rotate.Group}
	for _, p := range m.psos {
		own := false
		for _, g := range managed {
			own = own || strings.EqualFold(p.Name, g)
		}
		if !own && p.Settings.Precedence == n {
			return fmt.Errorf("precedence %d is already used by PSO %s; ties are broken by objectGUID, so pick an unused one", n, p.Name)
		}
	}
	return nil
}

// runModify is `adhibp init --modify`: it edits the existing config with
// validated answers. It never applies.
func runModify(c *common, e *env) int {
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("init", err)
	}
	path := c.configPath()
	cfg, raw, _, err := c.loadConfig()
	if err != nil {
		return e.finish("init", err)
	}
	ctx := context.Background()
	adm, err := e.connect(ctx, cfg)
	if err != nil {
		return e.finish("init", err)
	}
	defer adm.Close()

	orig := map[string]string{}
	m := &modifier{ctx: ctx, adm: adm, cfg: cfg, fields: map[string]modField{}, latest: map[string]string{}, orig: orig}
	var fields []wizard.Field
	for _, f := range modFields {
		if !config.CanSet(raw, f.Path) {
			continue // the config has no such section (for example no syslog)
		}
		cur, _ := f.current(raw)
		m.fields[f.Path] = f
		orig[f.Path] = normAnswer(f, cur)
		fields = append(fields, wizard.Field{Key: f.Path, Label: f.Label, Value: cur})
	}
	answers, err := e.modWizard(fields, m.validate, e.in, e.out)
	if err != nil {
		return e.finish("init", err)
	}
	out := raw
	for _, a := range answers {
		f := m.fields[a.Key]
		v := normAnswer(f, a.Value)
		if v == orig[a.Key] {
			continue
		}
		// Check again: a hook or wizard may hand back an answer it did not validate.
		if err := m.check(f, v); err != nil {
			return e.finish("init", fmt.Errorf("%s: %w", f.Path, err))
		}
		m.latest[a.Key] = v
		val, err := f.value(v)
		if err != nil {
			return e.finish("init", fmt.Errorf("%s: %w", f.Path, err))
		}
		if out, err = config.SetPath(out, f.Path, val); err != nil {
			return e.finish("init", err)
		}
	}
	changes, err := config.Diff(raw, out)
	if err != nil {
		return e.finish("init", err)
	}
	if len(changes) == 0 {
		fmt.Fprintln(e.out, "no changes")
		return 0
	}
	if _, err := config.Parse(out); err != nil {
		return e.finish("init", fmt.Errorf("the answers do not make a valid config; nothing was written:\n%w", err))
	}
	if err := writeBak(path+".bak", raw); err != nil {
		return e.finish("init", fmt.Errorf("write backup: %w", err))
	}
	if err := writeInPlace(path, out); err != nil {
		return e.finish("init", err)
	}
	e.adminAction("init_modify", reason)
	for _, ch := range changes {
		fmt.Fprintln(e.out, ch.String())
	}
	fmt.Fprintf(e.out, "wrote %s (previous version in %s.bak)\nnext: adhibp plan\n", path, path)
	return 0
}

// writeBak copies the current config to path, replacing an earlier copy.
func writeBak(path string, b []byte) error {
	if _, err := os.Stat(path); err == nil {
		return writeInPlace(path, b)
	}
	return os.WriteFile(path, b, 0o640)
}

// runModWizard is the real wizard, which re-asks a field whose answer fails.
func runModWizard(fields []wizard.Field, validate func(key, value string) error, in io.Reader, out io.Writer) ([]wizard.Field, error) {
	if err := wizard.RunValidated(fields, validate, in, out); err != nil {
		return nil, err
	}
	return fields, nil
}
