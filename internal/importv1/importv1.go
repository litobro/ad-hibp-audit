// Package importv1 migrates the v1 PowerShell scheduled tasks (ShadowUsers,
// UnshadowDisabledUsers and AuditPasswords) to a v2 configuration that adopts
// the existing groups, OUs and password settings objects by GUID.
package importv1

import (
	"bytes"
	"context"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"path"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"

	"gopkg.in/yaml.v3"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
)

// Kinds of adopted objects.
const (
	KindGroup = "group"
	KindPSO   = "pso"
	KindOU    = "ou"
)

// Adopt names an existing directory object that v2 takes over.
type Adopt struct {
	Kind, Name string
	GUID       ad.GUID
}

// ShadowAction is one ShadowUsers.ps1 invocation.
type ShadowAction struct {
	Task, OU, Group, Filter string
}

// UnshadowAction is one UnshadowDisabledUsers.ps1 invocation.
type UnshadowAction struct{ Task, Group string }

// AuditAction is one AuditPasswords.ps1 invocation.
type AuditAction struct {
	Task, Group, TargetUserGroup, Server, Download, ResetPasses string
}

// V1 is everything recovered from the exported tasks.
type V1 struct {
	Shadow   []ShadowAction
	Unshadow []UnshadowAction
	Audit    []AuditAction
	// Tasks lists, in order and without duplicates, every task that ran a v1 script.
	Tasks []string
	// GMSAs lists the task principals that look like gMSAs (name ends in $).
	GMSAs []string
	// Warnings collected while parsing.
	Warnings []string
}

// PSOResolver finds the PSOs applied to a group (its msDS-PSOApplied
// back-link). ad.Directory has no such call; the CLI wiring (Task 16 or 18)
// supplies an implementation backed by LDAP.
type PSOResolver interface {
	PSOAppliedTo(ctx context.Context, groupDN string) ([]string, error)
}

// PrecedenceReader is optionally implemented by a PSOResolver to return
// msDS-PasswordSettingsPrecedence for a PSO DN.
type PrecedenceReader interface {
	PSOPrecedence(ctx context.Context, psoDN string) (int, error)
}

// GroupResolver maps a v1 group name (the scripts take names) to its DN.
type GroupResolver interface {
	GroupDN(ctx context.Context, name string) (string, error)
}

// Options supplies the optional directory helpers. Missing helpers only reduce
// what can be adopted; a warning says what was skipped.
type Options struct {
	PSOs   PSOResolver
	Groups GroupResolver
}

// Result is the full outcome of Convert.
type Result struct {
	Config  *config.Config
	Adopt   []Adopt
	Disable []string // v1 scheduled tasks to disable
	// SuggestedIdentities are the v1 gMSA names found in task principals.
	// Informational: v2 creates its own gMSAs.
	SuggestedIdentities []string
	Warnings            []string
	Notes               []string
}

type taskXML struct {
	XMLName xml.Name `xml:"Task"`
	URI     string   `xml:"RegistrationInfo>URI"`
	Execs   []struct {
		Command   string `xml:"Command"`
		Arguments string `xml:"Arguments"`
	} `xml:"Actions>Exec"`
	Users []string `xml:"Principals>Principal>UserId"`
}

// FromTaskXML parses one reader, which may hold several concatenated <Task> documents.
func FromTaskXML(r io.Reader) (*V1, error) { return FromTaskXMLs([]io.Reader{r}) }

// FromTaskXMLs parses several exports (UTF-8 or UTF-16), one or more tasks each.
func FromTaskXMLs(rs []io.Reader) (*V1, error) {
	v := &V1{}
	n := 0
	for _, r := range rs {
		raw, err := io.ReadAll(r)
		if err != nil {
			return nil, err
		}
		text := decodeText(raw)
		dec := xml.NewDecoder(strings.NewReader(text))
		dec.CharsetReader = func(_ string, in io.Reader) (io.Reader, error) { return in, nil }
		for {
			tok, err := dec.Token()
			if err == io.EOF {
				break
			}
			if err != nil {
				return nil, fmt.Errorf("task xml: %w", err)
			}
			se, ok := tok.(xml.StartElement)
			if !ok || se.Name.Local != "Task" {
				continue
			}
			var t taskXML
			if err := dec.DecodeElement(&t, &se); err != nil {
				return nil, fmt.Errorf("task xml: %w", err)
			}
			n++
			v.addTask(t, n)
		}
	}
	if n == 0 {
		return nil, errors.New("task xml: no <Task> element found")
	}
	return v, nil
}

// decodeText converts UTF-16 (BOM or NUL-interleaved) to UTF-8 and drops stray BOMs.
func decodeText(b []byte) string {
	var s string
	switch {
	case len(b) >= 2 && b[0] == 0xFF && b[1] == 0xFE:
		s = utf16ToString(b[2:], binary.LittleEndian)
	case len(b) >= 2 && b[0] == 0xFE && b[1] == 0xFF:
		s = utf16ToString(b[2:], binary.BigEndian)
	case len(b) >= 2 && b[0] == '<' && b[1] == 0:
		s = utf16ToString(b, binary.LittleEndian)
	default:
		s = string(b)
	}
	return strings.ReplaceAll(s, "\uFEFF", "")
}

func utf16ToString(b []byte, o binary.ByteOrder) string {
	u := make([]uint16, 0, len(b)/2)
	for i := 0; i+1 < len(b); i += 2 {
		u = append(u, o.Uint16(b[i:]))
	}
	return string(utf16.Decode(u))
}

var scriptKinds = map[string]string{
	"shadowusers.ps1":           "shadow",
	"unshadowdisabledusers.ps1": "unshadow",
	"auditpasswords.ps1":        "audit",
}

func (v *V1) addTask(t taskXML, n int) {
	name := strings.TrimSpace(t.URI)
	if name == "" {
		name = fmt.Sprintf("task-%d", n)
	}
	found := false
	for _, e := range t.Execs {
		line := strings.TrimSpace(e.Command + " " + e.Arguments)
		if v.addCommand(name, Tokenize(line)) {
			found = true
		}
	}
	if !found {
		return
	}
	for _, x := range v.Tasks {
		if x == name {
			goto principals
		}
	}
	v.Tasks = append(v.Tasks, name)
principals:
	for _, u := range t.Users {
		u = strings.TrimSpace(u)
		if i := strings.LastIndexAny(u, `\`); i >= 0 {
			u = u[i+1:]
		}
		if strings.HasSuffix(u, "$") && !contains(v.GMSAs, u) {
			v.GMSAs = append(v.GMSAs, u)
		}
	}
}

func contains(l []string, s string) bool {
	for _, x := range l {
		if strings.EqualFold(x, s) {
			return true
		}
	}
	return false
}

// addCommand finds a v1 script among the tokens and records its arguments.
func (v *V1) addCommand(task string, toks []string) bool {
	for i, tok := range toks {
		base := strings.ToLower(path.Base(strings.ReplaceAll(tok, `\`, "/")))
		base = strings.NewReplacer("-", "", "_", "").Replace(base)
		kind, ok := scriptKinds[base]
		if !ok {
			// -Command "& 'C:\x\ShadowUsers.ps1' -ou ..." arrives as one token.
			if strings.ContainsAny(tok, " \t") && strings.Contains(strings.ToLower(tok), ".ps1") {
				if v.addCommand(task, Tokenize(strings.TrimPrefix(strings.TrimSpace(tok), "&"))) {
					return true
				}
			}
			continue
		}
		args := parseFlags(toks[i+1:])
		switch kind {
		case "shadow":
			v.Shadow = append(v.Shadow, ShadowAction{Task: task, OU: args["ou"], Group: args["group"], Filter: args["filter"]})
		case "unshadow":
			v.Unshadow = append(v.Unshadow, UnshadowAction{Task: task, Group: args["group"]})
		case "audit":
			v.Audit = append(v.Audit, AuditAction{Task: task, Group: args["group"], TargetUserGroup: args["targetusergroup"],
				Server: args["server"], Download: args["download"], ResetPasses: args["resetpasses"]})
		}
		return true
	}
	return false
}

// parseFlags maps lower-cased parameter names to their values.
func parseFlags(toks []string) map[string]string {
	m := map[string]string{}
	for i := 0; i < len(toks); i++ {
		t := toks[i]
		if len(t) < 2 || t[0] != '-' {
			continue
		}
		name := strings.ToLower(t[1:])
		if k, _, ok := strings.Cut(name, ":"); ok {
			m[k] = toks[i][len(k)+2:]
			continue
		}
		if i+1 < len(toks) && !(len(toks[i+1]) > 1 && toks[i+1][0] == '-' && isFlagName(toks[i+1])) {
			m[name] = toks[i+1]
			i++
		} else {
			m[name] = ""
		}
	}
	return m
}

func isFlagName(s string) bool {
	if len(s) < 2 || !(s[1] >= 'A' && s[1] <= 'Z' || s[1] >= 'a' && s[1] <= 'z') {
		return false
	}
	return true
}

// Tokenize splits a PowerShell argument string. Single-quoted strings keep
// everything literally (” is a quote), double-quoted strings allow "" and
// backtick escapes, and bare words end at whitespace. Quotes are removed.
func Tokenize(s string) []string {
	var out []string
	rs := []rune(s)
	for i := 0; i < len(rs); {
		if rs[i] == ' ' || rs[i] == '\t' || rs[i] == '\r' || rs[i] == '\n' {
			i++
			continue
		}
		var b strings.Builder
		for i < len(rs) && !(rs[i] == ' ' || rs[i] == '\t' || rs[i] == '\r' || rs[i] == '\n') {
			switch rs[i] {
			case '\'':
				i++
				for i < len(rs) {
					if rs[i] == '\'' {
						if i+1 < len(rs) && rs[i+1] == '\'' {
							b.WriteRune('\'')
							i += 2
							continue
						}
						break
					}
					b.WriteRune(rs[i])
					i++
				}
				i++ // closing quote
			case '"':
				i++
				for i < len(rs) {
					if rs[i] == '"' {
						if i+1 < len(rs) && rs[i+1] == '"' {
							b.WriteRune('"')
							i += 2
							continue
						}
						break
					}
					if rs[i] == '`' && i+1 < len(rs) {
						i++
					}
					b.WriteRune(rs[i])
					i++
				}
				i++
			default:
				b.WriteRune(rs[i])
				i++
			}
		}
		out = append(out, b.String())
	}
	return out
}

// ToConfig is Convert without optional resolvers, returning the configuration,
// the objects to adopt and the v1 tasks to disable. Use Convert for warnings.
func ToConfig(ctx context.Context, v *V1, d ad.Directory, host string) (*config.Config, []Adopt, []string, error) {
	r, err := Convert(ctx, v, d, host, Options{})
	if err != nil {
		return nil, nil, nil, err
	}
	return r.Config, r.Adopt, r.Disable, nil
}

// Convert builds the v2 configuration (report-only, hashes full, grace_days 14).
// d may be nil, which skips adoption.
func Convert(ctx context.Context, v *V1, d ad.Directory, host string, o Options) (*Result, error) {
	if len(v.Shadow) == 0 {
		return nil, errors.New("importv1: no ShadowUsers actions found")
	}
	if len(v.Audit) == 0 {
		return nil, errors.New("importv1: no AuditPasswords action found")
	}
	res := &Result{Disable: append([]string(nil), v.Tasks...)}
	res.Warnings = append(res.Warnings, v.Warnings...)
	warn := func(f string, a ...any) { res.Warnings = append(res.Warnings, fmt.Sprintf(f, a...)) }

	var shadows []config.Shadow
	idx := map[string]int{}
	for _, a := range v.Shadow {
		if a.OU == "" || a.Group == "" {
			warn("task %s: ShadowUsers action without -ou or -group skipped", a.Task)
			continue
		}
		k := strings.ToLower(a.Group)
		i, ok := idx[k]
		if !ok {
			t := true
			shadows = append(shadows, config.Shadow{Group: a.Group, EnabledOnly: &t})
			i = len(shadows) - 1
			idx[k] = i
		}
		if !hasOU(shadows[i].Include, a.OU) {
			shadows[i].Include = append(shadows[i].Include, config.OURef{OU: a.OU})
		}
		if !enabledFilter(a.Filter) {
			warn("task %s: filter %q on group %s is not 'enabled -eq $true'; kept enabled_only: true", a.Task, a.Filter, a.Group)
		}
	}
	if len(shadows) == 0 {
		return nil, errors.New("importv1: no usable ShadowUsers actions")
	}
	for _, u := range v.Unshadow {
		if _, ok := idx[strings.ToLower(u.Group)]; !ok {
			warn("task %s: UnshadowDisabledUsers group %s matches no shadow rule", u.Task, u.Group)
		}
	}

	au := v.Audit[0]
	if len(v.Audit) > 1 {
		warn("%d audit tasks found; only the first (%s) was used", len(v.Audit), au.Task)
	}
	if au.Group == "" {
		return nil, errors.New("importv1: audit task has no -group")
	}
	scope := groupName(au.TargetUserGroup)
	if scope == "" {
		warn("audit task has no -targetUserGroup; audit scope defaults to the first shadow group")
		scope = shadows[0].Group
	}

	dom := config.Domain{
		Name: domainFromDN(shadows[0].Include[0].OU),
		Identities: config.Identities{
			Sync:  config.Identity{GMSA: "gmsa-hibp-sync", Host: host},
			Audit: config.Identity{GMSA: "gmsa-hibp-aud", Host: host},
		},
		Policies: config.Policies{
			// The v1 PSO settings are not read here: min_length is a placeholder.
			Baseline: config.PSO{Group: shadows[0].Group, Precedence: 20, MinLength: 14, History: 24,
				Lockout: config.Lockout{Threshold: 10, Duration: config.Duration(15 * 60e9), Window: config.Duration(15 * 60e9)}},
			Rotate: config.Rotate{Group: au.Group, Precedence: 10, Inherit: "baseline", MaxAge: "grace_days"},
		},
		Shadow: shadows,
		Audit: config.Audit{Scope: []string{scope}, GraceDays: 14, Window: config.DefaultAuditWindow,
			ReplicationConcurrency: config.DefaultReplicationConcurrency},
		Enforcement: config.Enforcement{Mode: "report-only", ReportOnlyRuns: config.DefaultReportOnlyRuns, Backlog: config.Backlog{Mode: "all"}, MaxNewPerRun: config.DefaultMaxNewPerRun},
	}
	for i := range dom.Shadow {
		dom.Shadow[i].MaxRemovedPerRun = config.DefaultMaxRemovedPerRun
	}
	if au.Server != "" {
		dom.DC.Fallbacks = []string{au.Server}
	}
	dom.DC.Prefer = "pdc"
	dom.DC.Replicate = config.DefaultReplicate
	if len(shadows) > 1 {
		warn("%d shadow groups found; policies.baseline.group is %s (v2 has one baseline group)", len(shadows), shadows[0].Group)
	}
	res.Config = &config.Config{
		Version:  2,
		Domains:  []config.Domain{dom},
		Schedule: config.Schedule{Timezone: "UTC", Sync: "hourly", Hashes: "00:15", Audit: config.DefaultAuditTime},
		Hashes:   config.Hashes{Mode: config.DefaultHashesMode, MaxAge: config.DefaultHashesMaxAge, Concurrency: config.DefaultConcurrency},
		Outputs:  config.Outputs{EventLog: config.EventLogConfig{Enabled: true, LegacyApplicationLog: true}, AccountNames: "plain"},
	}
	res.Notes = append(res.Notes,
		"schedule.timezone defaulted to UTC and schedule times to defaults: set them to the v1 trigger times",
		"policies.baseline settings (min_length, history, lockout) are placeholders: set them from the adopted PSO",
		"enforcement.mode is report-only")

	res.SuggestedIdentities = append(res.SuggestedIdentities, v.GMSAs...)
	if len(v.GMSAs) > 0 {
		res.Notes = append(res.Notes, "v1 task principals "+strings.Join(v.GMSAs, ", ")+" are informational: v2 creates its own gMSAs (gmsa-hibp-sync, gmsa-hibp-aud)")
	}

	if d != nil {
		if err := adopt(ctx, d, o, res, &dom, au); err != nil {
			return nil, err
		}
		res.Config.Domains[0] = dom
	}
	return res, nil
}

func adopt(ctx context.Context, d ad.Directory, o Options, res *Result, dom *config.Domain, au AuditAction) error {
	warn := func(f string, a ...any) { res.Warnings = append(res.Warnings, fmt.Sprintf(f, a...)) }
	guid := func(kind, name, dn string) error {
		g, err := d.GUIDOf(ctx, dn)
		if errors.Is(err, ad.ErrNotFound) {
			warn("%s %s (%s) not found in the directory; not adopted", kind, name, dn)
			return nil
		}
		if err != nil {
			return fmt.Errorf("importv1: resolve %s %s: %w", kind, dn, err)
		}
		res.Adopt = append(res.Adopt, Adopt{Kind: kind, Name: name, GUID: g})
		return nil
	}
	for _, s := range dom.Shadow {
		for _, ou := range s.Include {
			if err := guid(KindOU, ou.OU, ou.OU); err != nil {
				return err
			}
		}
	}
	if o.Groups == nil {
		warn("no group resolver: shadow and rotate groups and their PSOs were not adopted")
		return nil
	}
	type grp struct{ name, role string }
	var groups []grp
	for _, s := range dom.Shadow {
		groups = append(groups, grp{s.Group, "baseline"})
	}
	groups = append(groups, grp{au.Group, "rotate"})
	for _, g := range groups {
		dn, err := o.Groups.GroupDN(ctx, g.name)
		if errors.Is(err, ad.ErrNotFound) {
			warn("group %s not found; not adopted", g.name)
			continue
		}
		if err != nil {
			return fmt.Errorf("importv1: find group %s: %w", g.name, err)
		}
		if err := guid(KindGroup, g.name, dn); err != nil {
			return err
		}
		if o.PSOs == nil {
			continue
		}
		psos, err := o.PSOs.PSOAppliedTo(ctx, dn)
		if err != nil {
			return fmt.Errorf("importv1: PSOs of %s: %w", g.name, err)
		}
		pick, prec, ok := choosePSO(ctx, o.PSOs, g.name, psos, warn)
		if !ok {
			continue
		}
		if err := guid(KindPSO, cnOf(pick), pick); err != nil {
			return err
		}
		if prec > 0 {
			if g.role == "rotate" {
				dom.Policies.Rotate.Precedence = prec
			} else if g.name == dom.Policies.Baseline.Group {
				dom.Policies.Baseline.Precedence = prec
			}
		}
	}
	return nil
}

func choosePSO(ctx context.Context, r PSOResolver, group string, psos []string, warn func(string, ...any)) (string, int, bool) {
	switch len(psos) {
	case 0:
		warn("no PSO is applied to group %s", group)
		return "", 0, false
	case 1:
		p := 0
		if pr, ok := r.(PrecedenceReader); ok {
			if n, err := pr.PSOPrecedence(ctx, psos[0]); err == nil {
				p = n
			}
		}
		return psos[0], p, true
	}
	pr, ok := r.(PrecedenceReader)
	if !ok {
		warn("group %s has %d PSOs and precedence is unavailable; choose one by hand", group, len(psos))
		return "", 0, false
	}
	best, bestP := "", 0
	for _, p := range psos {
		n, err := pr.PSOPrecedence(ctx, p)
		if err != nil {
			warn("group %s: precedence of %s unreadable; choose one by hand", group, p)
			return "", 0, false
		}
		if best == "" || n < bestP {
			best, bestP = p, n
		}
	}
	warn("group %s has %d PSOs; chose %s (lowest precedence %d)", group, len(psos), best, bestP)
	return best, bestP, true
}

func hasOU(l []config.OURef, ou string) bool {
	for _, x := range l {
		if strings.EqualFold(x.OU, ou) {
			return true
		}
	}
	return false
}

func enabledFilter(f string) bool {
	return strings.EqualFold(strings.Join(strings.Fields(f), " "), "enabled -eq $true")
}

// groupName returns the CN of a group DN, or the input if it is not a DN.
func groupName(dn string) string {
	dn = strings.TrimSpace(dn)
	if len(dn) > 3 && strings.EqualFold(dn[:3], "cn=") {
		return cnOf(dn)
	}
	return dn
}

// cnOf returns the first RDN value, honouring backslash-escaped commas.
func cnOf(dn string) string {
	rest := dn
	if i := strings.Index(rest, "="); i >= 0 {
		rest = rest[i+1:]
	}
	var b bytes.Buffer
	for i := 0; i < len(rest); i++ {
		if rest[i] == '\\' && i+1 < len(rest) {
			i++
			b.WriteByte(rest[i])
			continue
		}
		if rest[i] == ',' {
			break
		}
		b.WriteByte(rest[i])
	}
	return b.String()
}

func domainFromDN(dn string) string {
	var parts []string
	for _, p := range strings.Split(dn, ",") {
		p = strings.TrimSpace(p)
		if len(p) > 3 && strings.EqualFold(p[:3], "dc=") {
			parts = append(parts, p[3:])
		}
	}
	return strings.Join(parts, ".")
}

// Marshal renders c as YAML that config.Load accepts. config.Duration has no
// YAML marshaller, so integer duration fields are rewritten as 0, Nd or Go
// duration strings.
func Marshal(c *config.Config) ([]byte, error) {
	var n yaml.Node
	if err := n.Encode(c); err != nil {
		return nil, err
	}
	fixDurations(&n)
	return yaml.Marshal(&n)
}

func fixDurations(n *yaml.Node) {
	if n.Kind == yaml.MappingNode {
		for i := 0; i+1 < len(n.Content); i += 2 {
			k, v := n.Content[i], n.Content[i+1]
			switch k.Value {
			case "duration", "window", "max_age", "min_age":
				if v.Kind == yaml.ScalarNode && v.Tag == "!!int" {
					ns, err := strconv.ParseInt(v.Value, 10, 64)
					if err == nil {
						v.Tag, v.Style = "!!str", 0
						switch d := time.Duration(ns); {
						case ns == 0:
							v.Value = "0"
						case d%(24*time.Hour) == 0:
							v.Value = strconv.FormatInt(int64(d/(24*time.Hour)), 10) + "d"
						default:
							v.Value = d.String()
						}
					}
				}
			}
		}
	}
	for _, c := range n.Content {
		fixDurations(c)
	}
}
