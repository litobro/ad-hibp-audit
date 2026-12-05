package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/importv1"
)

// adResolver answers the import-v1 directory questions from the Admin
// connection: group by sAMAccountName, PSOs applied to a group, precedence.
type adResolver struct {
	adm  ad.Admin
	psos []ad.PSOInfo
}

func newResolver(ctx context.Context, adm ad.Admin) (*adResolver, error) {
	p, err := adm.ListPSOs(ctx)
	if err != nil {
		return nil, fmt.Errorf("list PSOs: %w", err)
	}
	return &adResolver{adm: adm, psos: p}, nil
}

func (r *adResolver) GroupDN(ctx context.Context, name string) (string, error) {
	return r.adm.FindGroup(ctx, name)
}

func (r *adResolver) PSOAppliedTo(_ context.Context, groupDN string) ([]string, error) {
	var out []string
	for _, p := range r.psos {
		for _, dn := range p.AppliesTo {
			if strings.EqualFold(dn, groupDN) {
				out = append(out, p.DN)
				break
			}
		}
	}
	return out, nil
}

func (r *adResolver) PSOPrecedence(_ context.Context, psoDN string) (int, error) {
	for _, p := range r.psos {
		if strings.EqualFold(p.DN, psoDN) {
			return p.Settings.Precedence, nil
		}
	}
	return 0, ad.ErrNotFound
}

// pso returns the PSO with the lowest precedence number applied to groupDN.
func (r *adResolver) pso(groupDN string) (ad.PSOInfo, bool) {
	var best ad.PSOInfo
	found := false
	for _, p := range r.psos {
		for _, dn := range p.AppliesTo {
			if strings.EqualFold(dn, groupDN) && (!found || p.Settings.Precedence < best.Settings.Precedence) {
				best, found = p, true
			}
		}
	}
	return best, found
}

// ImportV1 runs `adhibp import-v1`.
func ImportV1(args []string, out, errOut io.Writer) int {
	return runImportV1(args, defaultEnv(out, errOut))
}

func runImportV1(args []string, e *env) int {
	var c common
	var host string
	var force bool
	fs := e.newFlags("import-v1")
	c.add(fs, true)
	fs.StringVar(&host, "host", "", "this host's computer account, with the trailing $")
	fs.StringVar(&c.config, "out", "", `where to write the v2 config (default: <root>\adhibp.yaml)`)
	fs.BoolVar(&force, "force", false, "replace an existing config file")
	tasks, err := parse(fs, args)
	if err != nil {
		return 2
	}
	reason, err := needReason(c.reason)
	if err != nil {
		return e.finish("import-v1", err)
	}
	if len(tasks) == 0 {
		return e.finish("import-v1", usagef("usage: adhibp import-v1 --host <PC$> -m <reason> task1.xml [task2.xml ...] (Export-ScheduledTask output)"))
	}
	if host == "" {
		d := defaultInitOptions()
		host = d.Host
	}
	var rs []io.Reader
	for _, p := range tasks {
		f, err := os.Open(p)
		if err != nil {
			return e.finish("import-v1", err)
		}
		defer f.Close()
		rs = append(rs, f)
	}
	v1, err := importv1.FromTaskXMLs(rs)
	if err != nil {
		return e.finish("import-v1", err)
	}

	ctx := context.Background()
	// The domain is not in the config yet: it comes from the task OUs, so
	// connect through a throwaway config carrying only the realm.
	realm := realmOf(v1)
	if realm == "" {
		return e.finish("import-v1", fmt.Errorf("cannot work out the domain from the v1 tasks"))
	}
	server, err := e.pickDC(ctx, realm, "pdc", nil)
	if err != nil {
		return e.finish("import-v1", fmt.Errorf("pick DC: %w", err))
	}
	adm, err := e.openAdmin(ctx, server, realm)
	if err != nil {
		return e.finish("import-v1", fmt.Errorf("connect %s: %w", server, err))
	}
	defer adm.Close()
	res, err := newResolver(ctx, adm)
	if err != nil {
		return e.finish("import-v1", err)
	}
	r, err := importv1.Convert(ctx, v1, adm, host, importv1.Options{PSOs: res, Groups: res})
	if err != nil {
		return e.finish("import-v1", err)
	}
	notes := e.readBaselinePSO(ctx, res, r)

	if err := r.Config.Validate(); err != nil {
		return e.finish("import-v1", fmt.Errorf("the converted config is not valid:\n%w", err))
	}
	b, err := marshalConfig(r.Config)
	if err != nil {
		return e.finish("import-v1", err)
	}
	if err := writeNew(c.configPath(), b, force); err != nil {
		return e.finish("import-v1", err)
	}
	if _, err := config.Load(c.configPath()); err != nil {
		return e.finish("import-v1", fmt.Errorf("wrote %s but it does not load: %w", c.configPath(), err))
	}
	adopts := dedupeAdopts(r.Adopt)
	if err := writePending(&c, adopts); err != nil {
		return e.finish("import-v1", err)
	}
	e.adminAction("import-v1", reason)

	fmt.Fprintf(e.out, "wrote %s (report-only); %d objects will be adopted by apply\n", c.configPath(), len(adopts))
	for _, a := range adopts {
		fmt.Fprintf(e.out, "  adopt %s %s\n", a.Kind, a.Name)
	}
	printList(e.out, "notes", append(r.Notes, notes...))
	printList(e.out, "warnings", r.Warnings)
	printList(e.out, "disable these v1 scheduled tasks once v2 runs", r.Disable)
	fmt.Fprintln(e.out, "next: review the config, then adhibp plan")
	return 0
}

// readBaselinePSO replaces the placeholder baseline settings with the values
// of the PSO applied to the baseline group, and returns a note about it.
func (e *env) readBaselinePSO(ctx context.Context, res *adResolver, r *importv1.Result) []string {
	dom := &r.Config.Domains[0]
	const placeholder = "policies.baseline settings (min_length, history, lockout) are placeholders: set them from the adopted PSO"
	keep := r.Notes[:0]
	for _, n := range r.Notes {
		if n != placeholder {
			keep = append(keep, n)
		}
	}
	r.Notes = keep
	dn, err := res.GroupDN(ctx, dom.Policies.Baseline.Group)
	if err != nil {
		r.Notes = append(r.Notes, placeholder)
		return nil
	}
	p, ok := res.pso(dn)
	if !ok {
		r.Notes = append(r.Notes, placeholder)
		return nil
	}
	s := p.Settings
	b := &dom.Policies.Baseline
	b.MinLength, b.History, b.Complexity = s.MinLength, s.History, s.Complexity
	b.MaxAge, b.MinAge = config.Duration(s.MaxAge), config.Duration(s.MinAge)
	b.Lockout = config.Lockout{Threshold: s.LockoutThreshold, Duration: config.Duration(s.LockoutDuration), Window: config.Duration(s.LockoutWindow)}
	return []string{fmt.Sprintf("policies.baseline was read from the adopted PSO %s", p.Name)}
}

func dedupeAdopts(in []importv1.Adopt) []importv1.Adopt {
	seen := map[ad.GUID]bool{}
	var out []importv1.Adopt
	for _, a := range in {
		if seen[a.GUID] {
			continue
		}
		seen[a.GUID] = true
		out = append(out, a)
	}
	return out
}

func writePending(c *common, adopts []importv1.Adopt) error {
	list := make([]pendingAdoption, 0, len(adopts))
	for _, a := range adopts {
		list = append(list, pendingAdoption{Kind: a.Kind, Name: a.Name, GUID: a.GUID.String()})
	}
	b, err := json.MarshalIndent(list, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(pendingPath(c), b, 0o640)
}

func printList(w io.Writer, title string, l []string) {
	if len(l) == 0 {
		return
	}
	fmt.Fprintf(w, "%s:\n", title)
	for _, s := range l {
		fmt.Fprintf(w, "  - %s\n", s)
	}
}

// realmOf derives the DNS domain from the first shadow task's OU.
func realmOf(v *importv1.V1) string {
	var dns []string
	for _, s := range v.Shadow {
		dns = append(dns, s.OU)
	}
	sort.Strings(dns)
	for _, dn := range dns {
		var labels []string
		for _, part := range strings.Split(dn, ",") {
			if p := strings.TrimSpace(part); len(p) > 3 && strings.EqualFold(p[:3], "DC=") {
				labels = append(labels, p[3:])
			}
		}
		if len(labels) > 0 {
			return strings.Join(labels, ".")
		}
	}
	return ""
}
