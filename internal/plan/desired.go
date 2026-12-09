package plan

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
)

// DesiredState derives what the hourly drift check compares (design 6.2)
// from the config, the registry and the directory, as plan resolves them:
// it runs right after a successful apply, so every managed object exists.
// Every managed group is expected to be a global security group, whatever
// its live groupType. version and cfgSHA identify the config version applied.
func DesiredState(ctx context.Context, cfg *config.Config, d ad.Admin, reg Registry, host Host, version int64, cfgSHA string) (drift.Desired, error) {
	df, err := runDiffer(ctx, cfg, d, reg, host, Options{})
	if err != nil {
		return drift.Desired{}, err
	}
	m := df.m
	for dn := range df.pending {
		return drift.Desired{}, fmt.Errorf("plan: desired state: %s does not exist yet (apply has not created it)", dn)
	}
	syncSID := df.sids[strings.ToLower(m.Identities[0].SAM)]
	auditSID := df.sids[strings.ToLower(m.Identities[1].SAM)]
	if syncSID == "" || auditSID == "" {
		return drift.Desired{}, errors.New("plan: desired state: the gMSAs do not exist yet (apply has not created them)")
	}
	domSID, err := d.DomainSID(ctx)
	if err != nil {
		return drift.Desired{}, fmt.Errorf("plan: domain SID: %w", err)
	}
	out := drift.Desired{Format: drift.FormatVersion, Version: version, ConfigSHA256: cfgSHA, Written: time.Now().UTC(),
		SyncSID: syncSID, AuditSID: auditSID, DomainAdminsSID: domSID + "-512", EventSource: EventSourceName}

	guids := map[string]ad.GUID{} // dnKey → objectGUID
	guidOf := func(dn string) (ad.GUID, error) {
		if g, ok := guids[dnKey(dn)]; ok {
			return g, nil
		}
		g, err := d.GUIDOf(ctx, dn)
		if err != nil {
			return ad.GUID{}, fmt.Errorf("plan: desired state: %s: %w", dn, err)
		}
		guids[dnKey(dn)] = g
		return g, nil
	}

	if out.PSOContainer, err = guidOf(ad.PSOContainer(m.DomainDN)); err != nil {
		return drift.Desired{}, err
	}

	// PSOs: psos() decides baseline, then rotate. Plan writes every setting
	// of both (the rotate PSO resolved with what it inherits), so every
	// setting is compared.
	roles := []config.PSO{m.Baseline, m.Rotate}
	if len(m.psoTargets) != len(roles) {
		return drift.Desired{}, fmt.Errorf("plan: desired state: %d managed PSOs, want %d", len(m.psoTargets), len(roles))
	}
	// A PSO is named by its registry row, not its live name: a rename is
	// drift, and writing desired.json again must not hide it.
	regName := map[ad.GUID]string{}
	for _, o := range df.objs {
		if o.Kind == KindPSO {
			regName[o.GUID] = o.Name
		}
	}
	for i, p := range roles {
		t := m.psoTargets[i]
		g, err := guidOf(t.DN)
		if err != nil {
			return drift.Desired{}, err
		}
		name := t.Name
		if n, ok := regName[g]; ok {
			name = n
		}
		gg, ok := df.groupGUID[strings.ToLower(p.Group)]
		if !ok {
			return drift.Desired{}, fmt.Errorf("plan: desired state: group %s does not exist yet", p.Group)
		}
		out.PSOs = append(out.PSOs, drift.PSOWant{GUID: g, Name: name, Settings: psoSettings(p),
			Fields: append([]string(nil), drift.PSOFields...), AppliesTo: []drift.GroupRef{{GUID: gg, Name: p.Group}}})
	}

	for _, name := range m.Groups {
		g, ok := df.groupGUID[strings.ToLower(name)]
		if !ok {
			return drift.Desired{}, fmt.Errorf("plan: desired state: group %s does not exist yet", name)
		}
		// Always a global security group (PSOs apply to no other kind),
		// never the live value: a changed type stays drift after apply.
		out.Groups = append(out.Groups, drift.GroupWant{GUID: g, Name: name, GroupType: ad.GroupTypeGlobalSecurity})
	}

	// Targets: every object WantedACEs grants on, with all its ACEs; then
	// every revoke target without a wanted ACE, so an adhibp ACE left there
	// is reported.
	idx := map[ad.GUID]int{}
	for _, a := range WantedACEs(m) {
		g, err := guidOf(a.TargetDN)
		if err != nil {
			return drift.Desired{}, err
		}
		sid := df.sids[strings.ToLower(a.Trustee)]
		i, ok := idx[g]
		if !ok {
			i = len(out.Targets)
			idx[g] = i
			out.Targets = append(out.Targets, drift.TargetWant{GUID: g, Name: a.TargetName})
		}
		out.Targets[i].ACEs = append(out.Targets[i].ACEs, a.ace(sid).SDDL())
	}
	for _, t := range df.targets {
		g := t.GUID
		if g == (ad.GUID{}) {
			if g, err = guidOf(t.DN); err != nil {
				return drift.Desired{}, err
			}
		}
		if _, ok := idx[g]; ok {
			continue
		}
		idx[g] = len(out.Targets)
		out.Targets = append(out.Targets, drift.TargetWant{GUID: g, Name: t.Name})
	}

	for _, id := range m.Identities {
		info, err := d.FindGMSA(ctx, id.SAM)
		if err != nil {
			return drift.Desired{}, fmt.Errorf("plan: desired state: gMSA %s: %w", id.SAM, err)
		}
		w := drift.GMSAWant{GUID: info.GUID, SAM: id.SAM}
		for _, r := range id.Retrievers {
			s, err := df.sid(r)
			if err != nil {
				return drift.Desired{}, fmt.Errorf("plan: desired state: password retriever %s of %s: %w", r, id.SAM, err)
			}
			w.Retrievers = append(w.Retrievers, s)
		}
		out.GMSAs = append(out.GMSAs, w)
	}

	resolve := func(t string) (string, error) {
		s, ok := substituteSIDs(t, syncSID, auditSID)
		if !ok {
			return "", fmt.Errorf("plan: desired state: cannot resolve %s", t)
		}
		return drift.NormalizeSDDL(s)
	}
	for _, s := range m.Services {
		w := drift.ServiceWant{Name: s.Name, Account: s.Account, StartType: string(s.StartType), Command: s.Command}
		if s.SDDL != "" {
			if w.SDDL, err = resolve(s.SDDL); err != nil {
				return drift.Desired{}, fmt.Errorf("plan: desired state: service %s: %w", s.Name, err)
			}
		}
		out.Services = append(out.Services, w)
	}
	for _, p := range m.Paths {
		s, err := resolve(p.SDDL)
		if err != nil {
			return drift.Desired{}, fmt.Errorf("plan: desired state: %s: %w", p.Path, err)
		}
		out.Paths = append(out.Paths, drift.PathWant{Path: p.Path, SDDL: s, Hourly: drift.HourlyReadable(p.SDDL)})
	}
	// logonRights grants "log on as a service" to both gMSAs.
	out.LogonRights = []string{syncSID, auditSID}
	return out, nil
}

// WriteDesired writes d as path (state\desired.json) with its ACL resolved
// for d's sync gMSA, atomically, and records the file in the registry as
// apply's own, so plan does not propose adopting it.
func WriteDesired(host Host, reg Registry, path string, d drift.Desired) error {
	if d.SyncSID == "" {
		return errors.New("no sync gMSA SID")
	}
	sddl, ok := substituteSIDs(desiredSDDL, d.SyncSID, d.AuditSID)
	if !ok {
		return errors.New("no sync gMSA SID")
	}
	b, err := d.Marshal()
	if err != nil {
		return err
	}
	if err := host.WriteFileAtomic(path, sddl, b); err != nil {
		return err
	}
	if reg == nil {
		return nil
	}
	return reg.Register(KindPath, path, ad.GUID{}, false)
}
