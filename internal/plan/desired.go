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
	"github.com/litobro/ad-hibp-audit/internal/outputs"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

// DesiredState derives what the hourly drift check compares (design 6.2)
// from the config, the registry and the directory, as plan resolves them:
// it runs right after a successful apply, so every managed object exists.
// Every managed group is expected to be a global security group, whatever
// its live groupType. version and cfgSHA identify the config version applied.
// Of opts only Staged and Now are used: a staged PSO setting is wanted at
// its expected value, with a staged row (drift.PSOWant.Staged).
func DesiredState(ctx context.Context, cfg *config.Config, d ad.Admin, reg Registry, host Host, version int64, cfgSHA string, opts Options) (drift.Desired, error) {
	out, _, err := desiredState(ctx, cfg, d, reg, host, version, cfgSHA, false, opts)
	return out, err
}

// DesiredStateAdmin is DesiredState for the drift commands, which compare
// the live state as it is, whatever happened to it: a managed object that
// no longer exists is wanted by its registry objectGUID (so the compare
// reports it missing), a renamed group by its registry objectGUID (a name
// finding), and a plan-level problem (a ledger reset needed, a refused
// config) or a row that cannot be derived is returned as a check error
// rather than failing the command. err is only for what stops the whole
// derivation before the directory is read.
func DesiredStateAdmin(ctx context.Context, cfg *config.Config, d ad.Admin, reg Registry, host Host, version int64, cfgSHA string, opts Options) (drift.Desired, []drift.CheckError, error) {
	return desiredState(ctx, cfg, d, reg, host, version, cfgSHA, true, opts)
}

// planRow is the CheckError row of a plan-level problem.
const planRow = "plan"

func desiredState(ctx context.Context, cfg *config.Config, d ad.Admin, reg Registry, host Host, version int64, cfgSHA string, tolerant bool, opts Options) (drift.Desired, []drift.CheckError, error) {
	var cerrs []drift.CheckError
	// fail records a row that cannot be derived: a check error when
	// tolerant (the caller skips the row and goes on), else the error.
	fail := func(row string, err error) error {
		if !tolerant {
			return err
		}
		cerrs = append(cerrs, drift.CheckError{Row: row, Detail: err.Error()})
		return nil
	}
	df, err := runDiffer(ctx, cfg, d, reg, host, Options{desired: tolerant, Staged: opts.Staged, Now: opts.Now})
	switch {
	case err == nil:
	case tolerant && df != nil && errors.Is(err, ErrLedgerReset):
		// The differ ran every step; only the ledger files are refused.
		cerrs = append(cerrs, drift.CheckError{Row: planRow, Detail: err.Error()})
	case tolerant:
		return drift.Desired{}, []drift.CheckError{{Row: planRow, Detail: err.Error()}}, nil
	default:
		return drift.Desired{}, nil, err
	}
	m := df.m
	if !tolerant {
		for dn := range df.pending {
			return drift.Desired{}, nil, fmt.Errorf("plan: desired state: %s does not exist yet (apply has not created it)", dn)
		}
	}
	pending := func(dn string) bool { return df.pending[strings.ToLower(dn)] }
	// regRow returns the registry row of kind and name, if any.
	regRow := func(kind, name string) *state.Object { return df.registered(kind, name) }

	syncSID := df.sids[strings.ToLower(m.Identities[0].SAM)]
	auditSID := df.sids[strings.ToLower(m.Identities[1].SAM)]
	psoSID := df.psoSID()
	if (syncSID == "" || auditSID == "" || (m.PSO != nil && psoSID == "")) && !tolerant {
		return drift.Desired{}, nil, errors.New("plan: desired state: the gMSAs do not exist yet (apply has not created them)")
	}
	domSID, err := d.DomainSID(ctx)
	if err != nil {
		return drift.Desired{}, nil, fmt.Errorf("plan: domain SID: %w", err)
	}
	out := drift.Desired{Format: drift.FormatVersion, Version: version, ConfigSHA256: cfgSHA, Written: time.Now().UTC(),
		SyncSID: syncSID, AuditSID: auditSID, PSOSID: psoSID, DomainAdminsSID: domSID + "-512", EventSource: EventSourceName,
		EventChannels: []string{outputs.LogOperational, outputs.LogAdmin}}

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
		if err := fail("pso container", err); err != nil {
			return drift.Desired{}, nil, err
		}
	}

	// A group is wanted by the objectGUID plan resolved, else (deleted:
	// plan would create it again) by its registry row.
	groupGUID := func(name string) (ad.GUID, bool) {
		if g, ok := df.groupGUID[strings.ToLower(name)]; ok {
			return g, true
		}
		if o := regRow(KindGroup, name); tolerant && o != nil {
			return o.GUID, true
		}
		return ad.GUID{}, false
	}

	// PSOs: psos() decides baseline, then rotate, and what each wants (staged
	// settings not yet desired, PSOWant.Staged). Plan writes every setting
	// of both (the rotate PSO resolved with what it inherits), so every
	// setting is compared.
	roles := []config.PSO{m.Baseline, m.Rotate}
	if len(m.psoTargets) != len(roles) {
		return drift.Desired{}, nil, fmt.Errorf("plan: desired state: %d managed PSOs, want %d", len(m.psoTargets), len(roles))
	}
	// A PSO is named by its registry row, not its live name: a rename is
	// drift, and writing desired.json again must not hide it.
	regName := map[ad.GUID]string{}
	// Registry PSOs that no longer exist stand in, in order, for the roles
	// plan would create again (tolerant only).
	var dead []state.Object
	for _, o := range df.objs {
		if o.Kind != KindPSO {
			continue
		}
		regName[o.GUID] = o.Name
		if tolerant {
			if _, err := d.ResolveGUID(ctx, o.GUID); errors.Is(err, ad.ErrNotFound) {
				dead = append(dead, o)
			}
		}
	}
	for i, p := range roles {
		t := m.psoTargets[i]
		var g ad.GUID
		name := t.Name
		if tolerant && pending(t.DN) {
			if len(dead) == 0 {
				cerrs = append(cerrs, drift.CheckError{Row: "pso " + t.Name + " exists",
					Detail: "it does not exist and apply.db records no PSO for it"})
				continue
			}
			g, name, dead = dead[0].GUID, dead[0].Name, dead[1:]
		} else {
			var err error
			if g, err = guidOf(t.DN); err != nil {
				if err := fail("pso "+t.Name+" exists", err); err != nil {
					return drift.Desired{}, nil, err
				}
				continue
			}
			if n, ok := regName[g]; ok {
				name = n
			}
		}
		w := drift.PSOWant{Role: []string{"baseline", "rotate"}[i], GUID: g, Name: name, Settings: t.Want, Fields: append([]string(nil), drift.PSOFields...), Staged: t.Staged}
		if gg, ok := groupGUID(p.Group); ok {
			w.AppliesTo = []drift.GroupRef{{GUID: gg, Name: p.Group}}
		} else if err := fail("pso "+name+" applies_to", fmt.Errorf("plan: desired state: group %s does not exist yet", p.Group)); err != nil {
			return drift.Desired{}, nil, err
		}
		out.PSOs = append(out.PSOs, w)
	}

	for _, name := range m.Groups {
		g, ok := groupGUID(name)
		if !ok {
			if err := fail("group "+name+" exists", fmt.Errorf("plan: desired state: group %s does not exist yet", name)); err != nil {
				return drift.Desired{}, nil, err
			}
			continue
		}
		// Always a global security group (PSOs apply to no other kind),
		// never the live value: a changed type stays drift after apply.
		out.Groups = append(out.Groups, drift.GroupWant{GUID: g, Name: name, GroupType: ad.GroupTypeGlobalSecurity})
	}

	// Targets: every object WantedACEs grants on, with all its ACEs; then
	// every revoke target without a wanted ACE, so an adhibp ACE left there
	// is reported. An object plan would create again, or a trustee that no
	// longer exists, is left out (tolerant): its exists finding says it.
	idx := map[ad.GUID]int{}
	for _, a := range WantedACEs(m) {
		sid := df.sids[strings.ToLower(a.Trustee)]
		if tolerant && (pending(a.TargetDN) || sid == "") {
			continue
		}
		g, err := guidOf(a.TargetDN)
		if err != nil {
			if err := fail("ace "+a.TargetName+" security_descriptor", err); err != nil {
				return drift.Desired{}, nil, err
			}
			continue
		}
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
				if err := fail("ace "+t.Name+" security_descriptor", err); err != nil {
					return drift.Desired{}, nil, err
				}
				continue
			}
		}
		if _, ok := idx[g]; ok {
			continue
		}
		idx[g] = len(out.Targets)
		out.Targets = append(out.Targets, drift.TargetWant{GUID: g, Name: t.Name})
	}

	for _, id := range m.identities() {
		info, err := d.FindGMSA(ctx, id.SAM)
		if tolerant && errors.Is(err, ad.ErrNotFound) {
			if o := regRow(KindGMSA, id.SAM); o != nil {
				// Wanted by its registry objectGUID: the compare reports it
				// missing.
				out.GMSAs = append(out.GMSAs, drift.GMSAWant{GUID: o.GUID, SAM: id.SAM})
				continue
			}
		}
		if err != nil {
			if err := fail("gmsa "+id.SAM+" state", fmt.Errorf("plan: desired state: gMSA %s: %w", id.SAM, err)); err != nil {
				return drift.Desired{}, nil, err
			}
			continue
		}
		w := drift.GMSAWant{GUID: info.GUID, SAM: id.SAM}
		ok := true
		for _, r := range id.Retrievers {
			s, err := df.sid(r)
			if err != nil {
				if err := fail("gmsa "+id.SAM+" retrievers", fmt.Errorf("plan: desired state: password retriever %s of %s: %w", r, id.SAM, err)); err != nil {
					return drift.Desired{}, nil, err
				}
				ok = false
				break
			}
			w.Retrievers = append(w.Retrievers, s)
		}
		if ok {
			out.GMSAs = append(out.GMSAs, w)
		}
	}

	resolve := func(t string) (string, error) {
		s, ok := substituteSIDs(t, syncSID, auditSID, psoSID)
		if !ok {
			return "", fmt.Errorf("plan: desired state: cannot resolve %s", t)
		}
		return drift.NormalizeSDDL(s)
	}
	for _, s := range m.Services {
		w := drift.ServiceWant{Name: s.Name, Account: s.Account, StartType: string(s.StartType), Command: s.Command}
		if s.SDDL != "" {
			if w.SDDL, err = resolve(s.SDDL); err != nil {
				if err := fail("service "+s.Name+" sddl", fmt.Errorf("plan: desired state: service %s: %w", s.Name, err)); err != nil {
					return drift.Desired{}, nil, err
				}
				continue
			}
		}
		out.Services = append(out.Services, w)
	}
	for _, p := range m.Paths {
		s, err := resolve(p.SDDL)
		if err != nil {
			if err := fail("path "+p.Path+" acl", fmt.Errorf("plan: desired state: %s: %w", p.Path, err)); err != nil {
				return drift.Desired{}, nil, err
			}
			continue
		}
		out.Paths = append(out.Paths, drift.PathWant{Path: p.Path, SDDL: s, Hourly: drift.HourlyReadable(p.SDDL)})
	}
	// logonRights grants "log on as a service" to every gMSA.
	for _, sid := range []string{syncSID, auditSID, psoSID} {
		if sid != "" {
			out.LogonRights = append(out.LogonRights, sid)
		}
	}
	return out, cerrs, nil
}

// WriteDesired writes d as path (state\desired.json) with its ACL resolved
// for d's sync gMSA, atomically, and records the file in the registry as
// apply's own, so plan does not propose adopting it.
func WriteDesired(host Host, reg Registry, path string, d drift.Desired) error {
	if d.SyncSID == "" {
		return errors.New("no sync gMSA SID")
	}
	sddl, ok := substituteSIDs(desiredSDDL, d.SyncSID, d.AuditSID, d.PSOSID)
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

// StagedFileSDDLs resolves the ACLs of staged.json and due.json
// (PSOStagedSDDL, PSODueSDDL) for cfg's sync and PSO gMSAs, for the CLI,
// which rewrites both with WriteFileAtomic.
func StagedFileSDDLs(ctx context.Context, cfg *config.Config, d ad.Admin) (staged, due string, err error) {
	ids := cfg.Domain().Identities
	sid := func(role, gmsa string) (string, error) {
		name := strings.TrimSuffix(gmsa, "$")
		if name == "" {
			return "", fmt.Errorf("plan: identities.%s is not set", role)
		}
		s, err := d.SIDOf(ctx, name+"$")
		if err != nil {
			return "", fmt.Errorf("plan: %s gMSA %s: %w", role, name, err)
		}
		return s, nil
	}
	syncSID, err := sid("sync", ids.Sync.GMSA)
	if err != nil {
		return "", "", err
	}
	psoSID, err := sid("pso", ids.PSO.GMSA)
	if err != nil {
		return "", "", err
	}
	staged, _ = substituteSIDs(PSOStagedSDDL, syncSID, "", psoSID)
	due, _ = substituteSIDs(PSODueSDDL, syncSID, "", psoSID)
	return staged, due, nil
}
