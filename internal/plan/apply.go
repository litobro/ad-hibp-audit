package plan

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"slices"
	"strings"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
)

// Apply carries out a plan made without options. See ApplyWith.
func Apply(ctx context.Context, p *Plan, cfg *config.Config, cfgHash string, d ad.Admin, reg Registry, host Host) error {
	return ApplyWith(ctx, p, cfg, cfgHash, d, reg, host, Options{})
}

// ExecError wraps an error ApplyWith returned after it began executing
// changes: some may already have been made, whatever the cause (errors.Is
// still matches the wrapped sentinels). Errors before that point are not
// wrapped; nothing had changed.
type ExecError struct{ Err error }

func (e *ExecError) Error() string { return e.Err.Error() }
func (e *ExecError) Unwrap() error { return e.Err }

// ApplyWith carries out a plan. It refuses with ErrStalePlan when:
//   - the config hash differs;
//   - d is bound to another DC than the plan's, or opts differ from the plan's;
//   - with IncludeStaged, the fresh plan includes other staged entries;
//   - planning again from cfg against the live directory and host gives a
//     different fingerprint, different changes (operations included) or a
//     warning the plan did not show.
//
// The changes it runs come from that fresh plan, never from the file, so an
// edited plan file can only make apply refuse.
//
// Changes run in order and stop at the first failure. Every object is
// registered right after it is created or adopted (held in memory by
// ApplyRegistry until admin\ exists), so planning again after a
// failure lists only what is left.
func ApplyWith(ctx context.Context, p *Plan, cfg *config.Config, cfgHash string, d ad.Admin, reg Registry, host Host, opts Options) error {
	if p == nil || p.Format != planFormat {
		return errors.New("plan: unsupported plan format")
	}
	if p.CfgHash != cfgHash {
		return fmt.Errorf("%w (config hash %.12s…, plan made from %.12s…)", ErrStalePlan, cfgHash, p.CfgHash)
	}
	if !strings.EqualFold(d.Server(), p.DC) {
		return fmt.Errorf("%w (plan was made against %s, apply is bound to %s)", ErrStalePlan, p.DC, d.Server())
	}
	if p.ForceAdopt != opts.ForceAdopt {
		return fmt.Errorf("%w (the plan was made with force-adopt=%t, apply was given %t)", ErrStalePlan, p.ForceAdopt, opts.ForceAdopt)
	}
	if p.ResetLedger != opts.ResetLedger {
		return fmt.Errorf("%w (the plan was made with reset-ledger=%t, apply was given %t)", ErrStalePlan, p.ResetLedger, opts.ResetLedger)
	}
	if p.RevertGuards != opts.RevertGuards {
		return fmt.Errorf("%w (the plan was made with revert-guards=%t, apply was given %t)", ErrStalePlan, p.RevertGuards, opts.RevertGuards)
	}
	if p.IncludeStaged != opts.IncludeStaged {
		return fmt.Errorf("%w (the plan was made with include-staged=%t, apply was given %t)", ErrStalePlan, p.IncludeStaged, opts.IncludeStaged)
	}
	fresh, m, err := build(ctx, cfg, cfgHash, d, reg, host, opts)
	if err != nil {
		return err
	}
	if !slices.Equal(p.IncludedStaged, fresh.IncludedStaged) {
		return fmt.Errorf("%w (the staged changes it includes differ: %s, now %s)", ErrStalePlan,
			strings.Join(p.IncludedStaged, ", "), strings.Join(fresh.IncludedStaged, ", "))
	}
	if fresh.ADFingerprint != p.ADFingerprint {
		return fmt.Errorf("%w (directory fingerprint changed)", ErrStalePlan)
	}
	if i, ok := sameChanges(p.Changes, fresh.Changes); !ok {
		return fmt.Errorf("%w (change %d differs)", ErrStalePlan, i+1)
	}
	for _, w := range fresh.Warnings {
		if !slices.Contains(p.Warnings, w) {
			return fmt.Errorf("%w (new warning: %s)", ErrStalePlan, w)
		}
	}
	x := &executor{ctx: ctx, d: d, reg: reg, host: host, syncSAM: m.Identities[0].SAM, auditSAM: m.Identities[1].SAM, psoSAM: m.psoSAM(), now: time.Now}
	// A distrusted apply.db is moved aside unread: until then nothing may
	// open it, so every registration is held in memory.
	if h, ok := reg.(Holder); ok {
		for _, c := range fresh.Changes {
			if c.Op != nil && c.Op.Type == opMoveAside && c.Op.Name == applyDBPath(host.Root()) {
				h.Hold()
				x.holder = h
				break
			}
		}
	}
	for i, c := range fresh.Changes {
		if err := ctx.Err(); err != nil {
			return &ExecError{err}
		}
		if err := x.run(c); err != nil {
			return &ExecError{fmt.Errorf("plan: change %d (%s %s %s): %w", i+1, c.Action, c.Kind, c.Target, err)}
		}
	}
	if sr, ok := reg.(*ApplyRegistry); ok && len(sr.Pending()) > 0 {
		return &ExecError{fmt.Errorf("plan: %d registrations could not be written to %s", len(sr.Pending()), sr.Path)}
	}
	return nil
}

// sameChanges compares two change lists, operations included, and returns
// the index of the first difference.
func sameChanges(a, b []Change) (int, bool) {
	for i := 0; i < max(len(a), len(b)); i++ {
		if i >= len(a) || i >= len(b) {
			return i, false
		}
		x, _ := json.Marshal(a[i])
		y, _ := json.Marshal(b[i])
		if !bytes.Equal(x, y) {
			return i, false
		}
	}
	return 0, true
}

type executor struct {
	ctx               context.Context
	d                 ad.Admin
	reg               Registry
	host              Host
	syncSAM, auditSAM string
	psoSAM            string // "" unless policies.staging
	now               func() time.Time
	holder            Holder // released after apply.db is moved aside
}

func (x *executor) sids(sams []string) ([]string, error) {
	out := make([]string, 0, len(sams))
	for _, s := range sams {
		sid, err := x.d.SIDOf(x.ctx, s)
		if err != nil {
			return nil, fmt.Errorf("SID of %s: %w", s, err)
		}
		out = append(out, sid)
	}
	return out, nil
}

// sddl resolves {sync}, {audit} and {pso}; the gMSAs exist by the time a
// path or service change runs, because gMSA changes come first.
func (x *executor) sddl(t string) (string, error) {
	var syncSID, auditSID, psoSID string
	var err error
	if strings.Contains(t, "{sync}") {
		if syncSID, err = x.d.SIDOf(x.ctx, x.syncSAM); err != nil {
			return "", fmt.Errorf("SID of %s: %w", x.syncSAM, err)
		}
	}
	if strings.Contains(t, "{audit}") {
		if auditSID, err = x.d.SIDOf(x.ctx, x.auditSAM); err != nil {
			return "", fmt.Errorf("SID of %s: %w", x.auditSAM, err)
		}
	}
	if strings.Contains(t, "{pso}") {
		if x.psoSAM == "" {
			return "", errors.New("{pso} in an ACL template without policies.staging")
		}
		if psoSID, err = x.d.SIDOf(x.ctx, x.psoSAM); err != nil {
			return "", fmt.Errorf("SID of %s: %w", x.psoSAM, err)
		}
	}
	s, _ := substituteSIDs(t, syncSID, auditSID, psoSID)
	return s, nil
}

func (x *executor) register(kind, name string, g ad.GUID, adopted bool) error {
	if err := x.reg.Register(kind, name, g, adopted); err != nil {
		return fmt.Errorf("register %s %s (objectGUID %s): %w", kind, name, g, err)
	}
	return nil
}

func (x *executor) run(c Change) error {
	op := c.Op
	if op == nil {
		return errors.New("change has no operation")
	}
	ctx, d := x.ctx, x.d
	switch op.Type {
	case opKDS:
		return ErrKDSMissing

	case opGMSACreate:
		sam := op.Name + "$"
		var others []string
		self := false
		for _, r := range op.Retrievers {
			if strings.EqualFold(r, sam) {
				self = true
			} else {
				others = append(others, r)
			}
		}
		sids, err := x.sids(others)
		if err != nil {
			return err
		}
		g, err := d.CreateGMSA(ctx, ad.GMSASpec{Name: op.Name, ParentDN: op.ParentDN, DNSHostName: op.DNSHostName, Retrievers: sids})
		if err != nil {
			return err
		}
		if err := x.register(KindGMSA, sam, g, false); err != nil {
			return err
		}
		if self {
			// The gMSA's own SID exists only now.
			return x.setRetrievers(sam, op.Retrievers)
		}
		return nil

	case opGMSARetrievers:
		return x.setRetrievers(op.Name+"$", op.Retrievers)

	case opAdopt, opRegister:
		want, err := ad.ParseGUIDString(op.GUID)
		if err != nil {
			return err
		}
		got, err := d.GUIDOf(ctx, op.DN)
		if err != nil {
			return err
		}
		if got != want {
			return fmt.Errorf("%w (%s now has objectGUID %s)", ErrStalePlan, op.DN, got)
		}
		return x.register(op.Kind, op.Name, got, true)

	case opGroupCreate:
		g, err := d.CreateGroup(ctx, op.Name, op.ParentDN)
		if err != nil {
			return err
		}
		return x.register(KindGroup, op.Name, g, false)

	case opPSOCreate:
		g, err := d.CreatePSO(ctx, op.Name, *op.PSO, []string{op.GroupDN})
		if err != nil {
			return err
		}
		return x.register(KindPSO, op.Name, g, false)

	case opPSOUpdate:
		return d.UpdatePSO(ctx, op.DN, *op.PSO)

	case opPSOLink:
		return d.LinkPSO(ctx, op.DN, op.GroupDN)

	case opACE:
		a := op.ACE
		sid, err := d.SIDOf(ctx, a.Trustee)
		if err != nil {
			return fmt.Errorf("SID of %s: %w", a.Trustee, err)
		}
		sd, err := readDACL(ctx, d, a.TargetDN)
		if err != nil {
			return err
		}
		ace := a.ace(sid)
		present := hasExact(sd, ace)
		if !present {
			nsd, err := sd.WithAddedACE(ace)
			if err != nil {
				return err
			}
			if err := d.WriteDACL(ctx, a.TargetDN, nsd); err != nil {
				return err
			}
		}
		g, err := d.GUIDOf(ctx, a.TargetDN)
		if err != nil {
			return err
		}
		// An ACE that was already there is not ours: uninstall leaves it.
		return x.register(KindACE, a.registryName(), g, present)

	case opRevokeACE, opRemoveACE:
		if op.Entry == nil {
			return errors.New("change has no ACE")
		}
		sd, err := readDACL(ctx, d, op.DN)
		if err != nil {
			return err
		}
		nsd, n, err := sd.WithoutACE(*op.Entry)
		if err != nil {
			return err
		}
		if n == 0 {
			return fmt.Errorf("%w (%s no longer holds %s)", ErrStalePlan, op.DN, op.Entry.SDDL())
		}
		if err := d.WriteDACL(ctx, op.DN, nsd); err != nil {
			return err
		}
		if op.Type == opRevokeACE && op.Name != "" {
			u, ok := x.reg.(Unregisterer)
			if !ok {
				return fmt.Errorf("the ACE is removed, but the registry cannot forget %q", op.Name)
			}
			if err := u.Unregister(KindACE, op.Name); err != nil {
				return fmt.Errorf("forget %s %q: %w", KindACE, op.Name, err)
			}
		}
		return nil

	case opSetOwner:
		return d.SetOwner(ctx, op.DN, op.SID)

	case opForgetACE:
		u, ok := x.reg.(Unregisterer)
		if !ok {
			return fmt.Errorf("the registry cannot forget %q", op.Name)
		}
		return u.Unregister(KindACE, op.Name)

	case opGMSAEnable:
		return d.SetEnabled(ctx, op.DN, true)

	case opClearSPN:
		return d.ClearSPNs(ctx, op.DN)

	case opEventSource:
		if err := x.host.InstallEventSource(op.Name); err != nil {
			return err
		}
		return x.register(KindEventSource, op.Name, ad.GUID{}, false)

	case opEventChannel:
		if err := x.host.InstallEventChannel(op.Name); err != nil {
			return err
		}
		return x.register(KindEventChannel, op.Name, ad.GUID{}, false)

	case opPath:
		s, err := x.sddl(op.Path.SDDL)
		if err != nil {
			return err
		}
		if err := x.host.EnsurePath(PathOp{Spec: *op.Path, Regenerate: op.Regenerate, ForceAdopt: op.ForceAdopt}, s); err != nil {
			return err
		}
		// A regenerated file is apply's own from now on.
		return x.register(KindPath, op.Path.Path, ad.GUID{}, op.Adopt && !op.Regenerate)

	case opInitDB:
		if err := x.host.InitDatabase(op.Name, op.Path.DBKind, op.Mode); err != nil {
			return err
		}
		return x.register(KindPath, op.Name, ad.GUID{}, false)

	case opAdoptFile:
		// Planning again just before this re-ran the full trust check; the
		// file must still be there, no link, with a trusted owner.
		info, err := x.host.PathInfo(op.Name)
		if err != nil {
			return err
		}
		if !info.Exists || info.Reparse || !trustedOwner(info.Owner) {
			return fmt.Errorf("%w: %s changed since it was planned; run plan again", ErrUntrustedPath, op.Name)
		}
		return x.register(KindPath, op.Name, ad.GUID{}, true)

	case opMoveAside:
		if err := x.host.MoveAside(op.Name, ".preexisting-"+x.now().UTC().Format("20060102T150405Z")); err != nil {
			return err
		}
		if x.holder != nil && op.Name == applyDBPath(x.host.Root()) {
			h := x.holder
			x.holder = nil
			return h.Release()
		}
		return nil

	case opLogonRight:
		sid, err := d.SIDOf(ctx, op.Account)
		if err != nil {
			return fmt.Errorf("SID of %s: %w", op.Account, err)
		}
		if err := x.host.GrantLogonRight(sid); err != nil {
			return err
		}
		return x.register(KindLogonRight, op.Account, ad.GUID{}, false)

	case opService:
		s := *op.Service
		s.Recovery = slices.Clone(s.Recovery)
		if s.SDDL != "" {
			var err error
			if s.SDDL, err = x.sddl(s.SDDL); err != nil {
				return err
			}
		}
		if err := x.host.EnsureService(s); err != nil {
			return err
		}
		return x.register(KindService, s.Name, ad.GUID{}, false)
	}
	return fmt.Errorf("unknown operation %q", op.Type)
}

func (x *executor) setRetrievers(sam string, retrievers []string) error {
	info, err := x.d.FindGMSA(x.ctx, sam)
	if err != nil {
		return err
	}
	sids := make([]string, 0, len(retrievers))
	for _, r := range retrievers {
		if strings.EqualFold(r, sam) {
			sids = append(sids, info.SID)
			continue
		}
		s, err := x.d.SIDOf(x.ctx, r)
		if err != nil {
			return fmt.Errorf("SID of %s: %w", r, err)
		}
		sids = append(sids, s)
	}
	return x.d.SetGMSARetrievers(x.ctx, info.DN, sids)
}

// Uninstall lists, newest first, everything the registry says apply created
// or adopted, and what removing it means. Adopted objects and OUs are kept.
func Uninstall(reg Registry, host Host) ([]Change, error) {
	t, err := checkRegistry(host)
	if err != nil {
		return nil, err
	}
	if !t.trusted {
		return nil, fmt.Errorf("%w: %s (%s); refusing to list or remove anything from it", ErrUntrustedRegistry, applyDBPath(host.Root()), t.reason)
	}
	objs, err := reg.Registry()
	if err != nil {
		return nil, fmt.Errorf("plan: read registry: %w", err)
	}
	out := make([]Change, 0, len(objs))
	for i := len(objs) - 1; i >= 0; i-- {
		o := objs[i]
		c := Change{Kind: o.Kind, Target: o.Name, Action: "remove", NeedsDA: adKinds[o.Kind] && o.Kind != KindOU}
		switch {
		case o.Kind == KindOU || o.Adopted:
			c.Action, c.NeedsDA = "keep", false
			c.Detail = fmt.Sprintf("adopted (objectGUID %s): forget it, leave it in place", o.GUID)
			if o.Kind == KindPath {
				c.Detail = "existed before apply: leave it in place"
			}
		case o.Kind == KindGMSA || o.Kind == KindGroup || o.Kind == KindPSO:
			c.Action = "delete"
			c.Detail = fmt.Sprintf("objectGUID %s", o.GUID)
		case o.Kind == KindACE:
			c.Detail = fmt.Sprintf("remove the ACE from objectGUID %s", o.GUID)
		case o.Kind == KindService:
			c.Action, c.Detail = "delete", "stop and delete the service"
		case o.Kind == KindLogonRight:
			c.Action, c.Detail = "revoke", "Log on as a service"
		case o.Kind == KindEventSource:
			c.Detail = "unregister the Application log source"
		case o.Kind == KindEventChannel:
			c.Detail = "delete the log and its source from the registry; the .evtx file is released at the next reboot"
		case o.Kind == KindPath:
			c.Action, c.Detail = "delete", "with its contents"
		default:
			c.Detail = fmt.Sprintf("objectGUID %s", o.GUID)
		}
		out = append(out, c)
	}
	return out, nil
}

// WriteFile saves the plan as JSON.
func (p *Plan) WriteFile(path string) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(b, '\n'), 0o600)
}

// ReadFile loads a plan saved by WriteFile.
func ReadFile(path string) (*Plan, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p Plan
	if err := dec.Decode(&p); err != nil {
		return nil, fmt.Errorf("plan: read %s: %w", path, err)
	}
	if p.Format != planFormat {
		return nil, fmt.Errorf("plan: %s has format %d, this build reads %d", path, p.Format, planFormat)
	}
	return &p, nil
}

// ResetsLedger lists the existing service data files (audit.db, state.db,
// relay.cursor, smtp.secret) the plan moves aside under --reset-ledger.
func (p *Plan) ResetsLedger() []string {
	var out []string
	for _, c := range p.Changes {
		if c.Op != nil && c.Op.Type == opMoveAside && c.Op.Ledger {
			out = append(out, c.Op.Name)
		}
	}
	return out
}

// Render writes the plan for people: a banner if it discards the audit
// ledger, numbered changes, Domain Admin marks, the staged PSO settings,
// then warnings.
func (p *Plan) Render(w io.Writer) error {
	var b strings.Builder
	for _, f := range p.ResetsLedger() {
		if strings.HasSuffix(f, `\audit.db`) {
			fmt.Fprintf(&b, "!!! --reset-ledger: this plan moves %s aside and starts a new ledger:\n!!! %s.\n\n", f, AuditResetWarning)
		}
	}
	if len(p.Changes) == 0 {
		b.WriteString("No changes.\n")
	} else {
		fmt.Fprintf(&b, "Changes (%d; [DA] needs Domain Admin):\n", len(p.Changes))
	}
	writeChanges(&b, p.Changes)
	if len(p.Staged) > 0 {
		b.WriteString("\n")
		for _, l := range p.Staged {
			fmt.Fprintf(&b, "%s\n", l)
		}
	}
	if n := len(p.Warnings) + len(p.ExpiryWarnings); n > 0 {
		fmt.Fprintf(&b, "\nWarnings (%d):\n", n)
		for _, s := range append(slices.Clone(p.Warnings), p.ExpiryWarnings...) {
			fmt.Fprintf(&b, "  ! %s\n", s)
		}
	}
	_, err := io.WriteString(w, b.String())
	return err
}

// Summary is the plan's change lines, one per change ("<action> <kind>
// <target>"), as Render prints them; config history stores it.
func (p *Plan) Summary() string {
	var b strings.Builder
	for _, c := range p.Changes {
		b.WriteString(c.line())
		b.WriteByte('\n')
	}
	return b.String()
}

// line is a change as Render and Summary print it.
func (c Change) line() string { return c.Action + " " + c.Kind + " " + c.Target }

func writeChanges(b *strings.Builder, cs []Change) {
	for i, c := range cs {
		da := ""
		if c.NeedsDA {
			da = " [DA]"
		}
		fmt.Fprintf(b, "%3d. %s%s\n", i+1, c.line(), da)
		if c.Detail != "" {
			fmt.Fprintf(b, "       %s\n", c.Detail)
		}
	}
}

// RenderChanges writes a change list (for uninstall --plan).
func RenderChanges(w io.Writer, cs []Change) error {
	var b strings.Builder
	writeChanges(&b, cs)
	_, err := io.WriteString(w, b.String())
	return err
}
