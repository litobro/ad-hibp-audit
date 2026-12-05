package cli

import (
	"bytes"
	"context"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

const (
	testDomainDN = "DC=corp,DC=contoso,DC=com"
	staffOU      = "OU=Staff," + testDomainDN
)

// harness is a CLI environment made of fakes: nothing here reaches a real
// directory, host or service.
type harness struct {
	t        *testing.T
	e        *env
	out, err bytes.Buffer
	root     string
	adm      *ad.FakeAdmin
	host     *plan.FakeHost
	events   []events.Event
	now      time.Time
	started  int
	secret   string
	pipe     *service.Handler
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	h := &harness{t: t, root: t.TempDir(), now: time.Date(2026, 12, 4, 12, 0, 0, 0, time.UTC)}
	h.adm = ad.NewFakeAdmin(testDomainDN)
	h.adm.AddPrincipal("PWAUDIT01$")
	h.adm.AddOU(staffOU)
	h.adm.SetKDSKeys(ad.KDSKey{Created: h.now.Add(-30 * 24 * time.Hour), UseStart: h.now.Add(-30 * 24 * time.Hour)})
	h.host = plan.NewFakeHost()
	h.host.RootDir = h.root // keeps the registry file inside the test directory
	h.e = &env{
		out: &h.out, errOut: &h.err, in: strings.NewReader(""),
		now:    func() time.Time { return h.now },
		caller: func() string { return `CORP\tester` },
		emit:   func(ev events.Event) { h.events = append(h.events, ev) },
		pickDC: func(context.Context, string, string, []string) (string, error) { return "dc1.corp.contoso.com", nil },
		openAdmin: func(context.Context, string, string) (ad.Admin, error) {
			return h.adm, nil
		},
		newHost:    func(string) (plan.Host, error) { return h.host, nil },
		checkLDAPS: func(context.Context, string) error { return nil },
		joined:     func() (string, error) { return "corp.contoso.com", nil },
		readSecret: func(string) (string, error) { return "s3cret-pass", nil },
		startAudit: func(context.Context) error { h.started++; return nil },
		isTTY:      func() bool { return false },
		runJob:     func(context.Context, *env, *config.Config, string, string, jobOptions) error { return nil },
		dialPipe: func() (io.ReadWriteCloser, error) {
			if h.pipe == nil {
				return nil, os.ErrNotExist
			}
			c, s := net.Pipe()
			go func() {
				defer s.Close()
				_ = h.pipe.Serve(context.Background(), s, service.Caller{Name: `CORP\tester`, Admin: true})
			}()
			return c, nil
		},
	}
	return h
}

// run executes fn with fresh output buffers.
func (h *harness) reset() { h.out.Reset(); h.err.Reset(); h.events = nil }

func (h *harness) ids() []int {
	var ids []int
	for _, ev := range h.events {
		ids = append(ids, ev.ID)
	}
	return ids
}

func (h *harness) event(id int) *events.Event {
	for i := range h.events {
		if h.events[i].ID == id {
			return &h.events[i]
		}
	}
	return nil
}

func (h *harness) paths() service.Paths { return service.Paths{Root: h.root} }

// writeConfig writes a valid config for the harness domain, built by the same
// code `init` uses.
func (h *harness) writeConfig(mut func(*initOptions)) {
	h.t.Helper()
	o := defaultInitOptions()
	o.Domain, o.Timezone, o.Host = "corp.contoso.com", "UTC", "PWAUDIT01$"
	o.IncludeOUs = []string{staffOU}
	if mut != nil {
		mut(&o)
	}
	cfg, err := buildConfig(&o)
	if err != nil {
		h.t.Fatal(err)
	}
	b, err := marshalConfig(cfg)
	if err != nil {
		h.t.Fatal(err)
	}
	if err := writeNew(h.paths().Config(), b, true); err != nil {
		h.t.Fatal(err)
	}
}

// newLedger creates audit.db as apply would.
func (h *harness) newLedger() *state.AuditDB {
	h.t.Helper()
	p := h.paths().AuditDB()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		h.t.Fatal(err)
	}
	db, err := state.OpenAudit(p, false)
	if err != nil {
		h.t.Fatal(err)
	}
	return db
}

func (h *harness) addUser(sam string, n byte) ad.User {
	u := ad.User{GUID: ad.GUID{0xC0, n}, SAM: sam, DN: "CN=" + sam + "," + staffOU, Enabled: true}
	h.adm.AddUser(u)
	return u
}

func (h *harness) args(a ...string) []string { return append([]string{"--root", h.root}, a...) }

// sargs is args for commands that take a subcommand first.
func (h *harness) sargs(sub string, a ...string) []string {
	return append([]string{sub, "--root", h.root}, a...)
}

func TestExceptionRequiresFields(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	h.addUser("alice", 1)
	cases := map[string][]string{
		"--owner":   {"add", "alice", "--reason", "legacy app", "--expires", "30d"},
		"--reason":  {"add", "alice", "--owner", "ops", "--expires", "30d"},
		"--expires": {"add", "alice", "--owner", "ops", "--reason", "legacy app"},
	}
	for missing, a := range cases {
		h.reset()
		if code := runException(h.sargs(a[0], a[1:]...), h.e); code != 2 {
			t.Errorf("without %s: exit %d, want 2", missing, code)
		}
		if !strings.Contains(h.err.String(), missing) {
			t.Errorf("without %s: stderr %q does not name it", missing, h.err.String())
		}
		if len(h.events) != 0 {
			t.Errorf("without %s: events emitted %v", missing, h.ids())
		}
	}
	h.reset()
	if code := runException(h.sargs("add", "alice", "--owner", "ops", "--reason", "legacy app", "--expires", "90d"), h.e); code != 0 {
		t.Fatalf("valid exception: exit %d: %s", code, h.err.String())
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["caller"] != `CORP\tester` || ev.Fields["reason"] != "legacy app" {
		t.Fatalf("1900 = %+v", ev)
	}
	db, _ := state.OpenAudit(h.paths().AuditDB(), true)
	defer db.Close()
	xs, _ := db.Exceptions(h.now)
	if len(xs) != 1 || xs[0].Owner != "ops" {
		t.Fatalf("exceptions = %+v", xs)
	}
}

func TestExceptionRejectsOver365(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.newLedger().Close()
	h.addUser("alice", 1)
	for _, exp := range []string{"366d", "400d", "2028-01-01"} {
		h.reset()
		code := runException(h.sargs("add", "alice", "--owner", "ops", "--reason", "r", "--expires", exp), h.e)
		if code == 0 || !strings.Contains(h.err.String(), "365 days") {
			t.Errorf("--expires %s: exit %d, stderr %q", exp, code, h.err.String())
		}
		if len(h.events) != 0 {
			t.Errorf("--expires %s emitted %v", exp, h.ids())
		}
	}
	for _, exp := range []string{"365d", "2027-12-04", "2026-12-31"} {
		h.reset()
		if code := runException(h.sargs("add", "alice", "--owner", "ops", "--reason", "r", "--expires", exp), h.e); code != 0 {
			t.Errorf("--expires %s: exit %d: %s", exp, code, h.err.String())
		}
	}
	if _, err := parseExpiry("yesterday", h.now); err == nil {
		t.Error("garbage expiry accepted")
	}
	if _, err := parseExpiry("2026-12-03", h.now); err == nil {
		t.Error("past date accepted")
	}
}

func TestRunAuditOutsideWindowRequiresReason(t *testing.T) {
	h := newHarness(t) // 12:00 UTC; the window is 01:00-05:00
	h.writeConfig(nil)

	for name, a := range map[string][]string{
		"no flags":                 {"audit", "-m", "why"},
		"flag without a reason":    {"audit", "--outside-window"},
		"no reason, no flag":       {"audit"},
		"flag with a blank reason": {"audit", "--outside-window", "-m", "  "},
	} {
		h.reset()
		if code := runRun(h.args(a...), h.e); code != 2 {
			t.Errorf("%s: exit %d, want 2 (%s)", name, code, h.err.String())
		}
	}
	if h.started != 0 {
		t.Fatalf("service started %d times without authorisation", h.started)
	}
	h.reset()
	if code := runRun(h.sargs("audit", "--outside-window", "-m", "month-end recheck"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	ev := h.event(events.EvAdminAction)
	if h.started != 1 || ev == nil || !strings.Contains(ev.Fields["action"], "--outside-window") || ev.Fields["reason"] != "month-end recheck" {
		t.Fatalf("started=%d 1900=%+v", h.started, ev)
	}
	// Inside the window the flag is not needed.
	h.now = time.Date(2026, 12, 5, 2, 0, 0, 0, time.UTC)
	h.reset()
	if code := runRun(h.sargs("audit", "-m", "nightly catch-up"), h.e); code != 0 || h.started != 2 {
		t.Fatalf("in window: exit %d started %d: %s", code, h.started, h.err.String())
	}
}

func TestEnforceOnEmits1910And1900(t *testing.T) {
	h := newHarness(t)
	h.newLedger().Close()
	if code := runEnforce(h.sargs("on"), h.e); code != 2 || len(h.events) != 0 {
		t.Fatalf("without -m: exit %d events %v", code, h.ids())
	}
	if code := runEnforce(h.sargs("on", "-m", "cutover approved"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	e1910, e1900 := h.event(events.EvEnforceMode), h.event(events.EvAdminAction)
	if e1910 == nil || e1900 == nil {
		t.Fatalf("events = %v", h.ids())
	}
	if f := e1910.Fields; f["from"] != "report-only" || f["to"] != "enforced" || f["caller"] != `CORP\tester` {
		t.Fatalf("1910 fields = %v", f)
	}
	if f := e1900.Fields; f["caller"] != `CORP\tester` || f["reason"] != "cutover approved" || f["action"] != "enforce on" {
		t.Fatalf("1900 fields = %v", f)
	}
	db, _ := state.OpenAudit(h.paths().AuditDB(), true)
	defer db.Close()
	if m, _, _ := db.Mode(); m != state.ModeEnforced {
		t.Fatalf("mode = %s", m)
	}
	h.reset()
	if code := runEnforce(h.sargs("off", "-m", "rollback"), h.e); code != 0 {
		t.Fatal(h.err.String())
	}
	if f := h.event(events.EvEnforceMode).Fields; f["from"] != "enforced" || f["to"] != "report-only" {
		t.Fatalf("1910 fields = %v", f)
	}
}

func TestUnflagEmits1101(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	rotate := h.adm.AddGroupNamed("PSO-Rotate", testDomainDN)
	_ = rotate
	u := h.addUser("alice", 1)
	rotateDN := "CN=PSO-Rotate," + testDomainDN
	h.adm.AddMember(rotateDN, u.GUID)
	db := h.newLedger()
	if err := db.Flag(state.Flag{GUID: u.GUID, SAM: "alice", FlaggedAt: h.now.Add(-24 * time.Hour), OrigPwdLastSet: 132000000000000000,
		ExpiresAt: h.now.Add(13 * 24 * time.Hour), Status: state.StatusFlagged}); err != nil {
		t.Fatal(err)
	}
	db.Close()

	if code := runUnflag(h.args("alice"), h.e); code != 2 {
		t.Fatalf("without -m: exit %d", code)
	}
	h.reset()
	if code := runUnflag(h.args("alice", "-m", "false positive, ticket 123"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	ev := h.event(events.EvCleared)
	if ev == nil || ev.Account != "alice" || ev.Fields["pwdLastSet_original"] != "132000000000000000" || ev.Fields["reason"] != "admin_unflag" {
		t.Fatalf("1101 = %+v", ev)
	}
	if a := h.event(events.EvAdminAction); a == nil || a.Fields["reason"] != "false positive, ticket 123" {
		t.Fatalf("1900 = %+v", a)
	}
	members, _ := h.adm.DirectMembers(context.Background(), rotateDN)
	if len(members) != 0 {
		t.Fatalf("alice is still in the rotate group: %v", members)
	}
	db, _ = state.OpenAudit(h.paths().AuditDB(), true)
	defer db.Close()
	if fl, _ := db.FlagOf(u.GUID); fl == nil || fl.Status != state.StatusClosed || fl.CloseReason != "admin_unflag" {
		t.Fatalf("flag = %+v", fl)
	}
	// A second unflag finds nothing to do.
	h.reset()
	if code := runUnflag(h.args("alice", "-m", "again"), h.e); code == 0 || len(h.events) != 0 {
		t.Fatalf("second unflag: exit %d events %v", code, h.ids())
	}
}

func initArgs(h *harness, extra ...string) []string {
	return h.args(append([]string{"--domain", "corp.contoso.com", "--timezone", "America/Vancouver",
		"--include-ou", staffOU, "--host", "PWAUDIT01$", "-m", "initial setup"}, extra...)...)
}

func TestInitUnattendedWritesReportOnly(t *testing.T) {
	h := newHarness(t)
	h.addUser("alice", 1)
	if code := runInit(initArgs(h), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	cfg, err := config.Load(h.paths().Config())
	if err != nil {
		t.Fatalf("written config does not load: %v", err)
	}
	d := cfg.Domain()
	if d.Enforcement.Mode != "report-only" || cfg.Hashes.Mode != "full" || d.Audit.GraceDays != 14 {
		t.Fatalf("mode=%q hashes=%q grace=%d", d.Enforcement.Mode, cfg.Hashes.Mode, d.Audit.GraceDays)
	}
	if b := d.Policies.Baseline; b.MinLength != 15 || b.Complexity || b.MaxAge != 0 {
		t.Fatalf("NIST preset = %+v", b)
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["action"] != "init" {
		t.Fatalf("1900 = %+v", ev)
	}
	if !strings.Contains(h.out.String(), "1 of 1 enabled users are in scope") {
		t.Errorf("coverage line missing:\n%s", h.out.String())
	}
	// Never replace an existing config by accident.
	h.reset()
	if code := runInit(initArgs(h), h.e); code == 0 || !strings.Contains(h.err.String(), "already exists") {
		t.Fatalf("second init: exit %d %q", code, h.err.String())
	}
}

func TestInitRefusesWithoutReasonOrBadAnswers(t *testing.T) {
	h := newHarness(t)
	if code := runInit(h.args("--domain", "corp.contoso.com", "--timezone", "UTC", "--include-ou", staffOU), h.e); code != 2 {
		t.Fatalf("no -m: exit %d", code)
	}
	h.reset()
	if code := runInit(initArgs(h, "--baseline-group", "CN=PSO-Baseline,DC=corp"), h.e); code == 0 || !strings.Contains(h.err.String(), "sAMAccountName") {
		t.Fatalf("DN as group: exit %d %q", code, h.err.String())
	}
	h.reset()
	if code := runInit(initArgs(h, "--include-ou", "OU=Gone,"+testDomainDN), h.e); code == 0 || !strings.Contains(h.err.String(), "OU=Gone") {
		t.Fatalf("missing OU: exit %d %q", code, h.err.String())
	}
	if _, err := os.Stat(h.paths().Config()); err == nil {
		t.Fatal("a config was written despite the errors")
	}
}

func TestInitWarnsKDSYoung(t *testing.T) {
	h := newHarness(t)
	h.adm.SetKDSKeys(ad.KDSKey{Created: h.now.Add(-2 * time.Hour), UseStart: h.now.Add(8 * time.Hour)})
	if code := runInit(initArgs(h), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if out := h.out.String(); !strings.Contains(out, "WARN: the KDS root key is too new") || !strings.Contains(out, "10 hours") {
		t.Fatalf("no KDS warning:\n%s", out)
	}
	h2 := newHarness(t)
	h2.adm.SetKDSKeys()
	if code := runInit(initArgs(h2), h2.e); code != 0 || !strings.Contains(h2.out.String(), "no KDS root key") {
		t.Fatalf("missing key: exit %d\n%s", code, h2.out.String())
	}
}

func TestInitWarnsEntraConnect(t *testing.T) {
	for _, sam := range []string{"MSOL_a1b2c3d4e5f6", "Sync_DC01_1234abcd"} {
		h := newHarness(t)
		h.addUser(sam, 9)
		if code := runInit(initArgs(h), h.e); code != 0 {
			t.Fatalf("%s: exit %d: %s", sam, code, h.err.String())
		}
		out := h.out.String()
		if !strings.Contains(out, "WARN: Entra Connect appears to be installed (account "+sam+")") {
			t.Fatalf("%s: no warning:\n%s", sam, out)
		}
	}
	h := newHarness(t)
	h.addUser("alice", 1)
	runInit(initArgs(h), h.e)
	if strings.Contains(h.out.String(), "Entra Connect appears") {
		t.Fatalf("false Entra warning:\n%s", h.out.String())
	}
}

func TestInitWarnsLDAPSAndJoin(t *testing.T) {
	h := newHarness(t)
	h.e.checkLDAPS = func(context.Context, string) error { return os.ErrDeadlineExceeded }
	h.e.joined = func() (string, error) { return "", os.ErrNotExist }
	if code := runInit(initArgs(h), h.e); code != 0 {
		t.Fatalf("exit %d", code)
	}
	if out := h.out.String(); !strings.Contains(out, "WARN: domain join") || !strings.Contains(out, "WARN: ") {
		t.Fatalf("no warnings:\n%s", out)
	}
}

func TestInitWizardFillsTheSameOptions(t *testing.T) {
	h := newHarness(t)
	h.e.isTTY = func() bool { return true }
	h.e.wizard = func(o *initOptions, _ io.Reader, _ io.Writer) error {
		o.Domain, o.Timezone, o.Host, o.Reason = "corp.contoso.com", "UTC", "PWAUDIT01$", "wizard run"
		o.IncludeOUs = []string{staffOU}
		return nil
	}
	if code := runInit(h.args("--wizard"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if _, err := config.Load(h.paths().Config()); err != nil {
		t.Fatal(err)
	}
	// The wizard's fields round-trip through the options.
	o := defaultInitOptions()
	f := o.fields()
	for i := range f {
		if f[i].Key == "grace" {
			f[i].Value = "21"
		}
	}
	o.setFields(f)
	if o.GraceDays != 21 {
		t.Fatalf("grace = %d", o.GraceDays)
	}
}

func TestStatusViaPipeAndSnapshotFallback(t *testing.T) {
	h := newHarness(t)
	one := 1
	h.pipe = &service.Handler{
		Status: func(context.Context) service.Status {
			return service.Status{Version: "test", Now: h.now, Mode: "report-only", Flagged: &one}
		},
		User: func(_ context.Context, sam string) (service.UserStatus, error) {
			return service.UserStatus{User: sam, Flagged: true, Status: "flagged", FlaggedAt: h.now, Deadline: h.now.Add(14 * 24 * time.Hour)}, nil
		},
	}
	if code := runStatus(h.args(), h.e); code != 0 || !strings.Contains(h.out.String(), "flagged accounts: 1") {
		t.Fatalf("exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	h.reset()
	if code := runStatus(h.args("alice"), h.e); code != 0 || !strings.Contains(h.out.String(), "alice: flagged") {
		t.Fatalf("user: exit %d\n%s", code, h.out.String())
	}

	// Pipe down: fall back to the snapshot.
	h.pipe = nil
	db := h.newLedger()
	g := ad.GUID{0xC0, 1}
	db.Flag(state.Flag{GUID: g, SAM: "alice", FlaggedAt: h.now, OrigPwdLastSet: 1, ExpiresAt: h.now.Add(time.Hour), Status: state.StatusFlagged})
	snap, err := db.Snapshot(h.now, nil)
	if err != nil {
		t.Fatal(err)
	}
	db.Close()
	if err := state.WriteSnapshot(h.paths().Snapshot(), snap, nil); err != nil {
		t.Fatal(err)
	}
	h.reset()
	if code := runStatus(h.args("alice"), h.e); code != 0 || !strings.Contains(h.out.String(), "alice: flagged") {
		t.Fatalf("snapshot user: exit %d\n%s%s", code, h.out.String(), h.err.String())
	}
	h.reset()
	if code := runStatus(h.args("bob"), h.e); code != 0 || !strings.Contains(h.out.String(), "bob: not flagged") {
		t.Fatalf("snapshot other user: exit %d\n%s", code, h.out.String())
	}
	h.reset()
	if code := runStatus(h.args(), h.e); code != 0 || !strings.Contains(h.out.String(), "flagged accounts: 1") {
		t.Fatalf("snapshot status: exit %d\n%s", code, h.out.String())
	}
}

func TestSecretsSetSendsOverPipeNeverArgv(t *testing.T) {
	h := newHarness(t)
	var got service.Request
	h.pipe = &service.Handler{SetSecret: func(c service.Caller, name, value, reason string) error {
		got = service.Request{Name: name, Secret: value, Reason: reason}
		return nil
	}}
	if code := runSecrets([]string{"set", "smtp"}, h.e); code != 2 {
		t.Fatalf("without -m: exit %d", code)
	}
	if code := runSecrets([]string{"set", "smtp", "-m", "rotate relay password"}, h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if got.Name != "smtp" || got.Secret != "s3cret-pass" || got.Reason != "rotate relay password" {
		t.Fatalf("request = %+v", got)
	}
	if strings.Contains(h.out.String()+h.err.String(), "s3cret-pass") {
		t.Fatal("the password was printed")
	}
	if len(h.events) != 0 {
		t.Fatalf("the CLI emitted %v; the service emits 1900 for secret-set", h.ids())
	}
	// A rejected secret is an error.
	h.pipe = &service.Handler{}
	h.reset()
	if code := runSecrets([]string{"set", "smtp", "-m", "x"}, h.e); code == 0 {
		t.Fatal("rejection reported as success")
	}
}

func TestRunHashesAllowUnreadableNeedsReasonAndEmits1900(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	var gotJob string
	var gotOpts jobOptions
	h.e.runJob = func(_ context.Context, _ *env, _ *config.Config, _ string, job string, o jobOptions) error {
		gotJob, gotOpts = job, o
		return nil
	}
	if code := runRun(h.sargs("hashes", "--allow-unreadable-current"), h.e); code != 2 {
		t.Fatalf("exit %d", code)
	}
	if code := runRun(h.sargs("hashes", "--allow-unreadable-current", "-m", "store restored from backup"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	ev := h.event(events.EvAdminAction)
	if gotJob != "hashes" || !gotOpts.AllowUnreadableCurrent || ev == nil || !strings.Contains(ev.Fields["action"], "allow-unreadable-current") {
		t.Fatalf("job=%q opts=%+v 1900=%+v", gotJob, gotOpts, ev)
	}
}

func TestSyncReregisterOU(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	if err := os.MkdirAll(h.paths().SyncDir(), 0o755); err != nil {
		t.Fatal(err)
	}
	if code := runSync(h.sargs("reregister-ou", "OU=Other,"+testDomainDN, "-m", "x"), h.e); code == 0 {
		t.Fatal("an OU that is not in the config was registered")
	}
	h.reset()
	if code := runSync(h.sargs("reregister-ou", strings.ToLower(staffOU), "-m", "OU recreated after restore"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	db, err := state.OpenState(h.paths().StateDB())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	objs, _ := db.Registry()
	if len(objs) != 1 || objs[0].Name != staffOU {
		t.Fatalf("registry = %+v", objs)
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["reason"] != "OU recreated after restore" {
		t.Fatalf("1900 = %+v", ev)
	}
}

func TestPlanApplyUninstallWithFakes(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	h.adm.AddPrincipal("PWAUDIT01$")
	h.adm.AddOU("CN=Users," + testDomainDN)
	planFile := filepath.Join(t.TempDir(), "plan.json")
	if code := runPlan(h.args("-out", planFile), h.e); code != 0 {
		t.Fatalf("plan: exit %d: %s", code, h.err.String())
	}
	if !strings.Contains(h.out.String(), "plan saved") {
		t.Fatalf("plan output:\n%s", h.out.String())
	}
	if len(h.events) != 0 {
		t.Fatalf("plan emitted events %v", h.ids())
	}
	h.reset()
	if code := runApply(h.args(planFile), h.e); code != 2 {
		t.Fatalf("apply without -m: exit %d", code)
	}
	h.reset()
	ps1 := filepath.Join(t.TempDir(), "plan.ps1")
	if code := runApply(h.args(planFile, "--emit-ps1", ps1), h.e); code != 0 {
		t.Fatalf("emit-ps1: exit %d: %s", code, h.err.String())
	}
	if b, err := os.ReadFile(ps1); err != nil || len(b) == 0 {
		t.Fatalf("script: %v", err)
	}
	if len(h.events) != 0 {
		t.Fatalf("--emit-ps1 emitted %v", h.ids())
	}

	// A directory change after the plan was made: apply refuses and says why.
	h.reset()
	h.adm.AddGroupNamed("PSO-Baseline", testDomainDN)
	if code := runApply(h.args(planFile, "-m", "first install"), h.e); code == 0 {
		t.Fatal("a stale plan was applied")
	}
	if !strings.Contains(h.err.String(), "run plan again") || len(h.events) != 0 {
		t.Fatalf("stderr %q events %v", h.err.String(), h.ids())
	}

	// A fresh apply goes through and records the admin action.
	h.reset()
	if code := runApply(h.args("-m", "first install"), h.e); code != 0 {
		t.Fatalf("apply: exit %d: %s", code, h.err.String())
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["action"] != "apply" || ev.Fields["reason"] != "first install" {
		t.Fatalf("1900 = %+v", ev)
	}
	if _, err := h.adm.FindGMSA(context.Background(), "gmsa-hibp-sync$"); err != nil {
		t.Fatalf("apply did not create the gMSA: %v", err)
	}
}

func TestUninstallPlanOnly(t *testing.T) {
	h := newHarness(t)
	if code := runUninstall(h.args(), h.e); code != 2 {
		t.Fatalf("exit %d", code)
	}
	h.reset()
	if code := runUninstall(h.args("--plan"), h.e); code != 0 {
		t.Fatalf("exit %d: %s", code, h.err.String())
	}
	if len(h.events) != 0 {
		t.Fatal("uninstall --plan changes nothing and must not emit")
	}
}

func TestImportV1WiresResolversAndDedupes(t *testing.T) {
	h := newHarness(t)
	realmDN := testDomainDN
	for _, ou := range []string{"OU=Users and Groups," + realmDN} {
		h.adm.AddOU(ou)
	}
	for _, d := range []string{"Sales", "Finance", "Field Ops"} {
		h.adm.AddOU("OU=users,OU=" + d + ",OU=Users and Groups," + realmDN)
	}
	grp := h.adm.AddGroupNamed("hibp-users", realmDN)
	h.adm.AddGroupNamed("hibp-users-rotate", realmDN)
	_ = grp
	h.adm.AddPSO("PSO-Base-v1", ad.PSOSettings{Precedence: 25, MinLength: 17, History: 12, Complexity: true, MaxAge: 0,
		LockoutThreshold: 5, LockoutDuration: 30 * time.Minute, LockoutWindow: 30 * time.Minute}, "CN=hibp-users,"+realmDN)
	h.adm.AddPSO("PSO-Rot-v1", ad.PSOSettings{Precedence: 5, MinLength: 17, MaxAge: 14 * 24 * time.Hour}, "CN=hibp-users-rotate,"+realmDN)

	task := filepath.Join("..", "importv1", "testdata", "tasks.xml")
	if code := runImportV1(h.args("--host", "PWAUDIT01$", "-m", "migrating from v1", task), h.e); code != 0 {
		t.Fatalf("exit %d: %s\n%s", code, h.err.String(), h.out.String())
	}
	cfg, err := config.Load(h.paths().Config())
	if err != nil {
		t.Fatal(err)
	}
	b := cfg.Domain().Policies.Baseline
	if b.MinLength != 17 || b.History != 12 || !b.Complexity || b.Lockout.Threshold != 5 || b.Precedence != 25 {
		t.Fatalf("baseline was not read from the adopted PSO: %+v", b)
	}
	if cfg.Domain().Enforcement.Mode != "report-only" {
		t.Fatal("not report-only")
	}
	out := h.out.String()
	if !strings.Contains(out, "adopt group hibp-users") || !strings.Contains(out, "adopt pso PSO-Base-v1") {
		t.Fatalf("adoptions not listed:\n%s", out)
	}
	if !strings.Contains(out, "disable these v1 scheduled tasks") {
		t.Fatalf("tasks to disable not listed:\n%s", out)
	}
	if strings.Contains(out, "placeholders: set them from the adopted PSO") {
		t.Fatalf("placeholder note left after reading the PSO:\n%s", out)
	}
	// apply.db was not touched: the adoptions wait in a file for apply.
	if _, err := os.Stat(h.host.Root()); err == nil {
		t.Log("host root exists on the local disk")
	}
	if _, err := os.Stat(pendingPath(&common{root: h.root})); err != nil {
		t.Fatalf("pending adoptions missing: %v", err)
	}
	if ev := h.event(events.EvAdminAction); ev == nil || ev.Fields["action"] != "import-v1" {
		t.Fatalf("1900 = %+v", ev)
	}
	// Registering them dedupes by GUID and removes the file.
	reg := &memRegistry{}
	if err := registerPending(&common{root: h.root}, reg); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, o := range reg.objs {
		if seen[o.GUID.String()] || !o.Adopted {
			t.Fatalf("duplicate or non-adopted registration: %+v", reg.objs)
		}
		seen[o.GUID.String()] = true
	}
	if _, err := os.Stat(pendingPath(&common{root: h.root})); err == nil {
		t.Fatal("pending file not removed")
	}
}

type memRegistry struct{ objs []state.Object }

func (r *memRegistry) Registry() ([]state.Object, error) { return r.objs, nil }
func (r *memRegistry) Register(kind, name string, g ad.GUID, adopted bool) error {
	r.objs = append(r.objs, state.Object{Kind: kind, Name: name, GUID: g, Adopted: adopted})
	return nil
}

func TestTestCommandNeedsOutputConfigured(t *testing.T) {
	h := newHarness(t)
	h.writeConfig(nil)
	if code := runTest([]string{"email", "--root", h.root}, h.e); code == 0 || !strings.Contains(h.err.String(), "not configured") {
		t.Fatalf("exit %d %q", code, h.err.String())
	}
	if code := runTest([]string{"bogus"}, h.e); code != 2 {
		t.Fatalf("exit %d", code)
	}
}

func TestEventBuildFailureNeverCrashes(t *testing.T) {
	h := newHarness(t)
	// A reason that looks like hash material is refused by events.New: the
	// command logs a plain error and carries on.
	h.e.adminAction("x", strings.Repeat("a", 40))
	if len(h.events) != 0 || !strings.Contains(h.err.String(), "could not record event 1900") {
		t.Fatalf("events=%v stderr=%q", h.ids(), h.err.String())
	}
}

func TestDoctorLDAPS(t *testing.T) {
	var out, errOut bytes.Buffer
	ok := func(context.Context, string) error { return nil }
	bad := func(context.Context, string) error { return os.ErrPermission }
	pick := func(context.Context, string, string, []string) (string, error) { return "dc1.corp.contoso.com", nil }
	if code := runDoctorLDAPS([]string{"--realm", "corp.contoso.com"}, &out, &errOut, ok, pick); code != 0 || !strings.Contains(out.String(), "ldaps: ok") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
	out.Reset()
	if code := runDoctorLDAPS([]string{"--server", "dc1"}, &out, &errOut, bad, pick); code != 1 || !strings.Contains(out.String(), "FAILED") {
		t.Fatalf("exit %d: %s", code, out.String())
	}
}
