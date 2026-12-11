package cli

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"

	"github.com/litobro/ad-hibp-audit/internal/ad"
	"github.com/litobro/ad-hibp-audit/internal/cli/wizard"
	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/plan"
	"github.com/litobro/ad-hibp-audit/internal/service"
	"github.com/litobro/ad-hibp-audit/internal/state"
	"github.com/litobro/ad-hibp-audit/internal/version"
)

// env holds everything a command touches outside its own arguments, so tests
// run a command against fakes and never reach a real directory or host.
type env struct {
	out, errOut io.Writer
	in          io.Reader

	now    func() time.Time
	caller func() string
	// emit delivers an event. When nil, send uses deliverEvent on the env
	// at hand (a copy of an env delivers through its own errOut and flags),
	// which writes to the Event Log and the configured syslog targets and
	// JSON lines folder, falling back to stderr; it never panics.
	emit func(events.Event)
	// flags is the running command's flag set; deliverEvent reads its
	// --root and --config.
	flags *flag.FlagSet

	pickDC func(ctx context.Context, realm, prefer string, fallbacks []string) (string, error)
	// replDC resolves dc.replicate (ad.ReplicationDC).
	replDC     func(ctx context.Context, realm, replicate, writeDC string) (string, error)
	openAdmin  func(ctx context.Context, server, realm string) (ad.Admin, error)
	newHost    func(root string) (plan.Host, error)
	checkLDAPS func(ctx context.Context, server string) error
	joined     func() (string, error)

	// readSecret reads a password without echo.
	readSecret func(prompt string) (string, error)
	// dialPipe connects to the sync service's status pipe.
	dialPipe func() (io.ReadWriteCloser, error)
	// startAudit and startSync start the services through the SCM.
	startAudit func(ctx context.Context) error
	startSync  func(ctx context.Context) error
	// restartSync restarts adhibp-sync only if it is running (stop, then
	// start), so it reads an applied config; a stopped service is left
	// stopped and restarted is false. apply never restarts the audit service.
	restartSync func(ctx context.Context) (restarted bool, err error)
	// sleep waits between pipe retries.
	sleep    func(time.Duration)
	startErr error // set when startAudit failed (so run withdraws its override)
	// isTTY reports whether stdin is a terminal.
	isTTY func() bool
	// isAdmin reports whether this process runs as an elevated member of
	// BUILTIN\Administrators (always false off Windows).
	isAdmin func() bool
	// wizard asks the questions of `init` interactively, filling o.
	wizard func(o *initOptions, in io.Reader, out io.Writer) error
	// modWizard asks the questions of `init --modify`; validate checks one
	// answer (the real wizard shows its error and asks again).
	modWizard func(fields []wizard.Field, validate func(key, value string) error, in io.Reader, out io.Writer) ([]wizard.Field, error)

	// via says where the command was issued from: "cli" (the default,
	// also used when empty) or "ui". It is recorded with admin actions.
	via string

	// svc drives the adhibp services through the SCM (upgrade).
	svc svcManager
	// runExe runs another adhibp build (upgrade runs `<exe> version` and
	// `<exe> plan`).
	runExe func(ctx context.Context, path string, args ...string) (stdout, stderr string, err error)
	// renameFile moves the installed exe aside and back (os.Rename).
	renameFile func(old, new string) error
	// copyFile copies a file to a path that must not exist (copyFileSync).
	copyFile func(src, dst string) error
	// keepSecurity copies the DACL of one file (including whether it is
	// protected from inheritance) onto another (upgrade restores).
	keepSecurity func(from, to string) error
	// readDesired reads state\desired.json (drift.Read when nil).
	readDesired func(path string) (drift.Desired, error)
	// program runs the dashboard (a full-screen Bubble Tea program on
	// e.out when nil).
	program func(m tea.Model) error
}

// defaultEnv wires the production implementations.
func defaultEnv(out, errOut io.Writer) *env {
	e := &env{
		out: out, errOut: errOut, in: os.Stdin,
		now:          time.Now,
		via:          "cli",
		caller:       currentCaller,
		pickDC:       ad.PickDC,
		replDC:       ad.ReplicationDC,
		openAdmin:    ad.OpenAdmin,
		newHost:      plan.NewHost,
		checkLDAPS:   checkLDAPS,
		joined:       domainJoined,
		readSecret:   readSecretNoEcho,
		dialPipe:     dialStatusPipe,
		startAudit:   startAuditService,
		isTTY:        stdinIsTTY,
		isAdmin:      processIsAdmin,
		wizard:       runWizard,
		modWizard:    runModWizard,
		startSync:    startSyncService,
		restartSync:  restartSyncService,
		sleep:        time.Sleep,
		svc:          newSvcManager(),
		runExe:       runExecutable,
		renameFile:   os.Rename,
		copyFile:     copyFileSync,
		keepSecurity: copySecurity,
		readDesired:  drift.Read,
	}
	return e
}

// admin calls isAdmin; an env without one is not an administrator.
func (e *env) admin() bool { return e.isAdmin != nil && e.isAdmin() }

// common holds the flags every command shares.
type common struct {
	root, config string
	reason       string
}

func (c *common) add(fs *flag.FlagSet, withReason bool) {
	fs.StringVar(&c.root, "root", service.DefaultRoot, "state directory")
	fs.StringVar(&c.config, "config", "", `config file (default: <root>\adhibp.yaml)`)
	if withReason {
		fs.StringVar(&c.reason, "m", "", "reason, recorded in the admin-action event (required)")
	}
}

func (c *common) paths() service.Paths { return service.Paths{Root: c.root} }

func (c *common) configPath() string {
	if c.config != "" {
		return c.config
	}
	return c.paths().Config()
}

// newFlags makes a flag set that reports problems to errOut.
func (e *env) newFlags(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(e.errOut)
	e.flags = fs
	return fs
}

// parse parses args, allowing flags before and after positional arguments
// (adhibp unflag alice -m reason). It returns the positional arguments.
func parse(fs *flag.FlagSet, args []string) ([]string, error) {
	var pos []string
	for {
		if err := fs.Parse(args); err != nil {
			return nil, err
		}
		rest := fs.Args()
		if len(rest) == 0 {
			return pos, nil
		}
		pos = append(pos, rest[0])
		args = rest[1:]
	}
}

// errUsage marks an error the command reports with exit code 2.
type errUsage struct{ msg string }

func (u errUsage) Error() string { return u.msg }

func usagef(format string, a ...any) error { return errUsage{fmt.Sprintf(format, a...)} }

// finish prints err and returns the exit code: 2 for usage errors, 1 otherwise.
func (e *env) finish(cmd string, err error) int {
	if err == nil {
		return 0
	}
	fmt.Fprintf(e.errOut, "%s: %v\n", cmd, err)
	var u errUsage
	if errors.As(err, &u) {
		return 2
	}
	return 1
}

// needReason refuses a state-changing command without -m.
func needReason(reason string) (string, error) {
	r := strings.TrimSpace(reason)
	if r == "" {
		return "", usagef("-m <reason> is required: say why in a few words")
	}
	// The reason goes into event 1900. Refuse one the event model would
	// reject now, before anything changes.
	if _, err := events.New(events.EvAdminAction, map[string]string{"caller": "x", "action": "x", "reason": r}); err != nil {
		return "", usagef("the reason cannot be recorded: %v", err)
	}
	return r, nil
}

// adminAction emits event 1900 for a state-changing command: the caller's
// identity, a fixed action code (never an account name), the reason and any
// further key/value pairs: user (the target account, which name hiding
// hashes or drops), outcome (partial or failed) and detail (a code). A
// failure to build or deliver the event is reported on stderr and never
// aborts the command.
func (e *env) adminAction(action, reason string, kv ...string) {
	f := map[string]string{"caller": e.caller(), "action": action, "version": version.Version, "via": e.viaOrCLI()}
	if reason != "" {
		f["reason"] = reason
	}
	for i := 0; i+1 < len(kv); i += 2 {
		if kv[i+1] != "" {
			f[kv[i]] = kv[i+1]
		}
	}
	e.send(events.EvAdminAction, f)
	e.recordAdminAction(f)
}

// viaOrCLI is the origin recorded with an admin action.
func (e *env) viaOrCLI() string {
	if e.via == "" {
		return "cli"
	}
	return e.via
}

// send builds and emits an event, logging a plain error if it cannot.
func (e *env) send(id int, f map[string]string) {
	ev, err := events.New(id, f)
	if err != nil {
		fmt.Fprintf(e.errOut, "adhibp: could not record event %d: %v\n", id, err)
		return
	}
	if e.emit == nil {
		e.deliverEvent(ev)
		return
	}
	e.emit(ev)
}

// loadConfig reads the config once and returns it validated, with the exact
// bytes read and their SHA-256. apply records those bytes, never a re-read.
func (c *common) loadConfig() (cfg *config.Config, raw []byte, sha string, err error) {
	cfg, raw, sha, err = config.Read(c.configPath())
	if err != nil {
		return nil, nil, "", err
	}
	return cfg, raw, sha, nil
}

// connect picks a DC and opens the admin directory as the current identity.
func (e *env) connect(ctx context.Context, cfg *config.Config) (ad.Admin, error) {
	dom := cfg.Domain()
	server, err := e.pickDC(ctx, dom.Name, dom.DC.Prefer, dom.DC.Fallbacks)
	if err != nil {
		return nil, fmt.Errorf("pick DC: %w", err)
	}
	adm, err := e.openAdmin(ctx, server, dom.Name)
	if err != nil {
		return nil, fmt.Errorf("connect %s: %w", server, err)
	}
	return adm, nil
}

// registry opens the apply registry for host.
func registry(host plan.Host) (*plan.ApplyRegistry, error) {
	return plan.NewApplyRegistry(plan.ApplyDBPath(host.Root()), host)
}

// openLedger opens audit.db, which must already exist (apply creates it).
func (c *common) openLedger(readOnly bool) (*state.AuditDB, error) {
	p := c.paths().AuditDB()
	if _, err := os.Stat(p); err != nil {
		return nil, fmt.Errorf("audit.db not found at %s: has apply been run? (%w)", p, err)
	}
	return state.OpenAudit(p, readOnly)
}

// findUser looks a user up by sAMAccountName.
func findUser(ctx context.Context, adm ad.Admin, sam string) (ad.User, error) {
	us, err := adm.SearchUsers(ctx, adm.DomainDN(),
		"(&(objectCategory=person)(objectClass=user)(sAMAccountName="+escapeFilter(sam)+"))", false)
	if err != nil {
		return ad.User{}, fmt.Errorf("search %s: %w", sam, err)
	}
	for _, u := range us {
		if strings.EqualFold(u.SAM, sam) {
			return u, nil
		}
	}
	return ad.User{}, fmt.Errorf("user %s: %w", sam, ad.ErrNotFound)
}

// replicationDC says which DC the audit would replicate from now: the write
// DC (dc.prefer, dc.fallbacks) and the replication DC (dc.replicate). fellBack
// is the reason the configured choice could not be used, or nil.
func (e *env) replicationDC(ctx context.Context, cfg *config.Config) (repl, write string, fellBack, err error) {
	dom := cfg.Domain()
	write, err = e.pickDC(ctx, dom.Name, dom.DC.Prefer, dom.DC.Fallbacks)
	if err != nil {
		return "", "", nil, fmt.Errorf("pick DC: %w", err)
	}
	repl, fellBack = e.replDC(ctx, dom.Name, dom.DC.Replicate, write)
	if repl == "" {
		repl = write
	}
	return repl, write, fellBack, nil
}
