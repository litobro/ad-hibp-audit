package plan

import (
	"fmt"
	"slices"
	"strings"
)

// Folder and file ACLs under the state directory (design section 5.2).
//
// Access masks used below:
//
//	FA        0x1f01ff  full control
//	0x1301bf            modify (read, write, execute, delete; no WRITE_DAC/WRITE_OWNER)
//	0x1200a9            read and traverse
//	FR        0x120089  read
//
// Each database has one owning identity and is opened by nobody else:
//
//   - admin\apply.db, apply's registry and the trust anchor for plan and
//     uninstall: SYSTEM and Administrators only;
//   - state\sync\state.db (with relay.cursor, smtp.secret): sync modifies;
//     the audit gMSA has no access;
//   - state\audit\audit.db: audit modifies. The sync gMSA can traverse the
//     folder but reads nothing in it except snapshot.json, which the audit
//     service writes with an explicit read entry for it; so the sync gMSA
//     cannot open audit.db at all, let alone hold it locked.
//
// names.key and the spool folders give Administrators metadata only
// (0x120080: READ_CONTROL, FILE_READ_ATTRIBUTES, SYNCHRONIZE, on the object
// itself, not inherited), so plan can inspect them without reading contents.
//
// Administrators keep full control of the service folders (the CLI writes
// audit.db; design 5.2). Writers get modify, not full control, so they
// cannot rewrite their folder's ACL or take ownership.
const (
	rootSDDL      = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;{sync})(A;;0x1200a9;;;{audit})(A;OIIO;FR;;;{sync})(A;OIIO;FR;;;{audit})"
	configSDDL    = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sync})(A;;FR;;;{audit})"
	traverseSDDL  = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;{sync})(A;;0x1200a9;;;{audit})"
	adminSDDL     = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"
	syncDirSDDL   = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{sync})"
	auditDirSDDL  = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{audit})(A;;0x100020;;;{sync})"
	namesKeySDDL  = "O:BAD:PAI(A;;0x120080;;;BA)(A;;FR;;;{sync})(A;;FR;;;{audit})"
	hashesSDDL    = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;0x1301bf;;;{sync})(A;OICI;0x1200a9;;;{audit})"
	auditOutSDDL  = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{audit})(A;OICI;0x1200a9;;;{sync})(A;OICI;0x1200a9;;;BA)"
	spoolSyncSDDL = "O:BAD:PAI(A;;0x120080;;;BA)(A;OICI;0x1301bf;;;{sync})"
	spoolAudSDDL  = "O:BAD:PAI(A;;0x120080;;;BA)(A;OICI;0x1301bf;;;{audit})"
	// Diagnostic logs: the owning service modifies, Administrators read
	// (which includes the metadata plan inspects), the other service has
	// no access.
	logsSyncSDDL  = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{sync})(A;OICI;0x1200a9;;;BA)"
	logsAuditSDDL = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{audit})(A;OICI;0x1200a9;;;BA)"
	// desired.json: apply (Administrators) writes, the sync gMSA reads it
	// for the hourly drift check.
	desiredSDDL = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sync})"
)

// With policies.staging the PSO gMSA ({pso}) reads adhibp.yaml and
// traverses the root, state and events, and these are added:
//
//   - state\pso: SYSTEM and Administrators full control; the PSO gMSA lists
//     it, the sync gMSA traverses it (it reads due.json alone);
//   - staged.json and pause.json: Administrators write, the PSO gMSA reads;
//   - due.json: Administrators write, the sync gMSA reads;
//   - results.jsonl: the PSO gMSA reads and appends (0x12019d: read plus
//     FILE_APPEND_DATA, FILE_WRITE_EA and FILE_WRITE_ATTRIBUTES, what an
//     O_APPEND open asks for; never FILE_WRITE_DATA), SYSTEM and
//     Administrators read;
//   - events\pso: the PSO gMSA writes, sync and Administrators read (as
//     events\audit);
//   - logs\pso: the PSO gMSA writes, Administrators read (as logs\audit).
//
// The PSO gMSA also traverses logs. It gets nothing else: no access to
// snapshot.json, state\sync or anything else a sync gMSA can write. apply creates the four files with
// valid empty contents, since the PSO gMSA cannot create files.
const (
	psoReadSDDL   = "(A;;FR;;;{pso})"
	psoTravSDDL   = "(A;;0x1200a9;;;{pso})"
	psoDirSDDL    = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;;0x1200a9;;;{pso})(A;;0x100020;;;{sync})"
	psoInputSDDL  = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{pso})"
	psoDueSDDL    = "O:BAD:PAI(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;{sync})"
	psoResultSDDL = "O:BAD:PAI(A;;FR;;;SY)(A;;FR;;;BA)(A;;0x12019d;;;{pso})"
	psoEventsSDDL = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{pso})(A;OICI;0x1200a9;;;{sync})(A;OICI;0x1200a9;;;BA)"
	psoLogsSDDL   = "O:BAD:PAI(A;OICI;FA;;;SY)(A;OICI;0x1301bf;;;{pso})(A;OICI;0x1200a9;;;BA)"
)

// Templates of the staged change files' ACLs, for the CLI, which rewrites
// them atomically ({pso} and {sync} stand for the gMSA SIDs).
const (
	PSOStagedSDDL = psoInputSDDL
	PSOPauseSDDL  = psoInputSDDL
	PSODueSDDL    = psoDueSDDL
)

// DesiredSDDL is the template of desired.json's ACL ({sync} stands for the
// sync gMSA's SID).
const DesiredSDDL = desiredSDDL

// layout returns the folders and files apply manages, parents first.
func layout(root string) []PathSpec {
	j := func(rel string) string { return root + `\` + rel }
	return []PathSpec{
		{Path: root, Init: InitDir, SDDL: rootSDDL, Note: "gMSAs traverse; new files readable by both"},
		{Path: j("admin"), Init: InitDir, SDDL: adminSDDL, Note: "apply.db: SYSTEM and Administrators only"},
		{Path: j("adhibp.yaml"), Init: InitNone, SDDL: configSDDL, Note: "Administrators write, both gMSAs read"},
		{Path: j("state"), Init: InitDir, SDDL: traverseSDDL, Note: "traverse only"},
		{Path: j(`state\sync`), Init: InitDir, SDDL: syncDirSDDL, Note: "state.db, relay.cursor, smtp.secret: sync only",
			Contents: []string{"relay.cursor", "smtp.secret", "drift.json"}, DB: "state.db", DBKind: DBState},
		{Path: j(`state\audit`), Init: InitDir, SDDL: auditDirSDDL, Note: "audit.db: audit only; sync may traverse (it reads snapshot.json alone)",
			DB: "audit.db", DBKind: DBAudit},
		{Path: DesiredPath(root), Init: InitNone, SDDL: desiredSDDL, Note: "drift: desired state, apply writes, sync reads"},
		{Path: j(`state\names.key`), Init: InitRandom32, SDDL: namesKeySDDL, Note: "32 random bytes; both gMSAs read, nobody else"},
		{Path: j("hashes"), Init: InitDir, SDDL: hashesSDDL, Note: "sync writes, audit reads"},
		{Path: j("reports"), Init: InitDir, SDDL: auditOutSDDL, Note: "audit writes; sync and Administrators read"},
		{Path: j("events"), Init: InitDir, SDDL: traverseSDDL, Note: "traverse"},
		{Path: j(`events\audit`), Init: InitDir, SDDL: auditOutSDDL, Note: "audit writes; sync and Administrators read"},
		{Path: j(`events\cli`), Init: InitDir, SDDL: adminSDDL, Note: "CLI admin events as JSON lines: SYSTEM and Administrators only"},
		{Path: j("spool"), Init: InitDir, SDDL: traverseSDDL, Note: "traverse"},
		{Path: j(`spool\sync`), Init: InitDir, SDDL: spoolSyncSDDL, Note: "sync only"},
		{Path: j(`spool\audit`), Init: InitDir, SDDL: spoolAudSDDL, Note: "audit only"},
		{Path: j(`spool\cli`), Init: InitDir, SDDL: adminSDDL, Note: "CLI admin events awaiting syslog: SYSTEM and Administrators only"},
		{Path: j("logs"), Init: InitDir, SDDL: traverseSDDL, Note: "traverse"},
		{Path: j(`logs\sync`), Init: InitDir, SDDL: logsSyncSDDL, Note: "sync diagnostic log and stop-hang dumps: sync writes, Administrators read"},
		{Path: j(`logs\audit`), Init: InitDir, SDDL: logsAuditSDDL, Note: "audit diagnostic log and stop-hang dumps: audit writes, Administrators read"},
	}
}

// withStaging returns the layout l of root with the PSO gMSA's entries
// (policies.staging): its read of adhibp.yaml, its traverse of the root,
// state, events and logs, state\pso with its files (after state\names.key),
// events\pso (after events\audit), logs\pso (after logs\audit), and the
// sync's relay-pso.cursor among the state\sync service data files.
func withStaging(root string, l []PathSpec) []PathSpec {
	j := func(rel string) string { return root + `\` + rel }
	var withPSO []PathSpec
	for _, p := range l {
		switch p.Path {
		case root, j("state"), j("events"), j("logs"):
			p.SDDL += psoTravSDDL
		case j(`state\sync`):
			p.Contents = append(slices.Clone(p.Contents), "relay-pso.cursor")
		case j("adhibp.yaml"):
			p.SDDL += psoReadSDDL
			p.Note = "Administrators write, the gMSAs read"
		}
		withPSO = append(withPSO, p)
		switch p.Path {
		case j(`state\names.key`):
			withPSO = append(withPSO,
				PathSpec{Path: j(`state\pso`), Init: InitDir, SDDL: psoDirSDDL, Note: "staged PSO changes: the PSO gMSA lists, the sync gMSA traverses"},
				PathSpec{Path: j(`state\pso\staged.json`), Init: InitText, Content: emptyStaged, SDDL: psoInputSDDL, Note: "staged changes: Administrators write, the PSO gMSA reads"},
				PathSpec{Path: j(`state\pso\due.json`), Init: InitText, Content: emptyDue, SDDL: psoDueSDDL, Note: "due times: Administrators write, the sync gMSA reads"},
				PathSpec{Path: j(`state\pso\pause.json`), Init: InitText, Content: emptyPause, SDDL: psoInputSDDL, Note: "pause: Administrators write, the PSO gMSA reads"},
				PathSpec{Path: j(`state\pso\results.jsonl`), Init: InitText, SDDL: psoResultSDDL, Note: "results: the PSO gMSA reads and appends, Administrators read"})
		case j(`events\audit`):
			withPSO = append(withPSO, PathSpec{Path: j(`events\pso`), Init: InitDir, SDDL: psoEventsSDDL, Note: "PSO service writes; sync and Administrators read"})
		case j(`logs\audit`):
			withPSO = append(withPSO, PathSpec{Path: j(`logs\pso`), Init: InitDir, SDDL: psoLogsSDDL, Note: "PSO service diagnostic log and stop-hang dumps: PSO writes, Administrators read"})
		}
	}
	return withPSO
}

// The contents apply gives a new staged.json, due.json and pause.json: no
// entries, no due times, not paused (the formats of package stage).
const (
	emptyStaged = `{"version":1,"entries":[]}` + "\n"
	emptyDue    = `{"version":1,"due":[]}` + "\n"
	emptyPause  = `{"until":"0001-01-01T00:00:00Z"}` + "\n"
)

// CheckAdminFolder reports whether path, a folder under the host root, is
// safe for an administrator to write into: it exists as a directory, is not
// a reparse point, has a trusted owner, a DACL, and no writer other than
// SYSTEM, Administrators or TrustedInstaller; and no folder between it and
// the root is a reparse point. The CLI checks events\cli with it before
// writing its JSON lines, so a planted link cannot redirect the write.
func CheckAdminFolder(h Host, path string) error {
	info, err := h.PathInfo(path)
	switch {
	case err != nil:
		return fmt.Errorf("%s: %w", path, err)
	case !info.Exists:
		return fmt.Errorf("%s does not exist (run apply)", path)
	case !info.Dir:
		return fmt.Errorf("%s is not a folder", path)
	case info.Reparse:
		return fmt.Errorf("%w: %s is a reparse point", ErrUntrustedPath, path)
	case !trustedOwner(info.Owner):
		return fmt.Errorf("%w: %s is owned by %s", ErrUntrustedPath, path, info.Owner)
	case info.NullDACL:
		return fmt.Errorf("%w: %s has no DACL", ErrUntrustedPath, path)
	case len(info.Writers) > 0:
		return fmt.Errorf("%w: %s is writable by %s", ErrUntrustedPath, path, strings.Join(info.Writers, ", "))
	}
	root := strings.TrimRight(h.Root(), `\`)
	for p := path; ; {
		i := strings.LastIndex(p, `\`)
		if i <= 0 || len(p) <= len(root) {
			break
		}
		p = p[:i]
		if len(p) < len(root) {
			break
		}
		pi, err := h.PathInfo(p)
		if err != nil {
			return fmt.Errorf("%s: %w", p, err)
		}
		if pi.Reparse {
			return fmt.Errorf("%w: %s is a reparse point", ErrUntrustedPath, p)
		}
	}
	return nil
}

// CLIEventsDir is the CLI's own JSON lines folder under root (as layout
// names it).
func CLIEventsDir(root string) string { return root + `\events\cli` }

// DesiredPath is state\desired.json under root, as layout names it. apply
// writes and registers desired.json at this path, so the name always
// matches the layout entry whatever separators root carries.
func DesiredPath(root string) string { return root + `\state\desired.json` }

// adminDir holds apply.db.
func adminDir(root string) string { return root + `\admin` }

// applyDBPath is apply's registry.
func applyDBPath(root string) string { return adminDir(root) + `\apply.db` }

// sideFiles are the SQLite files that can sit next to a database.
var sideFiles = []string{"-wal", "-shm", "-journal"}

// Audit service DACL: the Windows default minus user-defined control for
// interactive and service logons, plus start and query-status for the sync
// gMSA. No SACL is written.
const auditServiceSDDL = "D:(A;;CCLCSWRPWPDTLOCRRC;;;SY)(A;;CCDCLCSWRPWPDTLOCRSDRCWDWO;;;BA)(A;;CCLCSWLORC;;;IU)(A;;CCLCSWLORC;;;SU)(A;;LCRP;;;{sync})"

// ApplyDBPath is where the CLI opens apply.db for root: the path NewApplyRegistry
// requires.
func ApplyDBPath(root string) string { return applyDBPath(root) }
