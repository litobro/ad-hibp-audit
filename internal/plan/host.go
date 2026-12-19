package plan

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Host is the local machine side of apply: services, user rights, folders,
// ACLs and the Event Log source. The Windows implementation is in
// host_windows.go; FakeHost serves tests. SDDL strings passed in are fully
// resolved (SIDs, no {sync}/{audit} tokens).
type Host interface {
	// Root is the state directory, normally C:\ProgramData\adhibp.
	Root() string
	// BinaryPath is the adhibp.exe the services will run.
	BinaryPath() (string, error)
	// BinaryWarning returns a non-empty warning when the binary sits where
	// non-administrators could replace it.
	BinaryWarning() string
	// ComputerName is the NetBIOS name of this host.
	ComputerName() (string, error)
	// DomainNetBIOS is the NetBIOS name of the joined domain.
	DomainNetBIOS() (string, error)

	// NormalizeSDDL renders sddl the way PathInfo and Service report ACLs,
	// so the two can be compared as strings.
	NormalizeSDDL(sddl string) (string, error)
	// PathInfo describes path without following a reparse point.
	PathInfo(path string) (PathInfo, error)
	// EnsurePath creates the path with its security descriptor in the same
	// call, or, for an existing path, opens it without following reparse
	// points, re-checks it with checkExisting and sets owner and DACL on
	// that handle. Regenerate replaces a file's contents with new random
	// bytes (atomically, the new file created with the descriptor).
	EnsurePath(op PathOp, sddl string) error
	// WriteFileAtomic replaces the file at path with b: a temporary file is
	// created in the same folder with sddl applied at creation, written,
	// flushed and renamed over path. An existing path that is a reparse
	// point is refused, never followed.
	WriteFileAtomic(path, sddl string, b []byte) error
	// MoveAside renames path, and any SQLite side files next to it, to
	// path+suffix. A missing path is not an error.
	MoveAside(path, suffix string) error
	// InitDatabase creates and migrates a database that does not exist yet
	// (as the administrator running apply; it inherits its folder's ACL).
	// For an audit database, seedMode is the config's enforcement.mode,
	// written into the new ledger (design section 6.5: the config only
	// seeds the mode; the ledger is the authority from then on).
	InitDatabase(path string, kind DBKind, seedMode string) error

	// Service returns the current configuration of a service (SDDL is its
	// DACL, normalized).
	Service(name string) (ServiceSpec, bool, error)
	// EnsureService creates the service or updates it to match s.
	EnsureService(s ServiceSpec) error

	HasLogonRight(sid string) (bool, error)
	GrantLogonRight(sid string) error
	// LogonRightFromGPO reports whether a domain GPO defines "Log on as a
	// service" for this host (a GPO replaces local grants at refresh).
	LogonRightFromGPO() (bool, error)

	EventSource(name string) (bool, error)
	InstallEventSource(name string) error

	// EventChannel reports whether the dedicated log name (outputs.LogOperational
	// or outputs.LogAdmin) is registered: its source key exists and the log
	// key has a File value.
	EventChannel(name string) (bool, error)
	// InstallEventChannel registers the log and its source.
	InstallEventChannel(name string) error

	// OtherServices lists running auto-start services that are not part of
	// Windows or adhibp (the host is tier 0 and should run nothing else).
	OtherServices() ([]string, error)

	// LocalAdministrators lists the members of the local Administrators group
	// as DOMAIN\\name.
	LocalAdministrators() ([]string, error)
}

// PathInfo describes an existing (or missing) path.
type PathInfo struct {
	Exists  bool
	Dir     bool
	Reparse bool   // a symlink, junction or other reparse point
	Owner   string // owner SID
	SDDL    string // owner and explicit DACL, normalized
	// NullDACL: the DACL is NULL or absent (everyone has full access).
	NullDACL bool
	// Writers lists principals other than SYSTEM, Administrators and
	// TrustedInstaller that can change or replace the path, from every
	// effective entry, inherited ones included (untrustedWriters).
	Writers []string
	// ID identifies the file (volume serial and file index on Windows).
	ID string
}

// PathOp is one path change.
type PathOp struct {
	Spec       PathSpec
	Regenerate bool // write new random contents (names.key)
	ForceAdopt bool // the path may have an untrusted owner (--force-adopt)
}

// Init says what EnsurePath creates for a missing path.
type Init string

const (
	InitDir      Init = "dir"      // a directory
	InitRandom32 Init = "random32" // a file of 32 bytes from crypto/rand
	InitNone     Init = "none"     // ACL only; a missing file is left missing
	InitText     Init = "text"     // a file holding PathSpec.Content
)

// PathSpec is one folder or file under the state directory.
type PathSpec struct {
	Path string `json:"path"`
	Init Init   `json:"init"`
	// SDDL is the template: {sync}, {audit} and {pso} stand for the gMSA
	// SIDs.
	SDDL string `json:"sddl"`
	// Content is what an InitText file is created with; an existing file
	// is never rewritten.
	Content string `json:"content,omitempty"`
	// Note says why the ACL is what it is (shown in the plan).
	Note string `json:"note,omitempty"`
	// Contents names service data files in this folder. When apply adopts
	// a folder it did not record, each is kept if it passes the trust
	// checks (owner trusted or the folder's gMSA), else moved aside only
	// with --reset-ledger.
	Contents []string `json:"contents,omitempty"`
	// DB is the database in this folder. apply creates it and records it in
	// apply.db; one it did not record is adopted if it passes the trust
	// checks, else moved aside with its side files only with --reset-ledger.
	DB     string `json:"db,omitempty"`
	DBKind DBKind `json:"db_kind,omitempty"`
}

// DBKind selects the schema InitDatabase creates.
type DBKind string

const (
	DBState DBKind = "state"
	DBAudit DBKind = "audit"
)

// ErrUntrustedPath means a managed path exists with an owner other than
// SYSTEM, Administrators or TrustedInstaller (without --force-adopt), or is
// a reparse point.
var ErrUntrustedPath = errors.New("plan: untrusted existing path")

// trustedOwners may own managed paths.
var trustedOwners = map[string]bool{
	"S-1-5-18":     true, // SYSTEM
	"S-1-5-32-544": true, // Administrators
	"S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464": true, // TrustedInstaller
}

func trustedOwner(sid string) bool { return trustedOwners[strings.ToUpper(sid)] }

// checkExisting is the rule both plan and the host apply to an existing
// path: never a reparse point; an untrusted owner only with force.
func checkExisting(path string, info PathInfo, force bool) error {
	if info.Reparse {
		return fmt.Errorf("%w: %s is a reparse point (symlink or junction); remove it", ErrUntrustedPath, path)
	}
	if !trustedOwner(info.Owner) && !force {
		return fmt.Errorf("%w: %s exists and is owned by %s, not SYSTEM, Administrators or TrustedInstaller; check it, then run plan and apply with --force-adopt",
			ErrUntrustedPath, path, info.Owner)
	}
	return nil
}

// ServiceSpec is the desired (or current) configuration of a service.
type ServiceSpec struct {
	Name        string `json:"name"`
	DisplayName string `json:"display_name"`
	Description string `json:"description"`
	// Command is the full command line, binary quoted.
	Command string `json:"command"`
	// Account is DOMAIN\sam$ of the gMSA.
	Account   string    `json:"account"`
	StartType StartType `json:"start_type"`
	// SDDL is the service DACL; empty leaves the default. In the plan it is
	// a template ({sync}); passed to the host it is resolved.
	SDDL        string          `json:"sddl,omitempty"`
	Recovery    []time.Duration `json:"recovery"` // restart delays, in order
	ResetPeriod time.Duration   `json:"reset_period"`
}

// StartType is a service start mode.
type StartType string

const (
	StartAutoDelayed StartType = "auto-delayed"
	StartDemand      StartType = "demand"
)

// initObservation is what InitDatabase sees of a new database file.
type initObservation struct {
	Exists bool
	ID     string // file identity
	Owner  string
	Sides  []PathInfo // existing -wal, -shm, -journal
}

// checkInit decides whether a database InitDatabase created can be kept.
// before is taken right after the CREATE_NEW create, after right after
// SQLite opened and migrated it. No side file may exist before SQLite opens
// the file (one would be replayed into it); afterwards the file must be the
// same one, with a trusted owner, and any side file must be SQLite's own
// (trusted owner, not a reparse point).
func checkInit(path string, before, after initObservation) error {
	if !before.Exists {
		return fmt.Errorf("%s vanished after it was created", path)
	}
	if len(before.Sides) > 0 {
		return fmt.Errorf("%w: a side file of %s exists; refusing to open it (plan again to move it aside)", ErrUntrustedPath, path)
	}
	if !after.Exists || after.ID != before.ID {
		return fmt.Errorf("%w: %s was replaced while SQLite opened it", ErrUntrustedPath, path)
	}
	if !trustedOwner(after.Owner) {
		return fmt.Errorf("%w: %s is owned by %s after creation", ErrUntrustedPath, path, after.Owner)
	}
	for _, s := range after.Sides {
		if s.Reparse || !trustedOwner(s.Owner) {
			return fmt.Errorf("%w: a side file of %s appeared with owner %s while it was created", ErrUntrustedPath, path, s.Owner)
		}
	}
	return nil
}
