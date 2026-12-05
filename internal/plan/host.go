package plan

import "time"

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

	// NormalizeSDDL renders sddl the way PathSDDL and Service report ACLs,
	// so the two can be compared as strings.
	NormalizeSDDL(sddl string) (string, error)
	// PathSDDL returns the owner and explicit DACL of path, normalized.
	PathSDDL(path string) (sddl string, exists bool, err error)
	// EnsurePath creates the path if needed (never overwriting a file's
	// contents) and sets its owner and DACL.
	EnsurePath(p PathSpec, sddl string) error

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

	// OtherServices lists running auto-start services that are not part of
	// Windows or adhibp (the host is tier 0 and should run nothing else).
	OtherServices() ([]string, error)
}

// Init says what EnsurePath writes into a missing file.
type Init string

const (
	InitDir      Init = "dir"      // a directory
	InitEmpty    Init = "empty"    // a zero-length file
	InitEmptyDB  Init = "empty-db" // emptyWALDatabase()
	InitRandom32 Init = "random32" // 32 bytes from crypto/rand
	InitNone     Init = "none"     // ACL only; a missing file is left missing
)

// PathSpec is one folder or file under the state directory.
type PathSpec struct {
	Path string `json:"path"`
	Init Init   `json:"init"`
	// SDDL is the template: {sync} and {audit} stand for the gMSA SIDs.
	SDDL string `json:"sddl"`
	// Note says why the ACL is what it is (shown in the plan).
	Note string `json:"note,omitempty"`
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
