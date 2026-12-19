package plan

import (
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
)

// FakeHost is an in-memory Host for tests. Its EnsurePath applies the same
// checkExisting rule as the Windows host.
type FakeHost struct {
	mu         sync.Mutex
	RootDir    string
	Binary     string
	BinaryWarn string
	Computer   string
	NetBIOS    string
	Paths      map[string]FakePath // key: path as given
	Services   map[string]ServiceSpec
	Rights     map[string]bool // SID → has SeServiceLogonRight
	GPORight   bool
	Sources    map[string]bool
	Channels   map[string]bool
	Others     []string
	Admins     []string // members of the local Administrators group
	FailOn     map[string]error
	// InitRace, when set, runs inside InitDatabase between creating the
	// file and SQLite opening it (to simulate a gMSA racing apply).
	InitRace func(h *FakeHost, path string)
	// Seeds records the enforcement mode each audit database was created with.
	Seeds  map[string]string
	nextID int
	// Calls records state-changing calls in order.
	Calls []string
}

// FakePath is a path on the fake host. A zero Owner means Administrators.
type FakePath struct {
	Dir     bool
	Reparse bool
	Owner   string
	SDDL    string
	// Generation counts writes of random contents.
	Generation int
	NullDACL   bool
	Writers    []string
	ID         int
	// Data is the contents WriteFileAtomic wrote.
	Data []byte
}

var _ Host = (*FakeHost)(nil)

// NewFakeHost returns an empty host named PWAUDIT01 in domain CORP.
func NewFakeHost() *FakeHost {
	return &FakeHost{RootDir: `C:\ProgramData\adhibp`, Binary: `C:\Program Files\adhibp\adhibp.exe`,
		Computer: "PWAUDIT01", NetBIOS: "CORP", Paths: map[string]FakePath{}, Services: map[string]ServiceSpec{},
		Rights: map[string]bool{}, Sources: map[string]bool{}, Channels: map[string]bool{}, FailOn: map[string]error{}}
}

func (h *FakeHost) Root() string                   { return h.RootDir }
func (h *FakeHost) BinaryPath() (string, error)    { return h.Binary, nil }
func (h *FakeHost) BinaryWarning() string          { return h.BinaryWarn }
func (h *FakeHost) ComputerName() (string, error)  { return h.Computer, nil }
func (h *FakeHost) DomainNetBIOS() (string, error) { return h.NetBIOS, nil }

func (h *FakeHost) NormalizeSDDL(s string) (string, error) { return s, nil }

func (p FakePath) owner() string {
	if p.Owner == "" {
		return "S-1-5-32-544"
	}
	return p.Owner
}

func (h *FakeHost) PathInfo(path string) (PathInfo, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.Paths[path]
	if !ok {
		return PathInfo{}, nil
	}
	return PathInfo{Exists: true, Dir: p.Dir, Reparse: p.Reparse, Owner: p.owner(), SDDL: p.SDDL, NullDACL: p.NullDACL,
		Writers: slices.Clone(p.Writers), ID: strconv.Itoa(p.ID)}, nil
}

func (h *FakeHost) EnsurePath(op PathOp, sddl string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.FailOn["EnsurePath"]; err != nil {
		return err
	}
	if strings.Contains(sddl, "{") {
		return errors.New("fake host: unresolved SDDL token")
	}
	path := op.Spec.Path
	cur, ok := h.Paths[path]
	switch {
	case !ok && op.Spec.Init == InitNone:
		return nil
	case !ok:
		cur = FakePath{Dir: op.Spec.Init == InitDir}
		switch op.Spec.Init {
		case InitRandom32:
			cur.Generation = 1
		case InitText:
			cur.Data = []byte(op.Spec.Content)
		}
	default:
		if err := checkExisting(path, PathInfo{Exists: true, Reparse: cur.Reparse, Owner: cur.owner()}, op.ForceAdopt); err != nil {
			return err
		}
		if op.Regenerate {
			cur.Generation++
		}
	}
	cur.SDDL, cur.Owner = sddl, "S-1-5-32-544"
	h.Paths[path] = cur
	h.Calls = append(h.Calls, "path:"+path)
	return nil
}

func (h *FakeHost) MoveAside(path, suffix string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	for _, p := range []string{path, path + "-journal", path + "-wal", path + "-shm"} {
		if cur, ok := h.Paths[p]; ok {
			delete(h.Paths, p)
			h.Paths[p+suffix] = cur
			h.Calls = append(h.Calls, "move-aside:"+p)
		}
	}
	return nil
}

func (h *FakeHost) observe(path string) initObservation {
	p, ok := h.Paths[path]
	o := initObservation{Exists: ok, ID: strconv.Itoa(p.ID), Owner: p.owner()}
	for _, sfx := range sideFiles {
		if sp, ok := h.Paths[path+sfx]; ok {
			o.Sides = append(o.Sides, PathInfo{Exists: true, Reparse: sp.Reparse, Owner: sp.owner()})
		}
	}
	return o
}

// InitDatabase follows the Windows sequence: create with CREATE_NEW,
// observe, let SQLite open (InitRace runs here), observe again, and apply
// checkInit to both observations.
func (h *FakeHost) InitDatabase(path string, kind DBKind, seedMode string) error {
	h.mu.Lock()
	if _, ok := h.Paths[path]; ok {
		h.mu.Unlock()
		return errors.New("fake host: database exists")
	}
	h.nextID++
	// Created owned by Administrators, inheriting its folder's ACL.
	h.Paths[path] = FakePath{ID: h.nextID, SDDL: "O:S-1-5-32-544D:"}
	before := h.observe(path)
	race := h.InitRace
	h.mu.Unlock()
	if race != nil {
		race(h, path)
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := checkInit(path, before, h.observe(path)); err != nil {
		return err
	}
	h.Calls = append(h.Calls, "init-db:"+path)
	if kind == DBAudit {
		if h.Seeds == nil {
			h.Seeds = map[string]string{}
		}
		h.Seeds[path] = seedMode
	}
	return nil
}

func (h *FakeHost) Service(name string) (ServiceSpec, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	s, ok := h.Services[name]
	s.Recovery = slices.Clone(s.Recovery)
	return s, ok, nil
}

func (h *FakeHost) EnsureService(s ServiceSpec) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if strings.Contains(s.SDDL, "{") {
		return errors.New("fake host: unresolved SDDL token")
	}
	s.Recovery = slices.Clone(s.Recovery)
	h.Services[s.Name] = s
	h.Calls = append(h.Calls, "service:"+s.Name)
	return nil
}

func (h *FakeHost) HasLogonRight(sid string) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.Rights[sid], nil
}

func (h *FakeHost) GrantLogonRight(sid string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Rights[sid] = true
	h.Calls = append(h.Calls, "logon-right:"+sid)
	return nil
}

func (h *FakeHost) LogonRightFromGPO() (bool, error) { return h.GPORight, nil }

func (h *FakeHost) EventSource(name string) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.Sources[name], nil
}

func (h *FakeHost) InstallEventSource(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Sources[name] = true
	h.Calls = append(h.Calls, "eventsource:"+name)
	return nil
}

func (h *FakeHost) EventChannel(name string) (bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.Channels[name], nil
}

func (h *FakeHost) InstallEventChannel(name string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.Channels[name] = true
	h.Calls = append(h.Calls, "eventchannel:"+name)
	return nil
}

func (h *FakeHost) OtherServices() ([]string, error) { return slices.Clone(h.Others), nil }

// LocalAdministrators returns Admins.
func (h *FakeHost) LocalAdministrators() ([]string, error) {
	return append([]string(nil), h.Admins...), nil
}

// WriteFileAtomic stores b and sddl as the file at path, refusing an
// existing reparse point as the Windows host does.
func (h *FakeHost) WriteFileAtomic(path, sddl string, b []byte) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.FailOn["WriteFileAtomic"]; err != nil {
		return err
	}
	if strings.Contains(sddl, "{") {
		return errors.New("fake host: unresolved SDDL token")
	}
	if cur, ok := h.Paths[path]; ok {
		if cur.Reparse {
			return fmt.Errorf("%w: %s is a reparse point (symlink or junction); remove it", ErrUntrustedPath, path)
		}
		if cur.Dir {
			return fmt.Errorf("fake host: %s is a folder", path)
		}
	}
	h.nextID++
	h.Paths[path] = FakePath{SDDL: sddl, Owner: "S-1-5-32-544", ID: h.nextID, Data: slices.Clone(b)}
	h.Calls = append(h.Calls, "write:"+path)
	return nil
}
