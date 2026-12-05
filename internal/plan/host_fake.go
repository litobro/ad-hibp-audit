package plan

import (
	"errors"
	"slices"
	"strings"
	"sync"
)

// FakeHost is an in-memory Host for tests.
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
	Others     []string
	FailOn     map[string]error
	// Calls records state-changing calls in order.
	Calls []string
}

// FakePath is a path on the fake host.
type FakePath struct {
	Init Init
	SDDL string
}

var _ Host = (*FakeHost)(nil)

// NewFakeHost returns an empty host named PWAUDIT01 in domain CORP.
func NewFakeHost() *FakeHost {
	return &FakeHost{RootDir: `C:\ProgramData\adhibp`, Binary: `C:\Program Files\adhibp\adhibp.exe`,
		Computer: "PWAUDIT01", NetBIOS: "CORP", Paths: map[string]FakePath{}, Services: map[string]ServiceSpec{},
		Rights: map[string]bool{}, Sources: map[string]bool{}, FailOn: map[string]error{}}
}

func (h *FakeHost) Root() string                   { return h.RootDir }
func (h *FakeHost) BinaryPath() (string, error)    { return h.Binary, nil }
func (h *FakeHost) BinaryWarning() string          { return h.BinaryWarn }
func (h *FakeHost) ComputerName() (string, error)  { return h.Computer, nil }
func (h *FakeHost) DomainNetBIOS() (string, error) { return h.NetBIOS, nil }

func (h *FakeHost) NormalizeSDDL(s string) (string, error) { return s, nil }

func (h *FakeHost) PathSDDL(path string) (string, bool, error) {
	h.mu.Lock()
	defer h.mu.Unlock()
	p, ok := h.Paths[path]
	return p.SDDL, ok, nil
}

func (h *FakeHost) EnsurePath(p PathSpec, sddl string) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	if err := h.FailOn["EnsurePath"]; err != nil {
		return err
	}
	if strings.Contains(sddl, "{") {
		return errors.New("fake host: unresolved SDDL token")
	}
	cur, ok := h.Paths[p.Path]
	if !ok && p.Init == InitNone {
		return nil
	}
	if !ok {
		cur.Init = p.Init
	}
	cur.SDDL = sddl
	h.Paths[p.Path] = cur
	h.Calls = append(h.Calls, "path:"+p.Path)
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

func (h *FakeHost) OtherServices() ([]string, error) { return slices.Clone(h.Others), nil }
