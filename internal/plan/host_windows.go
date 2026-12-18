//go:build windows

package plan

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf16"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"
	"golang.org/x/sys/windows/svc/eventlog"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/litobro/ad-hibp-audit/internal/drift"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
	"github.com/litobro/ad-hibp-audit/internal/state"
)

type winHost struct{ root string }

// NewHost returns the Windows host for the state directory root.
func NewHost(root string) (Host, error) { return &winHost{root: root}, nil }

func (h *winHost) Root() string { return h.root }

func (h *winHost) BinaryPath() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", err
	}
	if r, err := filepath.EvalSymlinks(exe); err == nil {
		exe = r
	}
	return filepath.Abs(exe)
}

func (h *winHost) BinaryWarning() string {
	exe, err := h.BinaryPath()
	if err != nil {
		return "could not locate adhibp.exe: " + err.Error()
	}
	var warn []string
	pf := os.Getenv("ProgramFiles")
	if pf == "" || !strings.HasPrefix(strings.ToLower(exe), strings.ToLower(pf)+`\`) {
		warn = append(warn, fmt.Sprintf("adhibp.exe runs from %s, outside %s", exe, pf))
	}
	for i, p := range []string{exe, filepath.Dir(exe)} {
		sd, err := windows.GetNamedSecurityInfo(p, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
		if err != nil {
			warn = append(warn, fmt.Sprintf("cannot read the ACL of %s: %v", p, err))
			continue
		}
		who, err := untrustedWriters(sdBytes(sd), i == 1)
		if err != nil {
			warn = append(warn, fmt.Sprintf("cannot parse the ACL of %s: %v", p, err))
		} else if len(who) > 0 {
			warn = append(warn, fmt.Sprintf("%s is writable by %s", p, strings.Join(who, ", ")))
		}
	}
	if len(warn) == 0 {
		return ""
	}
	return "the tier-0 services would run a binary that others may replace: " + strings.Join(warn, "; ") +
		` (copy adhibp.exe to C:\Program Files\adhibp\ and run apply from there)`
}

func (h *winHost) ComputerName() (string, error) { return windows.ComputerName() }

func (h *winHost) DomainNetBIOS() (string, error) {
	var name *uint16
	var status uint32
	if err := windows.NetGetJoinInformation(nil, &name, &status); err != nil {
		return "", err
	}
	defer windows.NetApiBufferFree((*byte)(unsafe.Pointer(name)))
	if status != windows.NetSetupDomainName {
		return "", errors.New("this computer is not joined to a domain")
	}
	return windows.UTF16PtrToString(name), nil
}

// sdBytes copies a self-relative security descriptor out of Windows memory.
func sdBytes(sd *windows.SECURITY_DESCRIPTOR) []byte {
	return bytes.Clone(unsafe.Slice((*byte)(unsafe.Pointer(sd)), sd.Length()))
}

// sddlOf renders normalized descriptor bytes as SDDL.
func sddlOf(b []byte) string {
	return (*windows.SECURITY_DESCRIPTOR)(unsafe.Pointer(&b[0])).String()
}

func (h *winHost) NormalizeSDDL(s string) (string, error) { return drift.NormalizeSDDL(s) }

// openNoFollow opens path without following a reparse point (a symlink or
// junction is opened itself). BACKUP_SEMANTICS allows directories.
func openNoFollow(path string, access uint32) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	return windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
}

// infoOf describes an open handle.
func infoOf(hd windows.Handle) (PathInfo, error) {
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(hd, &fi); err != nil {
		return PathInfo{}, err
	}
	info := PathInfo{Exists: true, Dir: fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0,
		Reparse: fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0,
		ID:      fmt.Sprintf("%08x-%08x%08x", fi.VolumeSerialNumber, fi.FileIndexHigh, fi.FileIndexLow)}
	sd, err := windows.GetSecurityInfo(hd, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return info, err
	}
	raw := sdBytes(sd)
	if o, _, err := sd.Owner(); err == nil && o != nil {
		info.Owner = o.String()
	}
	if info.NullDACL, err = isNullDACL(raw); err != nil {
		return info, err
	}
	// Every effective entry, inherited ones included.
	if info.Writers, err = untrustedWriters(raw, info.Dir); err != nil {
		return info, err
	}
	n, err := normalizeSD(raw, true)
	if err != nil {
		return info, err
	}
	info.SDDL = sddlOf(n)
	return info, nil
}

func notExist(err error) bool {
	return errors.Is(err, windows.ERROR_FILE_NOT_FOUND) || errors.Is(err, windows.ERROR_PATH_NOT_FOUND)
}

func (h *winHost) PathInfo(path string) (PathInfo, error) {
	hd, err := openNoFollow(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if notExist(err) {
		return PathInfo{}, nil
	}
	if err != nil {
		return PathInfo{}, err
	}
	defer windows.CloseHandle(hd)
	return infoOf(hd)
}

func securityAttributes(sd *windows.SECURITY_DESCRIPTOR) *windows.SecurityAttributes {
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	return sa
}

// createRandomFile creates path (it must not exist) with sd applied at
// creation and 32 random bytes as contents.
func createRandomFile(path string, sd *windows.SECURITY_DESCRIPTOR) error {
	b := make([]byte, 32)
	defer clear(b)
	if _, err := rand.Read(b); err != nil {
		return err
	}
	return createFileWith(path, sd, b)
}

// createFileWith creates path (it must not exist) with sd applied at
// creation and b as contents.
func createFileWith(path string, sd *windows.SECURITY_DESCRIPTOR, b []byte) error {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	hd, err := windows.CreateFile(p, windows.GENERIC_WRITE, 0, securityAttributes(sd), windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return err
	}
	var n uint32
	werr := windows.WriteFile(hd, b, &n, nil)
	if cerr := windows.CloseHandle(hd); werr == nil {
		werr = cerr
	}
	if werr == nil && n != uint32(len(b)) {
		werr = errors.New("short write")
	}
	return werr
}

func (h *winHost) EnsurePath(op PathOp, sddl string) error {
	path := op.Spec.Path
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("SDDL %q: %w", sddl, err)
	}
	hd, err := openNoFollow(path, windows.READ_CONTROL|windows.WRITE_DAC|windows.WRITE_OWNER|windows.FILE_READ_ATTRIBUTES)
	if notExist(err) {
		// Create with the descriptor in the same call: there is no moment
		// at which the path exists with an inherited ACL.
		switch op.Spec.Init {
		case InitNone:
			return nil
		case InitDir:
			p, err := windows.UTF16PtrFromString(path)
			if err != nil {
				return err
			}
			return windows.CreateDirectory(p, securityAttributes(sd))
		case InitRandom32:
			return createRandomFile(path, sd)
		case InitText:
			return createFileWith(path, sd, []byte(op.Spec.Content))
		}
		return fmt.Errorf("unknown init %q", op.Spec.Init)
	}
	if err != nil {
		return err
	}
	defer windows.CloseHandle(hd)
	info, err := infoOf(hd)
	if err != nil {
		return err
	}
	// Re-check on the handle: what plan saw may have been swapped since.
	if err := checkExisting(path, info, op.ForceAdopt); err != nil {
		return err
	}
	if op.Regenerate && !info.Dir {
		tmp := fmt.Sprintf("%s.new-%d", path, time.Now().UnixNano())
		if err := createRandomFile(tmp, sd); err != nil {
			return err
		}
		if err := windows.MoveFileEx(windows.StringToUTF16Ptr(tmp), windows.StringToUTF16Ptr(path), windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH); err != nil {
			_ = os.Remove(tmp)
			return fmt.Errorf("replace %s: %w", path, err)
		}
		return nil // the new file carries sd from its creation
	}
	owner, _, err := sd.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	ctl, _, err := sd.Control()
	if err != nil {
		return err
	}
	info2 := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if owner != nil {
		info2 |= windows.OWNER_SECURITY_INFORMATION
	}
	if ctl&windows.SE_DACL_PROTECTED != 0 {
		info2 |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info2 |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	return windows.SetSecurityInfo(hd, windows.SE_FILE_OBJECT, info2, owner, nil, dacl, nil)
}

// WriteFileAtomic writes b to a new temporary file beside path, created
// with CREATE_NEW and sddl in the same call, flushes it, and renames it
// over path. MoveFileEx keeps the moved file's own descriptor, so the
// result carries sddl's explicit protected DACL, never an inherited one.
// An existing path that is a reparse point or a folder is refused; the
// rename replaces a link rather than following it in any case.
func (h *winHost) WriteFileAtomic(path, sddl string, b []byte) error {
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return fmt.Errorf("SDDL %q: %w", sddl, err)
	}
	hd, err := openNoFollow(path, windows.FILE_READ_ATTRIBUTES)
	switch {
	case notExist(err):
	case err != nil:
		return err
	default:
		var fi windows.ByHandleFileInformation
		err := windows.GetFileInformationByHandle(hd, &fi)
		windows.CloseHandle(hd)
		if err != nil {
			return err
		}
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
			return fmt.Errorf("%w: %s is a reparse point (symlink or junction); remove it", ErrUntrustedPath, path)
		}
		if fi.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0 {
			return fmt.Errorf("%s is a folder", path)
		}
	}
	var rnd [8]byte
	if _, err := rand.Read(rnd[:]); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp-%x", path, rnd)
	tp, err := windows.UTF16PtrFromString(tmp)
	if err != nil {
		return err
	}
	th, err := windows.CreateFile(tp, windows.GENERIC_WRITE, 0, securityAttributes(sd), windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return fmt.Errorf("create %s: %w", tmp, err)
	}
	var werr error
	for rest := b; len(rest) > 0 && werr == nil; {
		var n uint32
		werr = windows.WriteFile(th, rest, &n, nil)
		if werr == nil && n == 0 {
			werr = errors.New("short write")
		}
		rest = rest[n:]
	}
	if werr == nil {
		werr = windows.FlushFileBuffers(th)
	}
	if cerr := windows.CloseHandle(th); werr == nil {
		werr = cerr
	}
	if werr != nil {
		_ = windows.DeleteFile(tp)
		return fmt.Errorf("write %s: %w", tmp, werr)
	}
	pp, err := windows.UTF16PtrFromString(path)
	if err != nil {
		_ = windows.DeleteFile(tp)
		return err
	}
	move := func() error {
		return windows.MoveFileEx(tp, pp, windows.MOVEFILE_REPLACE_EXISTING|windows.MOVEFILE_WRITE_THROUGH)
	}
	// A reader (the sync service reading desired.json) may hold path open
	// for a moment: retry the rename on a sharing violation or access denied.
	transient := func(err error) bool {
		return errors.Is(err, windows.ERROR_SHARING_VIOLATION) || errors.Is(err, windows.ERROR_ACCESS_DENIED)
	}
	if err := retryMove(move, transient, time.Sleep); err != nil {
		_ = windows.DeleteFile(tp)
		return fmt.Errorf("replace %s: %w", path, err)
	}
	return nil
}

// observeInit describes a database file and its side files for checkInit.
func (h *winHost) observeInit(path string) (initObservation, error) {
	info, err := h.PathInfo(path)
	if err != nil {
		return initObservation{}, err
	}
	o := initObservation{Exists: info.Exists, ID: info.ID, Owner: info.Owner}
	for _, sfx := range sideFiles {
		si, err := h.PathInfo(path + sfx)
		if err != nil {
			return o, err
		}
		if si.Exists {
			o.Sides = append(o.Sides, si)
		}
	}
	return o, nil
}

// InitDatabase creates a new database in a folder a gMSA can write. It
// creates the file with CREATE_NEW and keeps that handle open without
// FILE_SHARE_DELETE, so the file cannot be renamed or replaced, until
// SQLite has opened and migrated it. checkInit compares what it saw right
// after the create (no side file may exist yet) with what it sees after
// SQLite's open (the same file ID, a trusted owner, side files only of
// SQLite's own making); on a mismatch the database is closed and apply
// stops without recording it, so the next plan moves it aside.
func (h *winHost) InitDatabase(path string, kind DBKind, seedMode string) error {
	// Owner set explicitly at creation, not left to the token's default.
	guard, err := createGuarded(path, windows.GENERIC_WRITE|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(guard)
	before, err := h.observeInit(path)
	if err != nil {
		return err
	}
	if len(before.Sides) > 0 {
		return checkInit(path, before, before)
	}
	var closeDB func() error
	switch kind {
	case DBState:
		db, err := state.OpenState(path)
		if err != nil {
			return err
		}
		closeDB = db.Close
	case DBAudit:
		db, err := state.OpenAudit(path, false)
		if err != nil {
			return err
		}
		if err := seedAuditMode(db, seedMode); err != nil {
			db.Close()
			return err
		}
		closeDB = db.Close
	default:
		return fmt.Errorf("unknown database kind %q", kind)
	}
	after, err := h.observeInit(path)
	if cerr := closeDB(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return checkInit(path, before, after)
}

func (h *winHost) MoveAside(path, suffix string) error {
	for _, p := range []string{path, path + "-journal", path + "-wal", path + "-shm"} {
		if _, err := os.Lstat(p); errors.Is(err, fs.ErrNotExist) {
			continue
		} else if err != nil {
			return err
		}
		if err := windows.MoveFileEx(windows.StringToUTF16Ptr(p), windows.StringToUTF16Ptr(p+suffix), 0); err != nil {
			return fmt.Errorf("move %s aside: %w", p, err)
		}
	}
	return nil
}

func startTypeOf(c mgr.Config) StartType { return StartType(drift.StartTypeOf(c)) }

func (h *winHost) Service(name string) (ServiceSpec, bool, error) {
	m, err := mgr.Connect()
	if err != nil {
		return ServiceSpec{}, false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ServiceSpec{}, false, nil
	}
	if err != nil {
		return ServiceSpec{}, false, err
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		return ServiceSpec{}, true, err
	}
	out := ServiceSpec{Name: name, DisplayName: c.DisplayName, Description: c.Description, Command: c.BinaryPathName,
		Account: c.ServiceStartName, StartType: startTypeOf(c)}
	acts, err := s.RecoveryActions()
	if err != nil {
		return out, true, err
	}
	for _, a := range acts {
		if a.Type == mgr.ServiceRestart {
			out.Recovery = append(out.Recovery, a.Delay)
		}
	}
	reset, err := s.ResetPeriod()
	if err != nil {
		return out, true, err
	}
	out.ResetPeriod = time.Duration(reset) * time.Second
	sd, err := windows.GetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return out, true, err
	}
	n, err := normalizeSD(sdBytes(sd), false)
	if err != nil {
		return out, true, err
	}
	out.SDDL = sddlOf(n)
	return out, true, nil
}

// serviceAccountWait bounds the retry of a newly created gMSA that the
// service control manager does not accept yet.
const (
	serviceAccountWait  = 3 * time.Minute
	serviceAccountRetry = 10 * time.Second
)

func (h *winHost) EnsureService(spec ServiceSpec) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	start := uint32(mgr.StartManual)
	if spec.StartType == StartAutoDelayed {
		start = mgr.StartAutomatic
	}
	s, err := m.OpenService(spec.Name)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		name, _ := windows.UTF16PtrFromString(spec.Name)
		disp, _ := windows.UTF16PtrFromString(spec.DisplayName)
		cmd, _ := windows.UTF16PtrFromString(spec.Command)
		acct, _ := windows.UTF16PtrFromString(spec.Account)
		// A gMSA logs on with a NULL password.
		// A gMSA apply has just created can be refused as an invalid
		// service account (1057) for a short while after creation, until
		// the host can use it; retry that error alone, for a bounded time.
		var hs windows.Handle
		deadline := time.Now().Add(serviceAccountWait)
		for {
			hs, err = windows.CreateService(m.Handle, name, disp, windows.SERVICE_ALL_ACCESS, windows.SERVICE_WIN32_OWN_PROCESS,
				start, windows.SERVICE_ERROR_NORMAL, cmd, nil, nil, nil, acct, nil)
			if !errors.Is(err, windows.ERROR_INVALID_SERVICE_ACCOUNT) || time.Now().After(deadline) {
				break
			}
			time.Sleep(serviceAccountRetry)
		}
		if errors.Is(err, windows.ERROR_INVALID_SERVICE_ACCOUNT) {
			return fmt.Errorf("create service %s: %w (account %s; still refused after %s: check that this host may retrieve the gMSA password, then run apply again)", spec.Name, err, spec.Account, serviceAccountWait)
		}
		if err != nil {
			return fmt.Errorf("create service %s: %w", spec.Name, err)
		}
		s = &mgr.Service{Name: spec.Name, Handle: hs}
	} else if err != nil {
		return err
	}
	defer s.Close()
	c := mgr.Config{ServiceType: windows.SERVICE_WIN32_OWN_PROCESS, StartType: start, ErrorControl: mgr.ErrorNormal,
		BinaryPathName: spec.Command, ServiceStartName: spec.Account, DisplayName: spec.DisplayName, Description: spec.Description,
		DelayedAutoStart: spec.StartType == StartAutoDelayed}
	if err := s.UpdateConfig(c); err != nil {
		return fmt.Errorf("configure service %s: %w", spec.Name, err)
	}
	acts := make([]mgr.RecoveryAction, len(spec.Recovery))
	for i, d := range spec.Recovery {
		acts[i] = mgr.RecoveryAction{Type: mgr.ServiceRestart, Delay: d}
	}
	if err := s.SetRecoveryActions(acts, uint32(spec.ResetPeriod/time.Second)); err != nil {
		return fmt.Errorf("recovery actions of %s: %w", spec.Name, err)
	}
	if spec.SDDL == "" {
		return nil
	}
	sd, err := windows.SecurityDescriptorFromString(spec.SDDL)
	if err != nil {
		return fmt.Errorf("service SDDL %q: %w", spec.SDDL, err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(s.Handle, windows.SE_SERVICE, windows.DACL_SECURITY_INFORMATION, nil, nil, dacl, nil)
}

// LSA policy access (ntsecapi.h).
const (
	policyLookupNames    = 0x800
	policyCreateAccount  = 0x10
	statusObjectNotFound = 0xC0000034
	serviceLogonRight    = "SeServiceLogonRight"
)

var (
	advapi32                   = windows.NewLazySystemDLL("advapi32.dll")
	procLsaOpenPolicy          = advapi32.NewProc("LsaOpenPolicy")
	procLsaClose               = advapi32.NewProc("LsaClose")
	procLsaAddAccountRights    = advapi32.NewProc("LsaAddAccountRights")
	procLsaEnumerateAccountRts = advapi32.NewProc("LsaEnumerateAccountRights")
	procLsaFreeMemory          = advapi32.NewProc("LsaFreeMemory")
	procLsaNtStatusToWinError  = advapi32.NewProc("LsaNtStatusToWinError")
)

type lsaUnicodeString struct {
	Length, MaximumLength uint16
	Buffer                *uint16
}

type lsaObjectAttributes struct {
	Length                   uint32
	RootDirectory            windows.Handle
	ObjectName               *lsaUnicodeString
	Attributes               uint32
	SecurityDescriptor       uintptr
	SecurityQualityOfService uintptr
}

func ntErr(op string, st uintptr) error {
	code, _, _ := procLsaNtStatusToWinError.Call(st)
	return fmt.Errorf("%s: %w", op, windows.Errno(code))
}

func openPolicy() (windows.Handle, error) {
	var attrs lsaObjectAttributes
	attrs.Length = uint32(unsafe.Sizeof(attrs))
	var h windows.Handle
	st, _, _ := procLsaOpenPolicy.Call(0, uintptr(unsafe.Pointer(&attrs)), policyLookupNames|policyCreateAccount, uintptr(unsafe.Pointer(&h)))
	if st != 0 {
		return 0, ntErr("LsaOpenPolicy", st)
	}
	return h, nil
}

func (h *winHost) HasLogonRight(sidStr string) (bool, error) {
	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return false, err
	}
	pol, err := openPolicy()
	if err != nil {
		return false, err
	}
	defer procLsaClose.Call(uintptr(pol))
	var rights *lsaUnicodeString
	var n uint32
	st, _, _ := procLsaEnumerateAccountRts.Call(uintptr(pol), uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&rights)), uintptr(unsafe.Pointer(&n)))
	if st == statusObjectNotFound {
		return false, nil
	}
	if st != 0 {
		return false, ntErr("LsaEnumerateAccountRights", st)
	}
	defer procLsaFreeMemory.Call(uintptr(unsafe.Pointer(rights)))
	for _, r := range unsafe.Slice(rights, n) {
		name := string(utf16.Decode(unsafe.Slice(r.Buffer, r.Length/2)))
		if strings.EqualFold(name, serviceLogonRight) {
			return true, nil
		}
	}
	return false, nil
}

func (h *winHost) GrantLogonRight(sidStr string) error {
	sid, err := windows.StringToSid(sidStr)
	if err != nil {
		return err
	}
	pol, err := openPolicy()
	if err != nil {
		return err
	}
	defer procLsaClose.Call(uintptr(pol))
	buf, _ := windows.UTF16FromString(serviceLogonRight)
	right := lsaUnicodeString{Length: uint16(2 * (len(buf) - 1)), MaximumLength: uint16(2 * len(buf)), Buffer: &buf[0]}
	st, _, _ := procLsaAddAccountRights.Call(uintptr(pol), uintptr(unsafe.Pointer(sid)), uintptr(unsafe.Pointer(&right)), 1)
	if st != 0 {
		return ntErr("LsaAddAccountRights", st)
	}
	return nil
}

// LogonRightFromGPO asks gpresult for the applied computer policy and looks
// for a user-rights assignment of SeServiceLogonRight.
func (h *winHost) LogonRightFromGPO() (bool, error) {
	dir, err := os.MkdirTemp("", "adhibp-gpresult-")
	if err != nil {
		return false, err
	}
	defer os.RemoveAll(dir)
	out := filepath.Join(dir, "rsop.xml")
	gp := filepath.Join(os.Getenv("SystemRoot"), "System32", "gpresult.exe")
	if b, err := runQuiet(gp, "/scope", "computer", "/x", out, "/f"); err != nil {
		return false, fmt.Errorf("gpresult: %v: %s", err, strings.TrimSpace(string(b)))
	}
	raw, err := os.ReadFile(out)
	if err != nil {
		return false, err
	}
	text := string(raw)
	if len(raw) >= 2 && raw[0] == 0xFF && raw[1] == 0xFE {
		u := make([]uint16, (len(raw)-2)/2)
		for i := range u {
			u[i] = uint16(raw[2+2*i]) | uint16(raw[3+2*i])<<8
		}
		text = string(utf16.Decode(u))
	}
	return strings.Contains(text, serviceLogonRight), nil
}

const eventLogMessageFile = `%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\EventLogMessages.dll`

func (h *winHost) EventSource(name string) (bool, error) {
	k, err := registry.OpenKey(registry.LOCAL_MACHINE, `SYSTEM\CurrentControlSet\Services\EventLog\Application\`+name, registry.QUERY_VALUE)
	if errors.Is(err, registry.ErrNotExist) || errors.Is(err, windows.ERROR_FILE_NOT_FOUND) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	k.Close()
	return true, nil
}

// InstallEventSource registers the source the way New-EventLog does, with
// the .NET message file that renders any event ID, or EventCreate.exe if
// .NET 4 is missing.
func (h *winHost) InstallEventSource(name string) error {
	types := uint32(eventlog.Error | eventlog.Warning | eventlog.Info)
	if _, err := os.Stat(os.ExpandEnv(strings.ReplaceAll(eventLogMessageFile, "%SystemRoot%", "${SystemRoot}"))); err == nil {
		return eventlog.Install(name, eventLogMessageFile, true, types)
	}
	return eventlog.InstallAsEventCreate(name, types)
}

// EventChannel reports whether the dedicated log is registered, from the
// registry only: a write to an unregistered source succeeds and lands in the
// Application log, so it proves nothing.
func (h *winHost) EventChannel(name string) (bool, error) { return outputs.ChannelRegistered(name) }

// InstallEventChannel registers the log and its source. eventlog.Install
// registers under Application only, so the keys are written directly:
// the log gets File, MaxSize and Sources, the source EventMessageFile (the
// same .NET message file as the legacy source) and TypesSupported.
func (h *winHost) InstallEventChannel(name string) error {
	src := outputs.SourceOf(name)
	if src == "" {
		return fmt.Errorf("plan: %q is not an adhibp log", name)
	}
	lk, _, err := registry.CreateKey(registry.LOCAL_MACHINE, outputs.EventLogRegistryRoot+name, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer lk.Close()
	if err := lk.SetExpandStringValue("File", `%SystemRoot%\System32\winevt\Logs\`+name+`.evtx`); err != nil {
		return err
	}
	if err := lk.SetDWordValue("MaxSize", eventChannelMaxSize); err != nil {
		return err
	}
	if err := lk.SetStringsValue("Sources", []string{src, name}); err != nil {
		return err
	}
	sk, _, err := registry.CreateKey(registry.LOCAL_MACHINE, outputs.EventLogRegistryRoot+name+`\`+src, registry.SET_VALUE)
	if err != nil {
		return err
	}
	defer sk.Close()
	if err := sk.SetExpandStringValue("EventMessageFile", eventLogMessageFile); err != nil {
		return err
	}
	return sk.SetDWordValue("TypesSupported", uint32(eventlog.Error|eventlog.Warning|eventlog.Info))
}

// eventChannelMaxSize is the log size limit, 20 MiB.
const eventChannelMaxSize = 20971520

func (h *winHost) OtherServices() ([]string, error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, err
	}
	defer m.Disconnect()
	names, err := m.ListServices()
	if err != nil {
		return nil, err
	}
	winDir := strings.ToLower(os.Getenv("SystemRoot")) + `\`
	var out []string
	for _, n := range names {
		if n == SyncService || n == AuditService {
			continue
		}
		s, err := m.OpenService(n)
		if err != nil {
			continue
		}
		c, cerr := s.Config()
		st, qerr := s.Query()
		s.Close()
		if cerr != nil || qerr != nil || c.StartType != mgr.StartAutomatic || st.State != 4 /* running */ {
			continue
		}
		bin := strings.ToLower(strings.Trim(c.BinaryPathName, `" `))
		if winDir != `\` && strings.HasPrefix(bin, winDir) {
			continue
		}
		out = append(out, n)
	}
	sort.Strings(out)
	return out, nil
}

func runQuiet(name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	return cmd.CombinedOutput()
}

var (
	netapi32                    = windows.NewLazySystemDLL("netapi32.dll")
	procNetLocalGroupGetMembers = netapi32.NewProc("NetLocalGroupGetMembers")
	procNetApiBufferFree        = netapi32.NewProc("NetApiBufferFree")
)

// LocalAdministrators lists the members of the local Administrators group
// (found by its well-known SID, so a renamed or localized group works).
func (h *winHost) LocalAdministrators() ([]string, error) {
	sid, err := windows.StringToSid("S-1-5-32-544")
	if err != nil {
		return nil, err
	}
	group, _, _, err := sid.LookupAccount("")
	if err != nil {
		return nil, err
	}
	gp, err := windows.UTF16PtrFromString(group)
	if err != nil {
		return nil, err
	}
	var buf *byte
	var read, total uint32
	var resume uintptr
	// Level 3: LOCALGROUP_MEMBERS_INFO_3 holds one DOMAIN\name string.
	r, _, _ := procNetLocalGroupGetMembers.Call(0, uintptr(unsafe.Pointer(gp)), 3,
		uintptr(unsafe.Pointer(&buf)), 0xFFFFFFFF, uintptr(unsafe.Pointer(&read)), uintptr(unsafe.Pointer(&total)), uintptr(unsafe.Pointer(&resume)))
	if r != 0 {
		return nil, fmt.Errorf("NetLocalGroupGetMembers: status %d", r)
	}
	defer procNetApiBufferFree.Call(uintptr(unsafe.Pointer(buf)))
	var out []string
	if read > 0 {
		for _, p := range unsafe.Slice((**uint16)(unsafe.Pointer(buf)), read) {
			out = append(out, windows.UTF16PtrToString(p))
		}
	}
	sort.Strings(out)
	return out, nil
}
