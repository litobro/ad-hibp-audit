//go:build windows

package drift

import (
	"errors"
	"fmt"
	"os"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/litobro/ad-hibp-audit/internal/ad"
)

// StartTypeOf names a service's start mode: "auto-delayed", "auto",
// "demand", "disabled". plan and drift both use it.
func StartTypeOf(c mgr.Config) string {
	switch {
	case c.StartType == mgr.StartAutomatic && c.DelayedAutoStart:
		return "auto-delayed"
	case c.StartType == mgr.StartAutomatic:
		return "auto"
	case c.StartType == mgr.StartManual:
		return "demand"
	case c.StartType == mgr.StartDisabled:
		return "disabled"
	}
	return fmt.Sprintf("type %d", c.StartType)
}

// NewSyncHostReader returns the reader of the hourly drift job. It needs
// only what the sync identity has: it connects to the service control
// manager with SC_MANAGER_CONNECT, opens services with SERVICE_QUERY_CONFIG
// (so a service's DACL is not read), and reads file ACLs it can read.
func NewSyncHostReader() HostReader { return syncReader{} }

type syncReader struct{}

func denied(err error) bool {
	return errors.Is(err, windows.ERROR_ACCESS_DENIED)
}

func (syncReader) Service(name string) (ServiceWant, error) {
	scm, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		if denied(err) {
			return ServiceWant{}, ad.ErrNotReadable
		}
		return ServiceWant{}, err
	}
	m := &mgr.Mgr{Handle: scm}
	defer m.Disconnect()
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return ServiceWant{}, err
	}
	h, err := windows.OpenService(m.Handle, n, windows.SERVICE_QUERY_CONFIG)
	if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
		return ServiceWant{}, ad.ErrNotFound
	}
	if err != nil {
		if denied(err) {
			return ServiceWant{}, ad.ErrNotReadable
		}
		return ServiceWant{}, err
	}
	s := &mgr.Service{Name: name, Handle: h}
	defer s.Close()
	c, err := s.Config()
	if err != nil {
		if denied(err) {
			return ServiceWant{}, ad.ErrNotReadable
		}
		return ServiceWant{}, err
	}
	// SDDL stays empty: the sync reader does not query the service DACL.
	return ServiceWant{Name: name, Account: c.ServiceStartName, StartType: StartTypeOf(c), Command: c.BinaryPathName}, nil
}

func (syncReader) PathSDDL(path string) (string, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return "", err
	}
	// Open the path itself: a reparse point is not followed.
	hd, err := windows.CreateFile(p, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES,
		windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil,
		windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.FILE_FLAG_BACKUP_SEMANTICS, 0)
	switch {
	case errors.Is(err, windows.ERROR_FILE_NOT_FOUND), errors.Is(err, windows.ERROR_PATH_NOT_FOUND):
		return "", os.ErrNotExist
	case denied(err):
		return "", ad.ErrNotReadable
	case err != nil:
		return "", err
	}
	defer windows.CloseHandle(hd)
	var fi windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(hd, &fi); err != nil {
		if denied(err) {
			return "", ad.ErrNotReadable
		}
		return "", err
	}
	if fi.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 {
		return "", ErrReparsePoint
	}
	sd, err := windows.GetSecurityInfo(hd, windows.SE_FILE_OBJECT, windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION)
	if denied(err) {
		return "", ad.ErrNotReadable
	}
	if err != nil {
		return "", err
	}
	n, err := NormalizeSD(SDBytes(sd), true)
	if err != nil {
		return "", err
	}
	return SDDLOf(n), nil
}

func (syncReader) HasLogonRight(string) (bool, error) { return false, ad.ErrNotReadable }

func (syncReader) EventSourceExists(string) (bool, error) { return false, ad.ErrNotReadable }

func (syncReader) EventChannelExists(string) (bool, error) { return false, ad.ErrNotReadable }
