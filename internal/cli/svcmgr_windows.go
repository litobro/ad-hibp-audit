//go:build windows

package cli

import (
	"context"
	"errors"
	"fmt"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/litobro/ad-hibp-audit/internal/service"
)

// winSvcManager drives services through the SCM.
type winSvcManager struct{}

func newSvcManager() svcManager { return winSvcManager{} }

// open connects to the SCM and opens name; done closes both.
func openSvc(name string) (s *mgr.Service, done func(), err error) {
	m, err := mgr.Connect()
	if err != nil {
		return nil, nil, err
	}
	s, err = m.OpenService(name)
	if err != nil {
		m.Disconnect()
		if errors.Is(err, windows.ERROR_SERVICE_DOES_NOT_EXIST) {
			return nil, nil, fmt.Errorf("open %s: %w (%w)", name, errNoService, err)
		}
		return nil, nil, fmt.Errorf("open %s: %w", name, err)
	}
	return s, func() { s.Close(); m.Disconnect() }, nil
}

func (winSvcManager) State(name string) (string, error) {
	s, done, err := openSvc(name)
	if err != nil {
		return "", err
	}
	defer done()
	st, err := s.Query()
	if err != nil {
		return "", err
	}
	return stateName(st.State), nil
}

func stateName(s svc.State) string {
	switch s {
	case svc.Stopped:
		return "stopped"
	case svc.Running:
		return "running"
	}
	return "pending"
}

func (winSvcManager) Stop(ctx context.Context, name string) error {
	s, done, err := openSvc(name)
	if err != nil {
		return err
	}
	defer done()
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State == svc.Stopped {
		return nil
	}
	// Open the service process before stopping it: the SCM reports
	// Stopped before the process has exited and its image is unmapped,
	// and upgrade renames that image next.
	var proc windows.Handle
	if st.ProcessId != 0 {
		if h, err := windows.OpenProcess(windows.SYNCHRONIZE, false, st.ProcessId); err == nil {
			proc = h
			defer windows.CloseHandle(proc)
		}
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil {
			return fmt.Errorf("stop %s: %w", name, err)
		}
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if st, err = s.Query(); err == nil && st.State == svc.Stopped {
			return waitExit(proc, name, 30*time.Second)
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("%s did not stop within 30 s", name)
		}
		time.Sleep(500 * time.Millisecond)
	}
}

// waitExit waits up to d for the service process to exit.
// A zero handle (the process could not be opened) is not waited for.
func waitExit(proc windows.Handle, name string, d time.Duration) error {
	if proc == 0 {
		return nil
	}
	ev, err := windows.WaitForSingleObject(proc, uint32(d/time.Millisecond))
	if err != nil {
		return fmt.Errorf("wait for the %s process to exit: %w", name, err)
	}
	if ev != windows.WAIT_OBJECT_0 {
		return fmt.Errorf("%s reported stopped but its process did not exit within %s", name, d.Round(time.Second))
	}
	return nil
}

func (winSvcManager) Start(ctx context.Context, name string) error { return startService(ctx, name) }

func (winSvcManager) BinaryPath(name string) (string, error) {
	s, done, err := openSvc(name)
	if err != nil {
		return "", err
	}
	defer done()
	c, err := s.Config()
	if err != nil {
		return "", err
	}
	p := exePath(c.BinaryPathName)
	if p == "" {
		return "", fmt.Errorf("%s has no binary path", name)
	}
	return p, nil
}

// restartSyncService restarts adhibp-sync only if it is running: it stops
// it, waits up to 30 s for Stopped, then starts it. A stopped service is
// left stopped (restarted is false).
func restartSyncService(ctx context.Context) (restarted bool, err error) {
	return restartVia(ctx, winSvcManager{}, service.SyncServiceName)
}

// copySecurity puts the DACL of from on to, protected from inheritance if
// from's is, so a file restored by rename keeps the ACL of the file it
// replaces instead of taking its folder's. The owner is not copied: the copy
// is already owned by the elevated administrator's Administrators group, and
// setting another owner (a gMSA owns the databases' -wal files) needs a
// privilege an administrator's token does not have enabled. With an
// unprotected DACL, SetNamedSecurityInfo drops the inherited ACEs given and
// derives them again from to's folder, which is from's folder, so nothing is
// duplicated. A file without a DACL is left as the copy made it; a NULL DACL
// (everyone full control) is refused.
func copySecurity(from, to string) error {
	sd, err := windows.GetNamedSecurityInfo(from, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return fmt.Errorf("read the security of %s: %w", from, err)
	}
	dacl, _, err := sd.DACL()
	if errors.Is(err, windows.ERROR_OBJECT_NOT_FOUND) {
		return nil
	}
	if err != nil {
		return err
	}
	if dacl == nil {
		return fmt.Errorf("%s has a NULL DACL (everyone full control); not copying it", from)
	}
	control, _, err := sd.Control()
	if err != nil {
		return err
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if control&windows.SE_DACL_PROTECTED != 0 {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(to, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		return fmt.Errorf("set the security of %s: %w", to, err)
	}
	return nil
}
