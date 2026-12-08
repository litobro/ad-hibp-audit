//go:build windows

package cli

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"

	"github.com/litobro/ad-hibp-audit/internal/service"
)

// currentCaller is DOMAIN\user from the current process token.
func currentCaller() string {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "unknown"
	}
	account, domain, _, err := tu.User.Sid.LookupAccount("")
	if err != nil {
		return tu.User.Sid.String()
	}
	if domain == "" {
		return account
	}
	return domain + `\` + account
}

// domainJoined returns the host's DNS domain, or an error if it is in a workgroup.
func domainJoined() (string, error) {
	var n uint32
	_ = windows.GetComputerNameEx(windows.ComputerNameDnsDomain, nil, &n)
	if n == 0 {
		return "", fmt.Errorf("this host has no DNS domain name: it is not domain-joined")
	}
	buf := make([]uint16, n)
	if err := windows.GetComputerNameEx(windows.ComputerNameDnsDomain, &buf[0], &n); err != nil {
		return "", err
	}
	if d := windows.UTF16ToString(buf); d != "" {
		return d, nil
	}
	return "", fmt.Errorf("this host has no DNS domain name: it is not domain-joined")
}

// dialStatusPipe connects to the sync service's pipe, then checks who serves
// it before anything is written: the server process's token user must be the
// sync service's account or SYSTEM.
func dialStatusPipe() (io.ReadWriteCloser, error) {
	name, err := windows.UTF16PtrFromString(service.PipeName)
	if err != nil {
		return nil, err
	}
	// SECURITY_IDENTIFICATION: the server can learn who we are (it
	// impersonates only to read our token) but cannot act as us. The default
	// level, impersonation, would let a server holding SeImpersonatePrivilege,
	// such as the sync gMSA, use an elevated administrator's token.
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil,
		windows.OPEN_EXISTING, windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, err
	}
	sid, err := pipeServerSID(h)
	if err == nil {
		err = checkPipeServer(sid, allowedPipeServers())
	}
	if err != nil {
		windows.CloseHandle(h)
		return nil, err
	}
	return os.NewFile(uintptr(h), service.PipeName), nil
}

// pipeServerSID returns the token user of the process serving the pipe.
func pipeServerSID(pipe windows.Handle) (string, error) {
	var pid uint32
	if err := windows.GetNamedPipeServerProcessId(pipe, &pid); err != nil {
		return "", fmt.Errorf("pipe server process: %w", err)
	}
	p, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION, false, pid)
	if err != nil {
		return "", fmt.Errorf("open pipe server process %d: %w", pid, err)
	}
	defer windows.CloseHandle(p)
	var tok windows.Token
	if err := windows.OpenProcessToken(p, windows.TOKEN_QUERY, &tok); err != nil {
		return "", fmt.Errorf("pipe server token: %w", err)
	}
	defer tok.Close()
	tu, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	return tu.User.Sid.String(), nil
}

// allowedPipeServers are the accounts that may serve the pipe: SYSTEM and the
// account adhibp-sync is configured to run as (the sync gMSA).
func allowedPipeServers() []string {
	allowed := []string{sidSystem}
	m, err := mgr.Connect()
	if err != nil {
		return allowed
	}
	defer m.Disconnect()
	s, err := m.OpenService(service.SyncServiceName)
	if err != nil {
		return allowed
	}
	defer s.Close()
	c, err := s.Config()
	if err != nil || c.ServiceStartName == "" {
		return allowed
	}
	if sid, _, _, err := windows.LookupSID("", c.ServiceStartName); err == nil {
		allowed = append(allowed, sid.String())
	}
	return allowed
}

func startAuditService(ctx context.Context) error { return startService(ctx, service.AuditServiceName) }

func startSyncService(ctx context.Context) error { return startService(ctx, service.SyncServiceName) }

// restartSyncService restarts adhibp-sync only if it is running: it stops
// it, waits up to 30 s for Stopped, then starts it. A stopped service is
// left stopped (restarted is false).
func restartSyncService(ctx context.Context) (restarted bool, err error) {
	name := service.SyncServiceName
	m, err := mgr.Connect()
	if err != nil {
		return false, err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return false, fmt.Errorf("open %s: %w", name, err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return false, err
	}
	if st.State == svc.Stopped {
		return false, nil
	}
	if st.State != svc.StopPending {
		if _, err := s.Control(svc.Stop); err != nil {
			return false, fmt.Errorf("stop %s: %w", name, err)
		}
	}
	deadline := time.Now().Add(30 * time.Second)
	for {
		if st, err = s.Query(); err == nil && st.State == svc.Stopped {
			break
		}
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		if time.Now().After(deadline) {
			return false, fmt.Errorf("%s did not stop within 30 s", name)
		}
		time.Sleep(500 * time.Millisecond)
	}
	if err := startService(ctx, name); err != nil {
		return false, err
	}
	return true, nil
}

// startService asks the SCM to start a stopped service.
func startService(ctx context.Context, name string) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(name)
	if err != nil {
		return fmt.Errorf("open %s: %w", name, err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Stopped {
		return fmt.Errorf("%s is already running", name)
	}
	if err := s.Start(); err != nil {
		return err
	}
	deadline := time.Now().Add(30 * time.Second)
	for time.Now().Before(deadline) && ctx.Err() == nil {
		if st, err := s.Query(); err == nil && st.State != svc.StartPending {
			return nil
		}
		time.Sleep(500 * time.Millisecond)
	}
	return ctx.Err()
}

// platformEventLog: CLI events go to the Application log on Windows.
const platformEventLog = true
