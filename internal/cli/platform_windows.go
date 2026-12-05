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

	"github.com/litobro/ad-hibp-audit/internal/config"
	"github.com/litobro/ad-hibp-audit/internal/events"
	"github.com/litobro/ad-hibp-audit/internal/outputs"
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

// dialStatusPipe connects to the sync service's pipe.
func dialStatusPipe() (io.ReadWriteCloser, error) {
	return os.OpenFile(service.PipeName, os.O_RDWR, 0)
}

// startAuditService asks the SCM to start adhibp-audit.
func startAuditService(ctx context.Context) error {
	m, err := mgr.Connect()
	if err != nil {
		return err
	}
	defer m.Disconnect()
	s, err := m.OpenService(service.AuditServiceName)
	if err != nil {
		return fmt.Errorf("open %s: %w", service.AuditServiceName, err)
	}
	defer s.Close()
	st, err := s.Query()
	if err != nil {
		return err
	}
	if st.State != svc.Stopped {
		return fmt.Errorf("%s is already running", service.AuditServiceName)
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

// defaultEmitter writes to the Application log and falls back to a plain
// message on stderr if the event source or log cannot be used.
func defaultEmitter(errOut io.Writer) func(events.Event) {
	return func(e events.Event) {
		bus, err := outputs.NewBus(config.Outputs{EventLog: true, AccountNames: "plain"}, "", nil)
		if err != nil {
			fmt.Fprintf(errOut, "adhibp: event log unavailable (%v); event %d: %s\n", err, e.ID, e.Name)
			return
		}
		bus.Emit(e)
		_ = bus.Close()
	}
}
