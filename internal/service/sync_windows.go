//go:build windows

package service

import (
	"context"
	"errors"
	"os/signal"
	"syscall"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

func runSyncService(o options) error {
	lg := serviceLog(o.root, "sync")
	defer lg.Close()
	o.logf = lg.Printf
	o.guard = newStopGuard(o.root, "sync", lg.Printf)
	return runUnderSCM(SyncServiceName, o.guard, lg.Printf, func(ctx context.Context) error {
		return runSync(ctx, o, scmStarter{})
	})
}

// runUnderSCM runs body as the named service, or in the foreground (until
// Ctrl+C) when not started by the service control manager. Either way a
// stop is bounded by guard (stopGrace): a body that does not return in time
// has its goroutine stacks dumped, 1310 emitted, and the process exits
// non-zero (Main returns 1) instead of hanging in StopPending.
func runUnderSCM(name string, guard *stopGuard, logf func(string, ...any), body func(ctx context.Context) error) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isSvc {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		done := make(chan error, 1)
		go func() { done <- body(ctx) }()
		select {
		case err := <-done:
			return err
		case <-ctx.Done():
			return guard.await(done, func() {})
		}
	}
	h := &scmHandler{body: body, guard: guard, logf: logf}
	if err := svc.Run(name, h); err != nil {
		return err
	}
	return h.err
}

type scmHandler struct {
	body  func(ctx context.Context) error
	guard *stopGuard
	logf  func(string, ...any)
	err   error
}

// Execute ignores the start arguments: neither service takes instructions
// from whoever started it (design section 5.2).
func (h *scmHandler) Execute(_ []string, req <-chan svc.ChangeRequest, status chan<- svc.Status) (bool, uint32) {
	const accepts = svc.AcceptStop | svc.AcceptShutdown
	status <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() { done <- h.body(ctx) }()
	status <- svc.Status{State: svc.Running, Accepts: accepts}
	for {
		select {
		case h.err = <-done:
			status <- svc.Status{State: svc.StopPending}
			if h.err != nil {
				h.logf("%v", h.err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				cancel()
				h.err = waitStopping(h.guard, done, status)
				if errors.Is(h.err, ErrStopTimedOut) {
					// Stopped with a service-specific exit code; the
					// stuck goroutines end with the process.
					return true, 2
				}
				return false, 0
			}
		}
	}
}

// stopWaitHint is the StopPending wait hint. The checkpoint advances every
// stopTick, but only for stopGrace (stopGuard.await): a stop that hangs is
// then reported and ends, so the SCM never waits much past
// stopGrace + stopMargin.
const stopWaitHint = 30 * time.Second

// waitStopping reports StopPending with an advancing checkpoint until done
// or the guard's grace runs out.
func waitStopping(guard *stopGuard, done <-chan error, status chan<- svc.Status) error {
	cp := uint32(1)
	status <- svc.Status{State: svc.StopPending, CheckPoint: cp, WaitHint: uint32(stopWaitHint / time.Millisecond)}
	return guard.await(done, func() {
		cp++
		status <- svc.Status{State: svc.StopPending, CheckPoint: cp, WaitHint: uint32(stopWaitHint / time.Millisecond)}
	})
}

// scmStarter starts and queries a service with only SC_MANAGER_CONNECT and
// SERVICE_START|SERVICE_QUERY_STATUS, the rights the sync gMSA holds.
type scmStarter struct{}

func (scmStarter) open(name string) (*mgr.Service, func(), error) {
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return nil, nil, err
	}
	n, err := windows.UTF16PtrFromString(name)
	if err != nil {
		windows.CloseServiceHandle(m)
		return nil, nil, err
	}
	h, err := windows.OpenService(m, n, windows.SERVICE_START|windows.SERVICE_QUERY_STATUS)
	if err != nil {
		windows.CloseServiceHandle(m)
		return nil, nil, err
	}
	return &mgr.Service{Name: name, Handle: h}, func() {
		windows.CloseServiceHandle(h)
		windows.CloseServiceHandle(m)
	}, nil
}

func (s scmStarter) Running(name string) (bool, error) {
	sv, closeFn, err := s.open(name)
	if err != nil {
		return false, err
	}
	defer closeFn()
	st, err := sv.Query()
	if err != nil {
		return false, err
	}
	return st.State != svc.Stopped, nil
}

func (s scmStarter) Start(name string) error {
	sv, closeFn, err := s.open(name)
	if err != nil {
		return err
	}
	defer closeFn()
	if err := sv.Start(); err != nil {
		if errors.Is(err, windows.ERROR_SERVICE_ALREADY_RUNNING) {
			return ErrAlreadyRunning
		}
		return err
	}
	return nil
}
