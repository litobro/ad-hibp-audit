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
	return runUnderSCM(SyncServiceName, func(ctx context.Context) error {
		return runSync(ctx, o, scmStarter{})
	})
}

// runUnderSCM runs body as the named service, or in the foreground (until
// Ctrl+C) when not started by the service control manager.
func runUnderSCM(name string, body func(ctx context.Context) error) error {
	isSvc, err := svc.IsWindowsService()
	if err != nil {
		return err
	}
	if !isSvc {
		ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
		defer stop()
		return body(ctx)
	}
	h := &scmHandler{body: body}
	if err := svc.Run(name, h); err != nil {
		return err
	}
	return h.err
}

type scmHandler struct {
	body func(ctx context.Context) error
	err  error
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
				stderrLogf("%v", h.err)
				return true, 1
			}
			return false, 0
		case c := <-req:
			switch c.Cmd {
			case svc.Interrogate:
				status <- c.CurrentStatus
			case svc.Stop, svc.Shutdown:
				cancel()
				h.err = waitStopping(done, status)
				return false, 0
			}
		}
	}
}

// stopWaitHint is the StopPending wait hint; the checkpoint is advanced
// every stopTick so a long-running job (a store download, an audit) unwinding
// after cancellation is not killed for exceeding the SCM's stop timeout.
const (
	stopWaitHint = 30 * time.Second
	stopTick     = 5 * time.Second
)

// waitStopping reports StopPending with an advancing checkpoint until done.
func waitStopping(done <-chan error, status chan<- svc.Status) error {
	cp := uint32(1)
	status <- svc.Status{State: svc.StopPending, CheckPoint: cp, WaitHint: uint32(stopWaitHint / time.Millisecond)}
	t := time.NewTicker(stopTick)
	defer t.Stop()
	for {
		select {
		case err := <-done:
			return err
		case <-t.C:
			cp++
			status <- svc.Status{State: svc.StopPending, CheckPoint: cp, WaitHint: uint32(stopWaitHint / time.Millisecond)}
		}
	}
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
