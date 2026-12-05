//go:build windows

package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// ioTimeout bounds each read or write on a client connection.
const ioTimeout = 10 * time.Second

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// pipeSDDL grants full access to SYSTEM and Administrators, and read/write
// (enough to send a request) to the help-desk group if one is given. What a
// caller may do is then decided per request: secret-set needs an elevated
// Administrators token (checked by impersonation).
func pipeSDDL(statusGroupSID string) (string, error) {
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)"
	if statusGroupSID != "" {
		sid, err := windows.StringToSid(statusGroupSID)
		if err != nil {
			return "", fmt.Errorf("status group SID %q: %w", statusGroupSID, err)
		}
		sddl += "(A;;GRGW;;;" + sid.String() + ")"
	}
	return sddl, nil
}

// servePipe answers requests on PipeName, one client at a time, until ctx
// is done. Remote clients are rejected.
func servePipe(ctx context.Context, statusGroupSID string, h *Handler, logf func(string, ...any)) error {
	sddl, err := pipeSDDL(statusGroupSID)
	if err != nil {
		return err
	}
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		return err
	}
	sa := &windows.SecurityAttributes{SecurityDescriptor: sd}
	sa.Length = uint32(unsafe.Sizeof(*sa))
	name, _ := windows.UTF16PtrFromString(PipeName)
	ph, err := windows.CreateNamedPipe(name,
		windows.PIPE_ACCESS_DUPLEX|windows.FILE_FLAG_OVERLAPPED|windows.FILE_FLAG_FIRST_PIPE_INSTANCE,
		windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
		1, MaxMessage, MaxMessage, 0, sa)
	if err != nil {
		return fmt.Errorf("create %s: %w", PipeName, err)
	}
	defer windows.CloseHandle(ph)
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		return err
	}
	defer windows.CloseHandle(ev)

	for ctx.Err() == nil {
		ov := windows.Overlapped{HEvent: ev}
		err := windows.ConnectNamedPipe(ph, &ov)
		if errors.Is(err, windows.ERROR_IO_PENDING) {
			_, err = waitIO(ctx, ph, &ov, 0)
		}
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			if ctx.Err() != nil {
				return nil
			}
			logf("status pipe: connect: %v", err)
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		c := &pipeConn{ctx: ctx, h: ph, ev: ev}
		caller, err := identify(ph)
		if err != nil {
			logf("status pipe: identify client: %v", err)
		} else if err := h.Serve(ctx, c, caller); err != nil {
			logf("status pipe: %v", err)
		}
		c.drain()
		_ = windows.DisconnectNamedPipe(ph)
	}
	return nil
}

// identify impersonates the client to read its account name and whether its
// token is an elevated member of Administrators. A deny-only Administrators
// SID (an unelevated admin) does not count.
func identify(ph windows.Handle) (Caller, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, err := procImpersonateNamedPipeClient.Call(uintptr(ph)); r == 0 {
		return Caller{}, fmt.Errorf("ImpersonateNamedPipeClient: %w", err)
	}
	defer windows.RevertToSelf()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); err != nil {
		return Caller{}, fmt.Errorf("OpenThreadToken: %w", err)
	}
	defer tok.Close()
	var c Caller
	if tu, err := tok.GetTokenUser(); err == nil {
		if acct, dom, _, err := tu.User.Sid.LookupAccount(""); err == nil {
			c.Name = dom + `\` + acct
		} else {
			c.Name = tu.User.Sid.String()
		}
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return c, err
	}
	c.Admin, err = tok.IsMember(admins)
	return c, err
}

// pipeConn is one client connection with overlapped I/O bounded by
// ioTimeout and ctx.
type pipeConn struct {
	ctx context.Context
	h   windows.Handle
	ev  windows.Handle
}

func (c *pipeConn) Read(p []byte) (int, error) {
	var n uint32
	ov := windows.Overlapped{HEvent: c.ev}
	err := windows.ReadFile(c.h, p, &n, &ov)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		n, err = waitIO(c.ctx, c.h, &ov, ioTimeout)
	}
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) {
		return int(n), io.EOF
	}
	return int(n), err
}

func (c *pipeConn) Write(p []byte) (int, error) {
	var n uint32
	ov := windows.Overlapped{HEvent: c.ev}
	err := windows.WriteFile(c.h, p, &n, &ov)
	if errors.Is(err, windows.ERROR_IO_PENDING) {
		n, err = waitIO(c.ctx, c.h, &ov, ioTimeout)
	}
	return int(n), err
}

// drain waits (bounded) for the client to close its end, so disconnecting
// does not discard a response it has not read yet.
func (c *pipeConn) drain() {
	var b [1]byte
	for {
		if _, err := c.Read(b[:]); err != nil {
			return
		}
	}
}

// waitIO waits for a pending overlapped operation; timeout 0 means no limit.
// On ctx cancellation or timeout the operation is cancelled.
func waitIO(ctx context.Context, h windows.Handle, ov *windows.Overlapped, timeout time.Duration) (uint32, error) {
	var deadline time.Time
	if timeout > 0 {
		deadline = time.Now().Add(timeout)
	}
	for {
		ev, err := windows.WaitForSingleObject(ov.HEvent, 250)
		if err != nil {
			return 0, err
		}
		if ev == windows.WAIT_OBJECT_0 {
			break
		}
		if ctx.Err() != nil || (!deadline.IsZero() && time.Now().After(deadline)) {
			_ = windows.CancelIoEx(h, ov)
			var n uint32
			_ = windows.GetOverlappedResult(h, ov, &n, true)
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, errors.New("pipe i/o timed out")
		}
	}
	var n uint32
	err := windows.GetOverlappedResult(h, ov, &n, false)
	return n, err
}

// Call sends one request to the sync service's status pipe and returns the
// response. It is the client side used by the CLI.
func Call(req Request) (Response, error) {
	name, _ := windows.UTF16PtrFromString(PipeName)
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING, 0, 0)
	if err != nil {
		return Response{}, fmt.Errorf("open %s (is %s running?): %w", PipeName, SyncServiceName, err)
	}
	f := os.NewFile(uintptr(h), PipeName)
	defer f.Close()
	if err := WriteMessage(f, req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := ReadMessage(f, &resp); err != nil {
		return Response{}, err
	}
	return resp, nil
}
