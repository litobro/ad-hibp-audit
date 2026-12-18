//go:build windows

package service

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"runtime"
	"sync"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const (
	// connTimeout bounds a whole client connection, from connect to
	// disconnect, so a slow client cannot hold an instance.
	connTimeout = 10 * time.Second
	// drainTimeout and drainMax bound the wait for the client to close
	// after the response.
	drainTimeout = 2 * time.Second
	drainMax     = 512
	// pipeInstances is how many clients can be connected at once.
	pipeInstances = 4
)

var errPipeTimeout = errors.New("pipe i/o timed out")

var procImpersonateNamedPipeClient = windows.NewLazySystemDLL("advapi32.dll").NewProc("ImpersonateNamedPipeClient")

// statusGroupMask is FILE_GENERIC_READ (0x120089) plus FILE_WRITE_DATA (0x2):
// enough to send a request and read the answer. It leaves out
// FILE_APPEND_DATA (0x4), which on a pipe is FILE_CREATE_PIPE_INSTANCE, so
// the help-desk group cannot create a competing server instance.
const statusGroupMask = "0x12008b"

// pipeSDDL grants full access to SYSTEM, Administrators and the server's
// own identity (needed to create further instances), and statusGroupMask to
// the help-desk group if one is given. What a caller may do is then decided
// per request: secret-set needs an elevated Administrators token (checked
// by impersonation).
func pipeSDDL(selfSID, statusGroupSID string) (string, error) {
	sddl := "D:P(A;;GA;;;SY)(A;;GA;;;BA)(A;;GA;;;" + selfSID + ")"
	if statusGroupSID != "" {
		sid, err := windows.StringToSid(statusGroupSID)
		if err != nil {
			return "", fmt.Errorf("status group SID %q: %w", statusGroupSID, err)
		}
		sddl += "(A;;" + statusGroupMask + ";;;" + sid.String() + ")"
	}
	return sddl, nil
}

// servePipe answers requests on PipeName with pipeInstances instances until
// ctx is done. The first instance is created with FILE_FLAG_FIRST_PIPE_INSTANCE,
// so the service fails rather than serve on a pipe someone else created.
// Remote clients are rejected.
func servePipe(ctx context.Context, statusGroupSID string, h *Handler, logf func(string, ...any)) error {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return fmt.Errorf("own token: %w", err)
	}
	sddl, err := pipeSDDL(tu.User.Sid.String(), statusGroupSID)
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

	create := func(first bool) (windows.Handle, error) {
		flags := uint32(windows.PIPE_ACCESS_DUPLEX | windows.FILE_FLAG_OVERLAPPED)
		if first {
			flags |= windows.FILE_FLAG_FIRST_PIPE_INSTANCE
		}
		return windows.CreateNamedPipe(name, flags,
			windows.PIPE_TYPE_BYTE|windows.PIPE_READMODE_BYTE|windows.PIPE_WAIT|windows.PIPE_REJECT_REMOTE_CLIENTS,
			pipeInstances, MaxMessage, MaxMessage, 0, sa)
	}
	// Instance 0 must be ours: if it fails (for example the name is
	// squatted) the pipe is not served and the caller emits 1304.
	first, err := create(true)
	if err != nil {
		return fmt.Errorf("create %s: %w", PipeName, err)
	}

	var wg sync.WaitGroup
	wg.Add(pipeInstances)
	go func() {
		defer wg.Done()
		defer windows.CloseHandle(first)
		serveInstance(ctx, first, h, logf)
	}()
	for i := 1; i < pipeInstances; i++ {
		go func() {
			defer wg.Done()
			// A further instance that cannot be created is retried with
			// backoff; the others keep serving meanwhile.
			backoff := time.Second
			for {
				ph, err := create(false)
				if err == nil {
					defer windows.CloseHandle(ph)
					serveInstance(ctx, ph, h, logf)
					return
				}
				logf("status pipe: create instance %d: %v; retrying in %s", i, err, backoff)
				select {
				case <-ctx.Done():
					return
				case <-time.After(backoff):
				}
				backoff = min(backoff*2, time.Minute)
			}
		}()
	}
	wg.Wait()
	return nil
}

// serveInstance runs one pipe instance: connect, answer one request,
// disconnect, repeat.
func serveInstance(ctx context.Context, ph windows.Handle, h *Handler, logf func(string, ...any)) {
	ev, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		logf("status pipe: %v", err)
		return
	}
	defer windows.CloseHandle(ev)
	for ctx.Err() == nil {
		op := newIOOp(ev, nil)
		err := windows.ConnectNamedPipe(ph, op.ov)
		if errors.Is(err, windows.ERROR_IO_PENDING) {
			_, err = waitIO(ctx, ph, op, time.Time{})
		} else {
			op.release()
		}
		if errors.Is(err, errIOStuck) {
			logf("status pipe: a cancelled connect did not complete; this instance stops serving")
			return
		}
		if err != nil && !errors.Is(err, windows.ERROR_PIPE_CONNECTED) {
			if ctx.Err() != nil {
				return
			}
			logf("status pipe: connect: %v", err)
			// A client that connected and closed before this connect
			// (ERROR_NO_DATA) leaves the instance unusable until it is
			// disconnected; without this every retry fails the same way.
			_ = windows.DisconnectNamedPipe(ph)
			select {
			case <-ctx.Done():
			case <-time.After(time.Second):
			}
			continue
		}
		c := &pipeConn{ctx: ctx, h: ph, ev: ev, deadline: time.Now().Add(connTimeout)}
		caller, err := identify(ph)
		if err != nil {
			logf("status pipe: identify client: %v", err)
		} else if err := h.Serve(ctx, c, caller); err != nil {
			logf("status pipe: %v", err)
		}
		c.drain()
		if c.stuck {
			logf("status pipe: a cancelled read or write did not complete; this instance stops serving")
			return
		}
		_ = windows.DisconnectNamedPipe(ph)
	}
}

// identify impersonates the client to read its SID and whether its token
// is an elevated member of Administrators (a deny-only Administrators SID,
// an unelevated admin, does not count). The SID is turned into DOMAIN\name
// after reverting to the service's own identity: the client's token is at
// identification level, under which the account lookup fails, which is why
// the caller used to be recorded as a bare SID. The SID stays the fallback.
func identify(ph windows.Handle) (Caller, error) {
	sid, admin, err := impersonateAndRead(ph)
	var c Caller
	if sid != nil {
		c.Name = lookupName(sid, lookupTimeout)
	}
	c.Admin = admin
	return c, err
}

// lookupTimeout bounds the SID-to-name lookup on the pipe path: it is an
// LSA call that may go to a DC, and a slow one must not hold a pipe
// instance.
const lookupTimeout = 3 * time.Second

// lookupName resolves sid to DOMAIN\name within d, or returns the SID
// string. A lookup still running after d finishes in the background.
func lookupName(sid *windows.SID, d time.Duration) string {
	res := make(chan string, 1)
	go func() {
		if acct, dom, _, err := sid.LookupAccount(""); err == nil {
			res <- dom + `\` + acct
			return
		}
		res <- ""
	}()
	select {
	case n := <-res:
		if n != "" {
			return n
		}
	case <-time.After(d):
	}
	return sid.String()
}

// impersonateAndRead returns a copy of the client's user SID and its
// Administrators membership, read while impersonating it.
func impersonateAndRead(ph windows.Handle) (*windows.SID, bool, error) {
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if r, _, err := procImpersonateNamedPipeClient.Call(uintptr(ph)); r == 0 {
		return nil, false, fmt.Errorf("ImpersonateNamedPipeClient: %w", err)
	}
	defer windows.RevertToSelf()
	var tok windows.Token
	if err := windows.OpenThreadToken(windows.CurrentThread(), windows.TOKEN_QUERY, true, &tok); err != nil {
		return nil, false, fmt.Errorf("OpenThreadToken: %w", err)
	}
	defer tok.Close()
	var sid *windows.SID
	if tu, err := tok.GetTokenUser(); err == nil {
		if cp, err := tu.User.Sid.Copy(); err == nil {
			sid = cp
		}
	}
	admins, err := windows.CreateWellKnownSid(windows.WinBuiltinAdministratorsSid)
	if err != nil {
		return sid, false, err
	}
	admin, err := tok.IsMember(admins)
	return sid, admin, err
}

// pipeConn is one client connection with overlapped I/O. Every read and
// write is bounded by one connection-wide deadline and by ctx.
type pipeConn struct {
	ctx      context.Context
	h        windows.Handle
	ev       windows.Handle
	deadline time.Time
	stuck    bool // an operation is still owned by the kernel: stop using h and ev
}

func (c *pipeConn) Read(p []byte) (int, error) {
	if !time.Now().Before(c.deadline) {
		return 0, errPipeTimeout
	}
	n, err := c.overlapped(p, func(op *ioOp) error { return windows.ReadFile(c.h, p, nil, op.ov) })
	if errors.Is(err, windows.ERROR_BROKEN_PIPE) {
		return int(n), io.EOF
	}
	return int(n), err
}

func (c *pipeConn) Write(p []byte) (int, error) {
	if !time.Now().Before(c.deadline) {
		return 0, errPipeTimeout
	}
	n, err := c.overlapped(p, func(op *ioOp) error { return windows.WriteFile(c.h, p, nil, op.ov) })
	return int(n), err
}

// overlapped starts one read or write on a pinned OVERLAPPED and buffer and
// waits for it. ReadFile and WriteFile get a nil byte count, as Windows
// requires for overlapped I/O; the count comes from GetOverlappedResult.
func (c *pipeConn) overlapped(p []byte, start func(*ioOp) error) (uint32, error) {
	if c.stuck {
		return 0, errIOStuck
	}
	op := newIOOp(c.ev, p)
	err := start(op)
	if err == nil || errors.Is(err, windows.ERROR_IO_PENDING) {
		n, err := waitIO(c.ctx, c.h, op, c.deadline)
		if errors.Is(err, errIOStuck) {
			c.stuck = true
		}
		return n, err
	}
	op.release()
	return 0, err
}

// drain waits briefly for the client to close its end, so disconnecting does
// not discard a response it has not read yet. It reads at most drainMax
// bytes and never past the connection deadline.
func (c *pipeConn) drain() {
	if d := time.Now().Add(drainTimeout); d.Before(c.deadline) {
		c.deadline = d
	}
	var b [64]byte
	for total := 0; total < drainMax; {
		n, err := c.Read(b[:])
		if err != nil {
			return
		}
		total += n
	}
}

// errIOStuck reports an overlapped operation that did not complete within
// ioCancelWait of being cancelled. Its OVERLAPPED and buffer stay pinned for
// the life of the process, so the kernel can never write into reused memory.
var errIOStuck = errors.New("overlapped I/O did not complete after cancel")

const ioCancelWait = 5 * time.Second

// ioOp is one overlapped operation. The OVERLAPPED and the data buffer are
// pinned until the operation has completed: the kernel keeps their addresses
// and writes to them asynchronously, so they must neither move (a goroutine
// stack grows by being copied) nor be freed while the I/O is pending.
// Stack-allocated OVERLAPPEDs made CancelIoEx miss the pending connect, and a
// service stop then waited for it forever.
type ioOp struct {
	ov  *windows.Overlapped
	pin runtime.Pinner
}

func newIOOp(ev windows.Handle, buf []byte) *ioOp {
	op := &ioOp{ov: &windows.Overlapped{HEvent: ev}}
	op.pin.Pin(op.ov)
	if len(buf) > 0 {
		op.pin.Pin(&buf[0])
	}
	return op
}

// release unpins once the kernel is done with the operation.
func (op *ioOp) release() { op.pin.Unpin() }

// stuckOps keeps every abandoned operation reachable for the life of the
// process: a Pinner that still holds pins must never be garbage collected
// (the runtime treats that as a leak and panics), and the kernel may still
// write into the pinned OVERLAPPED and buffer.
var (
	stuckMu  sync.Mutex
	stuckOps []*ioOp
)

// abandon keeps op pinned and reachable forever.
func (op *ioOp) abandon() {
	stuckMu.Lock()
	stuckOps = append(stuckOps, op)
	stuckMu.Unlock()
}

// waitIO waits for a pending overlapped operation until deadline (zero: no
// limit) or ctx is done. Then it cancels every I/O on the handle and waits at
// most ioCancelWait for the cancellation to complete; if it does not, it
// returns errIOStuck and leaves op pinned (deliberately never released).
func waitIO(ctx context.Context, h windows.Handle, op *ioOp, deadline time.Time) (uint32, error) {
	for {
		ev, err := windows.WaitForSingleObject(op.ov.HEvent, 250)
		if err != nil {
			op.abandon() // state unknown: keep it pinned and reachable
			return 0, errIOStuck
		}
		if ev == windows.WAIT_OBJECT_0 {
			break
		}
		if ctx.Err() != nil || (!deadline.IsZero() && time.Now().After(deadline)) {
			_ = windows.CancelIoEx(h, nil)
			if w, err := windows.WaitForSingleObject(op.ov.HEvent, uint32(ioCancelWait/time.Millisecond)); err != nil || w != windows.WAIT_OBJECT_0 {
				op.abandon()
				return 0, errIOStuck
			}
			var n uint32
			_ = windows.GetOverlappedResult(h, op.ov, &n, false)
			op.release()
			if ctx.Err() != nil {
				return 0, ctx.Err()
			}
			return 0, errPipeTimeout
		}
	}
	var n uint32
	err := windows.GetOverlappedResult(h, op.ov, &n, false)
	op.release()
	return n, err
}

// Call sends one request to the sync service's status pipe and returns the
// response. It is the client side used by the CLI.
//
// The pipe is opened at SECURITY_IDENTIFICATION, so a server can learn who
// the caller is but cannot act as them. Before anything is sent, the server
// end must belong to the running adhibp-sync service process: a process that
// squats on the pipe name gets nothing, not even a secret.
func Call(req Request) (Response, error) {
	name, _ := windows.UTF16PtrFromString(PipeName)
	h, err := windows.CreateFile(name, windows.GENERIC_READ|windows.GENERIC_WRITE, 0, nil, windows.OPEN_EXISTING,
		windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return Response{}, fmt.Errorf("open %s (is %s running?): %w", PipeName, SyncServiceName, err)
	}
	f := os.NewFile(uintptr(h), PipeName)
	defer f.Close()
	if err := verifyPipeServer(h); err != nil {
		return Response{}, err
	}
	if err := WriteMessage(f, req); err != nil {
		return Response{}, err
	}
	var resp Response
	if err := ReadResponse(f, &resp); err != nil {
		return Response{}, err
	}
	return resp, nil
}

// verifyPipeServer checks that the pipe's server process is the one the SCM
// reports for adhibp-sync.
func verifyPipeServer(h windows.Handle) error {
	var serverPID uint32
	if err := windows.GetNamedPipeServerProcessId(h, &serverPID); err != nil {
		return fmt.Errorf("pipe server process: %w", err)
	}
	m, err := windows.OpenSCManager(nil, nil, windows.SC_MANAGER_CONNECT)
	if err != nil {
		return fmt.Errorf("service manager: %w", err)
	}
	defer windows.CloseServiceHandle(m)
	n, _ := windows.UTF16PtrFromString(SyncServiceName)
	sh, err := windows.OpenService(m, n, windows.SERVICE_QUERY_STATUS)
	if err != nil {
		return fmt.Errorf("open %s: %w", SyncServiceName, err)
	}
	defer windows.CloseServiceHandle(sh)
	st, err := (&mgr.Service{Name: SyncServiceName, Handle: sh}).Query()
	if err != nil {
		return fmt.Errorf("query %s: %w", SyncServiceName, err)
	}
	if st.State != svc.Running || st.ProcessId == 0 || st.ProcessId != serverPID {
		return fmt.Errorf("refusing %s: its server (pid %d) is not the running %s service (pid %d)",
			PipeName, serverPID, SyncServiceName, st.ProcessId)
	}
	return nil
}
