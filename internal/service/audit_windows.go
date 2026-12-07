//go:build windows

package service

import (
	"context"

	"golang.org/x/sys/windows"
)

// runAuditService runs one audit and stops (design section 6.3). The service
// reads its own gMSA password over LDAPS with Windows sign-in; see
// AuditService.openReplicator.
func runAuditService(o options) error {
	// No Windows Error Reporting fault dialog or critical-error box for this
	// process. With GOTRACEBACK neither crash nor wer (RunOnce refuses
	// those), the Go runtime prints a traceback and exits on a panic or
	// fatal signal rather than raising the fault to WER.
	windows.SetErrorMode(windows.SEM_FAILCRITICALERRORS | windows.SEM_NOGPFAULTERRORBOX)
	lg := serviceLog(o.root, "audit")
	defer lg.Close()
	o.logf = lg.Printf
	o.guard = newStopGuard(o.root, "audit", lg.Printf)
	return runUnderSCM(AuditServiceName, o.guard, lg.Printf, func(ctx context.Context) error {
		return runAudit(ctx, o)
	})
}
