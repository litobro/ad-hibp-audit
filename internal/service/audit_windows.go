//go:build windows

package service

import "context"

// runAuditService runs one audit and stops (design section 6.3). The service
// reads its own gMSA password over LDAPS with Windows sign-in; see
// AuditService.openReplicator.
func runAuditService(o options) error {
	return runUnderSCM(AuditServiceName, func(ctx context.Context) error {
		return runAudit(ctx, o)
	})
}
