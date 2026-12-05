//go:build windows

package service

import (
	"fmt"
	"strings"

	"golang.org/x/sys/windows"
)

// grantSnapshotRead gives the sync gMSA read access to the temporary
// snapshot file before it is renamed over snapshot.json. state\audit grants
// the sync gMSA nothing by inheritance, so this is the only file in that
// folder it can open: it cannot hold audit.db open and lock the audit out.
func grantSnapshotRead(tmp, syncGMSA string) error {
	sam := strings.TrimSuffix(syncGMSA, "$") + "$"
	sid, _, _, err := windows.LookupSID("", sam)
	if err != nil {
		return fmt.Errorf("look up %s: %w", sam, err)
	}
	sd, err := windows.GetNamedSecurityInfo(tmp, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	cur, _, err := sd.DACL()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: windows.GENERIC_READ,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.NO_INHERITANCE,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid)},
	}}, cur)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(tmp, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION, nil, nil, acl, nil)
}
