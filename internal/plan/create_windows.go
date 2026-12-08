//go:build windows

package plan

import (
	"fmt"

	"golang.org/x/sys/windows"
)

// adminOwnerSD names BUILTIN\Administrators as owner and carries no DACL,
// so the new file inherits its DACL from the folder. An elevated
// administrator may set this owner without SeRestorePrivilege, because
// the Administrators group in its token carries SE_GROUP_OWNER.
const adminOwnerSD = "O:BA"

// createGuarded creates path with CREATE_NEW and owner Administrators and
// returns the open handle (shared for read and write, never for delete).
func createGuarded(path string, access uint32) (windows.Handle, error) {
	sd, err := windows.SecurityDescriptorFromString(adminOwnerSD)
	if err != nil {
		return 0, err
	}
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	hd, err := windows.CreateFile(p, access, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE, securityAttributes(sd),
		windows.CREATE_NEW, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return 0, fmt.Errorf("create %s owned by Administrators: %w", path, err)
	}
	return hd, nil
}

// createAdminOwned creates an empty file owned by Administrators.
func createAdminOwned(path string) error {
	hd, err := createGuarded(path, windows.GENERIC_WRITE)
	if err != nil {
		return err
	}
	return windows.CloseHandle(hd)
}
