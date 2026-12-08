//go:build windows

package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

func daclOf(t *testing.T, path string) string {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	s := sd.String()
	if i := strings.Index(s, "D:"); i >= 0 {
		return s[i:]
	}
	return s
}

func setDACL(t *testing.T, path, sddl string) {
	t.Helper()
	sd, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		t.Fatal(err)
	}
	info := windows.SECURITY_INFORMATION(windows.DACL_SECURITY_INFORMATION)
	if strings.HasPrefix(sddl, "D:P") {
		info |= windows.PROTECTED_DACL_SECURITY_INFORMATION
	} else {
		info |= windows.UNPROTECTED_DACL_SECURITY_INFORMATION
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, info, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func restoreEnv() *env {
	return &env{copyFile: copyFileSync, renameFile: os.Rename, sleep: func(time.Duration) {}, keepSecurity: copySecurity}
}

// TestCopySecurityProtectedDACL: a file with its own protected DACL keeps
// exactly that DACL when a snapshot copy replaces it.
func TestCopySecurityProtectedDACL(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "snap"), filepath.Join(dir, "live")
	for _, p := range []string{src, dst} {
		if err := os.WriteFile(p, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setDACL(t, dst, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;BU)")
	want := daclOf(t, dst)
	if err := restoreEnv().replaceFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if got := daclOf(t, dst); got != want {
		t.Fatalf("DACL after restore = %s, want %s", got, want)
	}
}

// TestCopySecurityInheritedDACL: an unprotected DACL comes back with the
// same explicit ACEs and the folder's inherited ones, none duplicated.
func TestCopySecurityInheritedDACL(t *testing.T) {
	dir := t.TempDir()
	src, dst := filepath.Join(dir, "snap"), filepath.Join(dir, "live")
	for _, p := range []string{src, dst} {
		if err := os.WriteFile(p, []byte(p), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setDACL(t, dst, "D:(A;;FR;;;BU)")
	want := daclOf(t, dst)
	if err := restoreEnv().replaceFile(src, dst); err != nil {
		t.Fatal(err)
	}
	if got := daclOf(t, dst); got != want {
		t.Fatalf("DACL after restore = %s, want %s", got, want)
	}
}
