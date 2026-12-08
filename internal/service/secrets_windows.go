//go:build windows

package service

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dpapiEntropy binds the blob to this use; it is not a secret.
var dpapiEntropy = []byte("adhibp smtp password v1")

// secretStore keeps the SMTP password in state\smtp.secret, encrypted with
// DPAPI in user scope: only the identity that wrote it (the sync gMSA, with
// its profile loaded by the SCM) can decrypt it.
type secretStore struct{ path string }

func newSecretStore(path string) SecretStore { return &secretStore{path: path} }

func blobOf(b []byte) *windows.DataBlob {
	if len(b) == 0 {
		return &windows.DataBlob{}
	}
	return &windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

func takeBlob(out *windows.DataBlob) []byte {
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data)))
	b := make([]byte, out.Size)
	copy(b, unsafe.Slice(out.Data, out.Size))
	clear(unsafe.Slice(out.Data, out.Size))
	return b
}

// SetSMTPPassword encrypts pw and replaces the secret file atomically.
func (s *secretStore) SetSMTPPassword(pw string) error {
	plain := []byte(pw)
	defer clear(plain)
	var out windows.DataBlob
	if err := windows.CryptProtectData(blobOf(plain), nil, blobOf(dpapiEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return fmt.Errorf("CryptProtectData: %w", err)
	}
	enc := takeBlob(&out)
	if err := os.MkdirAll(filepath.Dir(s.path), 0o750); err != nil {
		return err
	}
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, enc, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, s.path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// SMTPPassword decrypts the stored password.
func (s *secretStore) SMTPPassword() (string, error) {
	enc, err := os.ReadFile(s.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return "", errors.New("no SMTP password set (adhibp secrets set smtp)")
		}
		return "", err
	}
	var out windows.DataBlob
	if err := windows.CryptUnprotectData(blobOf(enc), nil, blobOf(dpapiEntropy), 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out); err != nil {
		return "", fmt.Errorf("CryptUnprotectData: %w", err)
	}
	plain := takeBlob(&out)
	defer clear(plain)
	return string(plain), nil
}
