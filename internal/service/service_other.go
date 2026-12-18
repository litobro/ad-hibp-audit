//go:build !windows

package service

import (
	"context"
	"errors"
)

var errWindowsOnly = errors.New("the adhibp services run on Windows only")

func runSyncService(options) error  { return errWindowsOnly }
func runAuditService(options) error { return errWindowsOnly }
func runPSOService(options) error   { return errWindowsOnly }

func servePipe(context.Context, string, *Handler, func(string, ...any)) error { return errWindowsOnly }

// secretStore is the non-Windows stand-in: DPAPI does not exist here.
type secretStore struct{}

func newSecretStore(string) SecretStore { return secretStore{} }

func (secretStore) SMTPPassword() (string, error) { return "", errWindowsOnly }
func (secretStore) SetSMTPPassword(string) error  { return errWindowsOnly }
