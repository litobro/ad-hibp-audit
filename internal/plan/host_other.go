//go:build !windows

package plan

import "errors"

// NewHost returns the host implementation; apply only runs on Windows.
func NewHost(root string) (Host, error) {
	return nil, errors.New("plan: apply changes Windows services, user rights and ACLs and runs only on Windows")
}
