//go:build !windows

package cli

import "errors"

func runAsService(func() (string, int)) (string, int, error) {
	return "", 1, errors.New("--as-service is only supported on Windows")
}
