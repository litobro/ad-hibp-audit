//go:build !windows

package ad

import (
	"context"
	"errors"
)

func locateNearest(context.Context, string) (string, error) {
	return "", errors.New("the DC locator is available on Windows only")
}
