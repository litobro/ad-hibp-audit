//go:build !windows

package ad

import (
	"context"
	"errors"
)

func locateNearest(context.Context, string) (LocatedDC, error) {
	return LocatedDC{}, errors.New("the DC locator is available on Windows only")
}
