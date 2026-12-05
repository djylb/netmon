//go:build !linux && !darwin && !windows

package netmon

import (
	"errors"
	"fmt"
	"runtime"
)

func bindInterface(string) (Control, error) {
	return nil, fmt.Errorf("netmon: binding to an interface on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
