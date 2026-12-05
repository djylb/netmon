//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !windows

package netmon

import (
	"errors"
	"fmt"
	"runtime"
)

func notify(chan<- struct{}, NotifyOptions) (func(), error) {
	return nil, fmt.Errorf("netmon: change notifications on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
