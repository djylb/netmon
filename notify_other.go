//go:build !linux && !darwin && !windows

package netmon

import (
	"errors"
	"fmt"
	"runtime"
)

func notify(chan<- struct{}, NotifyOptions) (func(), error) {
	return nil, fmt.Errorf("netmon: change notifications on %s: %w", runtime.GOOS, errors.ErrUnsupported)
}
