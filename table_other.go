//go:build !linux && !darwin && !dragonfly && !freebsd && !netbsd && !openbsd && !windows

package netmon

import "errors"

func readRoutes(_ bool) ([]Route, []DefaultRoute, error) { return nil, nil, errors.ErrUnsupported }
