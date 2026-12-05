//go:build !linux && !darwin && !windows

package netmon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

func lookup(ctx context.Context, dst netip.Addr, _ int, opts LookupOptions) (Path, error) {
	return Path{Source: probeSource(ctx, dst, opts.Control)}, nil
}

func readRoutes() ([]Route, []DefaultRoute, error) { return nil, nil, errors.ErrUnsupported }

func addressDetails(time.Time, []net.Interface) ([]AddressInfo, error) {
	return nil, errors.ErrUnsupported
}
