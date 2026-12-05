//go:build !linux && !darwin && !windows

package netmon

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"time"
)

// lookup reports the source address only: the route lookup is implemented
// for Linux, macOS and Windows.
func lookup(ctx context.Context, dst netip.Addr, _ int, opts LookupOptions) (Path, error) {
	return Path{Source: probeSource(ctx, dst, opts.Control)}, nil
}

func addressDetails(time.Time, []net.Interface) ([]AddressInfo, error) {
	return nil, errors.ErrUnsupported
}
