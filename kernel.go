//go:build linux || windows

package netmon

import (
	"net"
	"time"
)

// remaining converts a kernel count of whole remaining seconds. Kernels
// round, so the lower bound is used: an observation never extends a lease.
func remaining(now time.Time, seconds uint32) Lifetime {
	switch seconds {
	case 0:
		return Lifetime{Known: true, Until: now}
	case 1<<32 - 1:
		return Lifetime{Known: true}
	default:
		return Lifetime{Known: true, Until: now.Add(time.Duration(seconds-1) * time.Second)}
	}
}

func wantedIndexes(ifaces []net.Interface) map[int]bool {
	wanted := make(map[int]bool, len(ifaces))
	for _, ifc := range ifaces {
		wanted[ifc.Index] = true
	}
	return wanted
}
