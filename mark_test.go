package netmon

import (
	"context"
	"errors"
	"net"
	"runtime"
	"syscall"
	"testing"
)

func TestMark(t *testing.T) {
	if Mark(0) != nil {
		t.Fatal("Mark(0) is not nil")
	}
	var lc net.ListenConfig
	pc, err := lc.ListenPacket(t.Context(), "udp4", "127.0.0.1:0")
	if err != nil {
		t.Skip(err)
	}
	defer func() { _ = pc.Close() }()
	d := net.Dialer{Control: Mark(0x40)}
	c, err := d.DialContext(context.Background(), "udp4", pc.LocalAddr().String())
	switch {
	case runtime.GOOS != "linux":
		if !errors.Is(err, errors.ErrUnsupported) {
			t.Fatalf("mark on %s: %v", runtime.GOOS, err)
		}
	case errors.Is(err, syscall.EPERM):
		t.Log("no CAP_NET_ADMIN: the mark is refused")
	case err != nil:
		t.Fatal(err)
	default:
		_ = c.Close()
	}
}
