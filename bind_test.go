//go:build linux || darwin || windows

package netmon

import (
	"context"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

var errRefused = errors.New("refused by policy")

func loopback(t *testing.T) net.Interface {
	t.Helper()
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Fatal(err)
	}
	for _, ifc := range ifaces {
		if ifc.Flags&(net.FlagLoopback|net.FlagUp) == net.FlagLoopback|net.FlagUp {
			return ifc
		}
	}
	t.Skip("no active loopback interface")
	return net.Interface{}
}

// A dial bound to the loopback interface reaches loopback listeners of
// both families over TCP and UDP; the caller's policy runs first.
func TestBindInterfaceLoopback(t *testing.T) {
	lo := loopback(t)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	bind, err := BindInterface(lo.Name)
	if err != nil {
		t.Fatal(err)
	}
	for _, network := range []string{"tcp4", "tcp6", "udp4", "udp6"} {
		addr := "127.0.0.1:0"
		if network[3] == '6' {
			addr = "[::1]:0"
		}
		var target string
		var lc net.ListenConfig
		if network[0] == 't' {
			ln, err := lc.Listen(ctx, network, addr)
			if err != nil {
				t.Skipf("%s: %v", network, err)
			}
			t.Cleanup(func() { _ = ln.Close() })
			go func() {
				if c, err := ln.Accept(); err == nil {
					_ = c.Close()
				}
			}()
			target = ln.Addr().String()
		} else {
			pc, err := lc.ListenPacket(ctx, network, addr)
			if err != nil {
				t.Skipf("%s: %v", network, err)
			}
			t.Cleanup(func() { _ = pc.Close() })
			target = pc.LocalAddr().String()
		}
		var policy []string
		d := net.Dialer{Control: JoinControls(func(network, _ string, _ syscall.RawConn) error {
			policy = append(policy, network)
			return nil
		}, bind)}
		c, err := d.DialContext(ctx, network, target)
		if err != nil {
			t.Fatalf("%s: %v", network, err)
		}
		_ = c.Close()
		if len(policy) != 1 || policy[0] != network {
			t.Errorf("%s: policy saw %q", network, policy)
		}
	}
	d := net.Dialer{Control: JoinControls(func(string, string, syscall.RawConn) error { return errRefused }, bind)}
	if c, err := d.DialContext(ctx, "tcp4", "127.0.0.1:1"); c != nil || !errors.Is(err, errRefused) {
		t.Fatalf("policy error: %v, %v", c, err)
	}
	if _, err := BindInterface("netmon-missing0"); err == nil {
		t.Fatal("bound a missing interface")
	}
}

func TestJoinControls(t *testing.T) {
	if JoinControls() != nil || JoinControls(nil, nil) != nil {
		t.Fatal("no controls")
	}
	var order []int
	step := func(i int, err error) Control {
		return func(string, string, syscall.RawConn) error {
			order = append(order, i)
			return err
		}
	}
	err := JoinControls(step(1, nil), nil, step(2, errRefused), step(3, nil))("tcp", "", nil)
	if !errors.Is(err, errRefused) || len(order) != 2 || order[1] != 2 {
		t.Fatalf("%v %v", order, err)
	}
}
