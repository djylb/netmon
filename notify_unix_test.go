//go:build linux || darwin

package netmon

import (
	"context"
	"io"
	"syscall"
	"testing"
	"time"
)

func TestWatchSocket(t *testing.T) {
	fd, err := syscall.Socketpair(syscall.AF_UNIX, syscall.SOCK_STREAM, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = syscall.Close(fd[1]) })
	c := make(chan struct{}, 4)
	finished := make(chan struct{})
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	var reads int
	stop, err := watchSocket(c, fd[0], func(_ int, b []byte) (int, error) {
		reads++
		switch reads {
		case 1:
			return 0, syscall.EINTR
		case 2:
			return 0, syscall.EAGAIN
		case 3:
			return 0, syscall.ENOBUFS
		case 4:
			b[0] = 'x'
			return 1, nil
		case 5:
			b[0] = 'r'
			return 1, nil
		default:
			close(finished)
			return 0, io.EOF
		}
	}, func(b []byte) bool { return len(b) == 1 && b[0] == 'r' })
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-finished:
	case <-ctx.Done():
		t.Fatal("reader did not finish after the scripted events")
	}
	stop()
	stop()
	if n := len(c); n != 3 {
		t.Fatalf("got %d signals, want one for ENOBUFS, one for a change and one at the end", n)
	}
}

// A notifier stops promptly while its reader is blocked.
func TestNotifyStop(t *testing.T) {
	c := make(chan struct{}, 1)
	stop, err := Notify(c, NotifyOptions{InterfaceRemoved: func(int) {}})
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	stop()
	if d := time.Since(start); d > 5*recvWake {
		t.Fatalf("stop took %v", d)
	}
}
