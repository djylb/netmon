//go:build linux || darwin || windows

package netmon

import (
	"testing"
	"time"
)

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
