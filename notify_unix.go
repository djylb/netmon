//go:build linux || darwin || dragonfly || freebsd || netbsd || openbsd

package netmon

import (
	"errors"
	"sync"
	"syscall"
)

// watchSocket reads a routing socket and signals c for each message that
// changed reports (each one when changed is nil). A read error ends the
// reader after a last signal. Closing a blocked socket
// from another thread need not wake the reader, so a receive timeout lets
// it observe stop and close its own descriptor.
func watchSocket(c chan<- struct{}, fd int, read func(int, []byte) (int, error), changed func([]byte) bool) (func(), error) {
	tv := syscall.NsecToTimeval(recvWake.Nanoseconds())
	if err := syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv); err != nil {
		_ = syscall.Close(fd)
		return nil, err
	}
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		defer func() { _ = syscall.Close(fd) }()
		buf := make([]byte, 1<<16)
		for {
			select {
			case <-quit:
				return
			default:
			}
			n, err := read(fd, buf)
			switch {
			case err == nil:
				if changed == nil || changed(buf[:n]) {
					signal(c)
				}
			case errors.Is(err, syscall.ENOBUFS):
				signal(c) // messages were lost: compare anyway
			case errors.Is(err, syscall.EAGAIN), errors.Is(err, syscall.EINTR):
			default:
				signal(c) // the notifier ends: compare once more
				return
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() { close(quit) })
		<-done
	}, nil
}
