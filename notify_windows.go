//go:build windows

package netmon

import (
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

var (
	procNotifyAddrChange   = iphlpapi.NewProc("NotifyUnicastIpAddressChange")
	procNotifyRouteChange  = iphlpapi.NewProc("NotifyRouteChange2")
	procNotifyIfaceChange  = iphlpapi.NewProc("NotifyIpInterfaceChange")
	procCancelChangeNotify = iphlpapi.NewProc("CancelMibChangeNotify2")
	procCreateEvent        = syscall.NewLazyDLL("kernel32.dll").NewProc("CreateEventW")
	procSetEvent           = syscall.NewLazyDLL("kernel32.dll").NewProc("SetEvent")
)

// changeCallback sets the event handle passed as the caller context. The
// callbacks run on system threads, so they only set the event; Go code
// waits for it. Windows limits the number of callbacks: create it once,
// on first use.
var changeCallback = sync.OnceValue(func() uintptr {
	return syscall.NewCallback(func(event, _, _ uintptr) uintptr {
		_, _, _ = procSetEvent.Call(event)
		return 0
	})
})

// notify registers IP Helper callbacks for address, route and interface
// changes of both families.
func notify(c chan<- struct{}, _ NotifyOptions) (func(), error) {
	r, _, callErr := procCreateEvent.Call(0, 0, 0, 0) // auto-reset, not signaled
	if r == 0 {
		return nil, os.NewSyscallError("CreateEventW", callErr)
	}
	event := syscall.Handle(r)
	var handles []uintptr
	var registerErr error
	for _, p := range []*syscall.LazyProc{procNotifyAddrChange, procNotifyRouteChange, procNotifyIfaceChange} {
		var handle uintptr
		ret, _, _ := p.Call(syscall.AF_UNSPEC, changeCallback(), r, 0, uintptr(unsafe.Pointer(&handle))) //nolint:gosec // G103: the API writes the notification handle.
		if ret != 0 {
			registerErr = os.NewSyscallError(p.Name, syscall.Errno(ret))
			continue
		}
		handles = append(handles, handle)
	}
	cancel := func() {
		for _, handle := range handles {
			_, _, _ = procCancelChangeNotify.Call(handle)
		}
		_ = syscall.CloseHandle(event)
	}
	if registerErr != nil {
		cancel()
		return nil, registerErr
	}
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		for {
			select {
			case <-quit:
				return
			default:
			}
			result, err := syscall.WaitForSingleObject(event, uint32(recvWake/time.Millisecond))
			if err != nil {
				signal(c) // the notifier ends: compare once more
				return
			}
			if result == syscall.WAIT_OBJECT_0 {
				select {
				case <-quit:
					return
				default:
				}
				signal(c)
			}
		}
	}()
	var once sync.Once
	return func() {
		once.Do(func() {
			close(quit)
			_, _, _ = procSetEvent.Call(r)
			<-done
			cancel()
		})
		<-done
	}, nil
}
