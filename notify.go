package netmon

import "time"

// recvWake bounds how long an event reader blocks before it checks
// whether it was stopped.
const recvWake = 500 * time.Millisecond

// NotifyOptions configure Notify. The zero value is ready to use.
type NotifyOptions struct {
	// InterfaceRemoved, if set, is called with the index of each
	// interface the kernel deletes, before the matching signal on c, so a
	// caller can tell a replacement that reuses the index from the
	// original. Only Linux reports deletions. It runs on the notifier's
	// goroutine and must not block.
	InterfaceRemoved func(index int)
}

// Notify signals c after each change of the host's interfaces, addresses
// or routes, until the returned stop function is called. Sends do not block: a change while c
// is full is merged into the pending signal, so give c a buffer of one
// and re-read the state after each receive. Bursts may produce extra
// signals, and a lost kernel notification produces one, so a signal means
// "compare again", not "something changed".
//
// Notify returns an error wrapping errors.ErrUnsupported on platforms
// without change notifications (other than Linux, macOS, Windows and the
// BSDs), and an error where the system denies the subscription (Android 11
// and later to ordinary apps); poll there instead, as Watch does. Stop waits for the notifier to end
// and may be called more than once.
func Notify(c chan<- struct{}, opts NotifyOptions) (func(), error) {
	return notify(c, opts)
}

func signal(c chan<- struct{}) {
	select {
	case c <- struct{}{}:
	default:
	}
}
