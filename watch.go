package netmon

import (
	"context"
	"time"

	"github.com/djylb/timeshim"
)

// DefaultPoll is the polling interval of Watch when WatchOptions.Poll is
// not positive.
const DefaultPoll = 10 * time.Second

// WatchOptions configure Watch. The zero value is ready to use.
type WatchOptions struct {
	// Clock supplies the time; nil means the system clock.
	Clock timeshim.Clock
	// Kick adds the caller's own triggers, for state that the host's
	// notifications do not cover. Closing it disables this trigger;
	// notifications, deadlines and polling continue.
	Kick <-chan struct{}
	// InterfaceRemoved is passed to Notify.
	InterfaceRemoved func(index int)
	// Subscribe replaces Notify as the source of change signals, for
	// example with the change callback of a mobile platform's network
	// API, or with nothing in a test that drives Kick alone. Watch calls
	// it once and calls the returned stop function before returning.
	Subscribe func(c chan<- struct{}, opts NotifyOptions) (stop func(), err error)
	// Poll is the interval of the fallback check, which catches lost
	// or unavailable notifications and detects system sleep; not positive
	// means DefaultPoll.
	Poll time.Duration
}

// Check describes one call of a Watch callback.
type Check struct {
	// Now is the clock's time of the check.
	Now time.Time
	// First is set for the initial check.
	First bool
	// Woke reports that the system slept since the previous check:
	// the wall clock advanced more than the monotonic clock (which
	// stops during sleep) by over a poll interval. Connections and
	// learned paths may be stale even though nothing else changed.
	Woke bool
}

// Watch calls check at once and then after every change notification
// (see Notify), every receive from opts.Kick, every poll interval, and
// at the deadline check returned last (the zero time sets none), until
// ctx is done. Calls are sequential, on the caller's goroutine. A typical
// check reads the state it needs, compares it with the previous reading
// and returns the next time a known deadline (a lease, a lifetime)
// expires. When subscribing fails (see Notify), Watch polls only.
func Watch(ctx context.Context, opts WatchOptions, check func(Check) (next time.Time)) {
	subscribe := opts.Subscribe
	if subscribe == nil {
		subscribe = Notify
	}
	changed := make(chan struct{}, 1)
	// Subscribe before the first check so that no change is missed.
	if stop, err := subscribe(changed, NotifyOptions{InterfaceRemoved: opts.InterfaceRemoved}); err == nil && stop != nil {
		defer stop()
	}
	watch(ctx, opts, changed, check)
}

func watch(ctx context.Context, opts WatchOptions, changed <-chan struct{}, check func(Check) time.Time) {
	clk := opts.Clock
	if clk == nil {
		clk = timeshim.Real
	}
	poll := opts.Poll
	if poll <= 0 {
		poll = DefaultPoll
	}
	if ctx.Err() != nil {
		return
	}
	now := clk.Now()
	next := check(Check{Now: now, First: true})
	ticker := timeshim.NewTicker(clk, poll)
	defer ticker.Stop()
	deadline := timeshim.NewTimer(clk, poll)
	defer deadline.Stop()
	kick := opts.Kick
	for {
		var due <-chan time.Time
		if !next.IsZero() {
			deadline.ResetAt(next)
			due = deadline.C
		} else {
			deadline.Stop()
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		case <-due:
		case _, open := <-changed:
			if !open {
				changed = nil
				continue
			}
		case _, open := <-kick:
			if !open {
				kick = nil
				continue
			}
		}
		if ctx.Err() != nil {
			return
		}
		prev := now
		now = clk.Now()
		next = check(Check{Now: now, Woke: woke(now.Round(0).Sub(prev.Round(0)), now.Sub(prev), poll)})
	}
}

// woke reports a system sleep between two readings of the clock: the
// wall clock advanced more than the monotonic clock by over tick.
func woke(wall, mono, tick time.Duration) bool { return wall-mono > tick }
