package netmon

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
)

func TestWatchTriggers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		clk := timeshim.NewFake(time.Unix(1700000000, 0))
		start := clk.Now()
		kick := make(chan struct{}, 1)
		checks := make(chan Check, 8)
		var deadline time.Time
		done := make(chan struct{})
		go func() {
			defer close(done)
			watch(t.Context(), WatchOptions{Clock: clk, Kick: kick, Poll: time.Minute}, nil, func(c Check) time.Time {
				checks <- c
				return deadline
			})
		}()
		expect := func(step string, at time.Time, first bool) {
			t.Helper()
			synctest.Wait()
			select {
			case c := <-checks:
				if !c.Now.Equal(at) || c.First != first || c.Woke {
					t.Fatalf("%s: check %+v, want at %v", step, c, at)
				}
			default:
				t.Fatalf("%s: no check", step)
			}
			select {
			case c := <-checks:
				t.Fatalf("%s: extra check %+v", step, c)
			default:
			}
		}
		expect("initial", start, true)

		clk.Advance(time.Second)
		kick <- struct{}{}
		expect("kick", start.Add(time.Second), false)

		deadline = start.Add(10 * time.Second) // returned by the next check
		kick <- struct{}{}
		expect("kick setting a deadline", start.Add(time.Second), false)
		deadline = time.Time{}
		clk.AdvanceTo(start.Add(10 * time.Second))
		expect("deadline", start.Add(10*time.Second), false)

		clk.AdvanceTo(start.Add(time.Minute))
		expect("poll", start.Add(time.Minute), false)
	})
}

func TestWatchStops(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		calls, stopped := 0, false
		done := make(chan struct{})
		go func() {
			defer close(done)
			subscribe := func(chan<- struct{}, NotifyOptions) (func(), error) { return func() { stopped = true }, nil }
			Watch(ctx, WatchOptions{Clock: timeshim.NewFake(time.Unix(0, 0)), Subscribe: subscribe}, func(Check) time.Time {
				calls++
				return time.Time{}
			})
		}()
		synctest.Wait()
		cancel()
		<-done
		if calls != 1 || !stopped {
			t.Fatalf("%d checks, stopped %v", calls, stopped)
		}
	})
}

func TestWoke(t *testing.T) {
	const tick = 10 * time.Second
	for _, c := range []struct {
		wall, mono time.Duration
		want       bool
	}{
		{tick, tick, false},
		{tick + tick/2, tick, false},
		{3 * tick, tick, true},
		{tick, 3 * tick, false}, // the wall clock was set back
	} {
		if got := woke(c.wall, c.mono, tick); got != c.want {
			t.Errorf("woke(%v, %v) = %v", c.wall, c.mono, got)
		}
	}
}
