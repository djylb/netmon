package netmon

import (
	"context"
	"testing"
	"testing/synctest"
	"time"

	"github.com/djylb/timeshim"
)

// A closed optional trigger means that its producer has stopped. It must
// not repeatedly run a potentially expensive host-state refresh.
func TestReviewWatchClosedTriggers(t *testing.T) {
	for _, trigger := range []string{"kick", "changed"} {
		t.Run(trigger, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				ctx, cancel := context.WithCancel(t.Context())
				defer cancel()
				clk := timeshim.NewFake(time.Unix(1700000000, 0))
				c := make(chan struct{})
				close(c)
				opts := WatchOptions{Clock: clk, Poll: time.Minute}
				var changed <-chan struct{}
				if trigger == "kick" {
					opts.Kick = c
				} else {
					changed = c
				}
				checks := make(chan Check)
				done := make(chan struct{})
				go func() {
					defer close(done)
					watch(ctx, opts, changed, func(c Check) time.Time {
						select {
						case checks <- c:
						case <-ctx.Done():
						}
						return time.Time{}
					})
				}()
				if c := <-checks; !c.First {
					t.Error("missing initial check")
				}
				synctest.Wait()
				select {
				case <-checks:
					t.Error("closed trigger generated an additional check without a clock advance")
				default:
				}
				clk.Advance(time.Minute)
				synctest.Wait()
				select {
				case c := <-checks:
					if c.First || !c.Now.Equal(clk.Now()) {
						t.Errorf("poll check = %+v", c)
					}
				default:
					t.Error("closing the trigger disabled fallback polling")
				}
				cancel()
				<-done
			})
		})
	}
}

// This measures ordinary live triggers, without closing a channel or
// advancing the clock. Compare the same harness on the original source.
func BenchmarkReviewWatchKick(b *testing.B) {
	ctx, cancel := context.WithCancel(context.Background())
	kick := make(chan struct{})
	checked := make(chan struct{})
	done := make(chan struct{})
	clk := timeshim.NewFake(time.Unix(1700000000, 0))
	go func() {
		defer close(done)
		watch(ctx, WatchOptions{Clock: clk, Poll: time.Hour, Kick: kick}, nil, func(Check) time.Time {
			checked <- struct{}{}
			return time.Time{}
		})
	}()
	<-checked
	b.ReportAllocs()
	b.ResetTimer()
	for b.Loop() {
		kick <- struct{}{}
		<-checked
	}
	b.StopTimer()
	cancel()
	<-done
}
