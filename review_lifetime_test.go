//go:build linux || windows

package netmon

import (
	"testing"
	"time"
)

func FuzzReviewRemainingLifetime(f *testing.F) {
	for _, seconds := range []uint32{0, 1, 2, 60, 3600, 1 << 31, 1<<32 - 2, 1<<32 - 1} {
		f.Add(seconds, uint32(0))
	}
	f.Fuzz(func(t *testing.T, seconds, offset uint32) {
		now := time.Unix(1700000000+int64(offset%86400), 0)
		got := remaining(now, seconds)
		if !got.Known {
			t.Fatal("kernel lifetime must be known")
		}
		if seconds == 1<<32-1 {
			if !got.Until.IsZero() || got.Expired(now) {
				t.Fatal("infinite lifetime was changed")
			}
			return
		}
		want := time.Duration(0)
		if seconds > 0 {
			want = time.Duration(seconds-1) * time.Second
		}
		if got.Until.Sub(now) != want || got.Expired(now) != (want == 0) {
			t.Fatalf("lifetime seconds=%d: %+v", seconds, got)
		}
	})
}
