package netmon

import (
	"net"
	"testing"
)

func TestInterfaceNamerListsOnce(t *testing.T) {
	calls := 0
	name := interfaceNamer(func() ([]net.Interface, error) {
		calls++
		return []net.Interface{{Index: 1, Name: "lo"}, {Index: 2, Name: "eth0"}}, nil
	})
	if calls != 0 {
		t.Fatalf("listed before any lookup: %d", calls)
	}
	for range 3 {
		for _, c := range []struct {
			index int
			want  string
		}{{1, "lo"}, {2, "eth0"}, {3, ""}, {0, ""}} {
			if got := name(c.index); got != c.want {
				t.Fatalf("name(%d) = %q, want %q", c.index, got, c.want)
			}
		}
	}
	if calls != 1 {
		t.Fatalf("listed %d times, want 1", calls)
	}
}
