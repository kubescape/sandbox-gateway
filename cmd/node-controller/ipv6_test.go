package main

import (
	"fmt"
	"syscall"
	"testing"
)

func TestIPv6SupportTellsNoIPv6FromATransientError(t *testing.T) {
	for _, c := range []struct {
		name  string
		errs  []error // one per try; past the end, nil
		ok    bool
		fails bool
		calls int
	}{
		{"supported", nil, true, false, 1},
		{"no IPv6 in the kernel", []error{syscall.EAFNOSUPPORT}, false, false, 1},
		{"no IPv6 protocol", []error{fmt.Errorf("socket: %w", syscall.EPROTONOSUPPORT)}, false, false, 1},
		{"out of descriptors, then fine", []error{syscall.EMFILE, syscall.ENOBUFS}, true, false, 3},
		{"out of memory every time", []error{syscall.ENOMEM, syscall.ENOMEM, syscall.ENOMEM}, false, true, 3},
	} {
		calls := 0
		ok, err := ipv6Support(func() error {
			calls++
			if calls <= len(c.errs) {
				return c.errs[calls-1]
			}
			return nil
		}, 3, 0)
		if ok != c.ok || (err != nil) != c.fails || calls != c.calls {
			t.Errorf("%s: ok=%v err=%v calls=%d, want ok=%v fails=%v calls=%d", c.name, ok, err, calls, c.ok, c.fails, c.calls)
		}
	}
}

func TestThisHostHasIPv6Sockets(t *testing.T) {
	if err := openIPv6Socket(); err != nil {
		t.Skipf("no IPv6 sockets here: %v", err)
	}
}
