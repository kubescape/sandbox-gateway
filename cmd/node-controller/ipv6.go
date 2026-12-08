package main

import (
	"errors"
	"syscall"
	"time"
)

// ipv6Support reports whether the kernel has IPv6 sockets, which Envoy on the same node needs to bind [::].
// Only EAFNOSUPPORT and EPROTONOSUPPORT mean it has none; any other error is retried, then returned.
func ipv6Support(open func() error, tries int, wait time.Duration) (bool, error) {
	var err error
	for i := range tries {
		if i > 0 {
			time.Sleep(wait)
		}
		if err = open(); err == nil {
			return true, nil
		}
		if errors.Is(err, syscall.EAFNOSUPPORT) || errors.Is(err, syscall.EPROTONOSUPPORT) {
			return false, nil
		}
	}
	return false, err
}

// openIPv6Socket opens and closes one IPv6 TCP socket.
func openIPv6Socket() error {
	fd, err := syscall.Socket(syscall.AF_INET6, syscall.SOCK_STREAM, 0)
	if err != nil {
		return err
	}
	return syscall.Close(fd)
}
