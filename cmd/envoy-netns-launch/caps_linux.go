package main

import (
	"errors"
	"os"
	"runtime"

	"golang.org/x/sys/unix"
)

// Capabilities are per thread: raise them, check them and exec on the same one.
func init() { runtime.LockOSThread() }

// raiseSysAdmin leaves CAP_SYS_ADMIN, and nothing else, permitted, effective, inheritable and ambient.
func raiseSysAdmin() error {
	hdr := unix.CapUserHeader{Version: unix.LINUX_CAPABILITY_VERSION_3}
	var data [2]unix.CapUserData
	if err := unix.Capget(&hdr, &data[0]); err != nil {
		return err
	}
	const bit = uint32(1) << capSysAdmin
	if data[0].Permitted&bit == 0 {
		return errors.New("not permitted")
	}
	data = [2]unix.CapUserData{{Effective: bit, Permitted: bit, Inheritable: bit}}
	if err := unix.Capset(&hdr, &data[0]); err != nil {
		return err
	}
	if err := unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0); err != nil {
		return err
	}
	return unix.Prctl(unix.PR_CAP_AMBIENT, unix.PR_CAP_AMBIENT_RAISE, capSysAdmin, 0, 0)
}

func threadStatus() (string, error) {
	b, err := os.ReadFile("/proc/thread-self/status")
	return string(b), err
}
