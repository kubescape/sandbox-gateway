// Command netnsconnector is the netns job's stand-in for node-agent's connector: it answers the
// shim's protocol from a file of connections instead of node-agent's conns map.
//
// Each line of -conns is "<pod ip:port> <destination ip:port>"; port 0 matches any pod port.
// A request "socket <pod ip:port>[ <listener port>]" for a listed connection, on -listener if it names one,
// gets a socket made in the namespace <-links>/<pod ip>, already connecting to the destination, passed
// with SCM_RIGHTS; anything else gets "err <errno>". With -no-listener a listener port gets EINVAL, as
// node-agent's connector before it took one. "check" gets "ok". Only peers with uid -peer-uid are served.
package main

import (
	"bufio"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

func main() {
	listen := flag.String("listen", "/run/kubescape-sandbox-connector/connector.sock", "socket to serve")
	conns := flag.String("conns", "/etc/netns/conns", "the connections, one per line")
	links := flag.String("links", "/run/kubescape-sandbox/netns", "a link per pod address to its network namespace")
	peerUID := flag.Int("peer-uid", 101, "the only uid served")
	flag.IntVar(&listenerPort, "listener", 18443, "the gateway listener port a request may name")
	flag.BoolVar(&noListener, "no-listener", false, "refuse a request that names a listener port with EINVAL")
	gid := flag.Int("gid", 101, "group of the socket")
	flag.Parse()

	_ = os.Remove(*listen)
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: *listen, Net: "unix"})
	if err != nil {
		log.Fatal(err)
	}
	if err := os.Chown(*listen, 0, *gid); err != nil {
		log.Fatal(err)
	}
	if err := os.Chmod(*listen, 0o660); err != nil {
		log.Fatal(err)
	}
	log.Printf("netnsconnector: serving %s", *listen)
	for {
		c, err := ln.AcceptUnix()
		if err != nil {
			log.Fatal(err)
		}
		go serve(c, *conns, *links, *peerUID)
	}
}

var (
	listenerPort int
	noListener   bool
)

func serve(c *net.UnixConn, connsFile, links string, peerUID int) {
	defer func() { _ = c.Close() }()
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return
	}
	req := strings.TrimSuffix(line, "\n")
	fd, dst, err := answer(c, req, connsFile, links, peerUID)
	if err == nil && fd < 0 {
		_, _ = fmt.Fprint(c, "ok\n")
		return
	}
	if err != nil {
		var en unix.Errno
		if !errors.As(err, &en) {
			en = unix.EPERM
		}
		log.Printf("netnsconnector: %q: %v", req, err)
		_, _ = fmt.Fprintf(c, "err %d\n", int(en))
		return
	}
	defer func() { _ = unix.Close(fd) }()
	log.Printf("netnsconnector: %q: ok %s", req, dst)
	_, _, _ = c.WriteMsgUnix([]byte("ok "+dst.String()+"\n"), unix.UnixRights(fd), nil)
}

func answer(c *net.UnixConn, req, connsFile, links string, peerUID int) (int, netip.AddrPort, error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return -1, netip.AddrPort{}, err
	}
	var cred *unix.Ucred
	_ = raw.Control(func(fd uintptr) { cred, err = unix.GetsockoptUcred(int(fd), unix.SOL_SOCKET, unix.SO_PEERCRED) })
	if err != nil || int(cred.Uid) != peerUID {
		return -1, netip.AddrPort{}, unix.EACCES
	}
	if req == "check" {
		return -1, netip.AddrPort{}, nil
	}
	key, ok := strings.CutPrefix(req, "socket ")
	key, listener, hasListener := strings.Cut(key, " ")
	src, err := netip.ParseAddrPort(key)
	if !ok || err != nil || (hasListener && noListener) {
		return -1, netip.AddrPort{}, unix.EINVAL
	}
	if hasListener && listener != strconv.Itoa(listenerPort) {
		return -1, netip.AddrPort{}, unix.EPERM
	}
	dst, ok := lookup(connsFile, src)
	if !ok {
		return -1, netip.AddrPort{}, unix.EPERM
	}
	fd, err := socketIn(filepath.Join(links, src.Addr().Unmap().String()), dst)
	return fd, dst, err
}

func lookup(file string, src netip.AddrPort) (netip.AddrPort, bool) {
	b, err := os.ReadFile(file)
	if err != nil {
		return netip.AddrPort{}, false
	}
	for _, l := range strings.Split(string(b), "\n") {
		k, v, _ := strings.Cut(strings.TrimSpace(l), " ")
		kp, err1 := netip.ParseAddrPort(k)
		vp, err2 := netip.ParseAddrPort(v)
		if err1 == nil && err2 == nil && kp.Addr() == src.Addr().Unmap() && (kp.Port() == 0 || kp.Port() == src.Port()) {
			return vp, true
		}
	}
	return netip.AddrPort{}, false
}

// socketIn makes a socket in the namespace at path and starts its connect to dst.
func socketIn(path string, dst netip.AddrPort) (int, error) {
	family := unix.AF_INET6
	var sa unix.Sockaddr = &unix.SockaddrInet6{Port: int(dst.Port()), Addr: dst.Addr().As16()}
	if dst.Addr().Is4() {
		family, sa = unix.AF_INET, &unix.SockaddrInet4{Port: int(dst.Port()), Addr: dst.Addr().As4()}
	}
	runtime.LockOSThread()
	self, err := unix.Open("/proc/thread-self/ns/net", unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		return -1, err
	}
	defer func() { _ = unix.Close(self) }()
	target, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC, 0)
	if err != nil {
		runtime.UnlockOSThread()
		return -1, err
	}
	defer func() { _ = unix.Close(target) }()
	if err := unix.Setns(target, unix.CLONE_NEWNET); err != nil {
		runtime.UnlockOSThread()
		return -1, err
	}
	fd, serr := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err := unix.Setns(self, unix.CLONE_NEWNET); err != nil {
		if serr == nil {
			_ = unix.Close(fd)
		}
		return -1, err // the thread stays locked and exits with the goroutine
	}
	runtime.UnlockOSThread()
	if serr != nil {
		return -1, serr
	}
	if err := unix.Connect(fd, sa); err != nil && !errors.Is(err, unix.EINPROGRESS) {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}
