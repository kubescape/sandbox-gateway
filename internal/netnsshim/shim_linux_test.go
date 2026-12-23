// Package netnsshim tests build/envoy/netns-shim, the LD_PRELOAD shim Envoy runs with for upstream
// connections from a pod's network namespace: a client makes Envoy's calls against a fake connector.
package netnsshim

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// build compiles the shim and the client, or skips without a C compiler (fails under CI).
func build(t *testing.T) (shim, client string) {
	t.Helper()
	cc, err := exec.LookPath("cc")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("no C compiler")
		}
		t.Skip("no C compiler")
	}
	dir := t.TempDir()
	shim, client = filepath.Join(dir, "libnetns_shim.so"), filepath.Join(dir, "client")
	for _, args := range [][]string{
		{"-shared", "-fPIC", "-O2", "-Wall", "-Wextra", "-Werror", "-o", shim, "../../build/envoy/netns-shim/netns_shim.c", "-ldl", "-lpthread"},
		{"-O2", "-Wall", "-o", client, "testdata/client.c"},
	} {
		if out, err := exec.Command(cc, args...).CombinedOutput(); err != nil {
			t.Fatalf("cc %v: %v\n%s", args, err, out)
		}
	}
	return shim, client
}

// echo answers "ping" with the address it saw, on 127.0.0.1 or ::1.
func echo(t *testing.T, network, addr string) string {
	t.Helper()
	ln, err := net.Listen(network, addr)
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("%s: %v", addr, err)
		}
		t.Skipf("%s: %v", addr, err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func() {
				defer func() { _ = c.Close() }()
				if _, err := bufio.NewReader(c).ReadString('\n'); err == nil {
					_, _ = fmt.Fprintf(c, "peer\n")
				}
			}()
		}
	}()
	return ln.Addr().String()
}

// connector is a fake connector: the key picks the answer.
type connector struct {
	t          *testing.T
	path       string
	dst4, dst6 string
	requests   chan string
	ln         *net.UnixListener
}

func newConnector(t *testing.T, dst4, dst6 string) *connector {
	c := &connector{t: t, path: filepath.Join(t.TempDir(), "connector.sock"), dst4: dst4, dst6: dst6, requests: make(chan string, 16)}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: c.path, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	c.ln = ln
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			conn, err := ln.AcceptUnix()
			if err != nil {
				return
			}
			go c.serve(conn)
		}
	}()
	return c
}

// dial makes a non-blocking socket connecting to dst, as the connector hands it out.
func dial(dst string) (int, error) {
	ap, err := net.ResolveTCPAddr("tcp", dst)
	if err != nil {
		return -1, err
	}
	family, sa := unix.AF_INET, unix.Sockaddr(&unix.SockaddrInet4{Port: ap.Port})
	if ip4 := ap.IP.To4(); ip4 != nil {
		copy(sa.(*unix.SockaddrInet4).Addr[:], ip4)
	} else {
		family = unix.AF_INET6
		s6 := &unix.SockaddrInet6{Port: ap.Port}
		copy(s6.Addr[:], ap.IP.To16())
		sa = s6
	}
	fd, err := unix.Socket(family, unix.SOCK_STREAM|unix.SOCK_NONBLOCK|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		return -1, err
	}
	if err := unix.Connect(fd, sa); err != nil && err != unix.EINPROGRESS {
		_ = unix.Close(fd)
		return -1, err
	}
	return fd, nil
}

func (c *connector) serve(conn *net.UnixConn) {
	defer func() { _ = conn.Close() }()
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil {
		return
	}
	key := strings.TrimPrefix(strings.TrimSuffix(line, "\n"), "socket ")
	c.requests <- line
	if addr, listener, ok := strings.Cut(key, " "); ok {
		switch {
		case listener != "18443":
			_, _ = conn.Write([]byte("err 1\n"))
			return
		case addr == "10.0.0.2:4022":
			_, _ = conn.Write([]byte("err 22\n")) // a connector that takes no listener port
			return
		}
		key = addr
	}
	reply := func(msg, dst string) {
		var oob []byte
		if dst != "" {
			fd, err := dial(dst)
			if err != nil {
				c.t.Errorf("connector dial %s: %v", dst, err)
				return
			}
			defer func() { _ = unix.Close(fd) }()
			oob = unix.UnixRights(fd)
		}
		_, _, _ = conn.WriteMsgUnix([]byte(msg), oob, nil)
	}
	switch key {
	case "10.0.0.2:4001":
		reply("ok "+c.dst4+"\n", c.dst4)
	case "[fd00::2]:4001":
		reply("ok "+c.dst6+"\n", c.dst6)
	case "10.0.0.2:4013":
		reply("err 13\n", "")
	case "10.0.0.2:4002":
		reply("ok "+c.dst4+"\n", "") // no fd
	case "10.0.0.2:4003":
		reply("ok "+c.dst6+"\n", c.dst4) // claims IPv6, hands IPv4
	case "10.0.0.2:4022":
		reply("ok "+c.dst4+"\n", c.dst4)
	case "10.0.0.2:4004":
		time.Sleep(4 * time.Second) // never answers in time
	default:
		reply("err 1\n", "")
	}
}

func run(t *testing.T, shim, client, connector string, args ...string) string {
	t.Helper()
	cmd := exec.Command(client, args...)
	cmd.Env = []string{"LD_PRELOAD=" + shim, "NETNS_SHIM_PREFIX=/run/virtual/netns", "NETNS_SHIM_CONNECTOR=" + connector}
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("client %v: %v\n%s", args, err, out)
	}
	return strings.TrimSpace(string(out))
}

func TestShim(t *testing.T) {
	shim, client := build(t)
	dst4 := echo(t, "tcp4", "127.0.0.1:0")
	dst6 := echo(t, "tcp6", "[::1]:0")
	c := newConnector(t, dst4, dst6)
	other := echo(t, "tcp4", "127.0.0.1:0")
	e := func(err syscall.Errno) string { return fmt.Sprint(-int(err)) }

	for _, tc := range []struct {
		name string
		args []string
		want string
	}{
		{"handed socket, bind no-op, connect in progress, data flows", []string{"seq", "10.0.0.2:4001", "4", "1", "wild", dst4},
			"own_real=1 open=1 setns=0 socket=1 dead=0 cloexec=1 bind=0 leave=0 connect=" + e(unix.EINPROGRESS) + " connected=0 echo=peer"},
		{"IPv6", []string{"seq", "[fd00::2]:4001", "6", "1", "wild", dst6},
			"own_real=1 open=1 setns=0 socket=1 dead=0 cloexec=1 bind=0 leave=0 connect=" + e(unix.EINPROGRESS) + " connected=0 echo=peer"},
		{"blocking socket: connect waits", []string{"seq", "10.0.0.2:4001", "4", "0", "wild", dst4},
			"own_real=1 open=1 setns=0 socket=1 dead=0 cloexec=1 bind=0 leave=0 connect=0 connected=0 echo=peer"},
		{"connector refuses: setns fails with its errno", []string{"seq", "10.0.0.2:4013", "4", "1", "wild", dst4},
			"own_real=1 open=1 setns=" + e(unix.EACCES)},
		{"unknown key", []string{"seq", "10.0.0.9:1", "4", "1", "wild", dst4},
			"own_real=1 open=1 setns=" + e(unix.EPERM)},
		{"ok without a socket", []string{"seq", "10.0.0.2:4002", "4", "1", "wild", dst4},
			"own_real=1 open=1 setns=" + e(unix.EPROTO)},
		{"socket of another family than its destination", []string{"seq", "10.0.0.2:4003", "6", "1", "wild", dst6},
			"own_real=1 open=1 setns=" + e(unix.EPROTO)},
		{"family mismatch: a dead socket", []string{"seq", "10.0.0.2:4001", "6", "1", "wild", "[2001:db8::1]:80"},
			"own_real=1 open=1 setns=0 socket=1 dead=1 cloexec=1 bind=0 leave=0 connect=" + e(unix.ENETUNREACH) + " connected=" + e(unix.ENETUNREACH)},
		{"another destination: EPERM", []string{"seq", "10.0.0.2:4001", "4", "1", "wild", other},
			"own_real=1 open=1 setns=0 socket=1 dead=0 cloexec=1 bind=0 leave=0 connect=" + e(unix.EPERM) + " connected=" + e(unix.EPERM)},
		{"bind to an address: EINVAL", []string{"seq", "10.0.0.2:4001", "4", "1", "127.0.0.1:0", dst4},
			"own_real=1 open=1 setns=0 socket=1 dead=0 cloexec=1 bind=" + e(unix.EINVAL) + " leave=0 connect=" + e(unix.EINPROGRESS) + " connected=0 echo=peer"},
		{"closed before connect: a reused fd number is a plain socket", []string{"reuse", "10.0.0.2:4001", other},
			"own_real=1 open=1 setns=0 socket=1 dead=0 cloexec=1 leave=0 same_fd=1 connect=0 connected=0 echo=peer"},
		{"plain sockets are untouched", []string{"plain", "4", other}, "connect=0 connected=0 echo=peer"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := run(t, shim, client, c.path, tc.args...); got != tc.want {
				t.Errorf("got  %s\nwant %s", got, tc.want)
			}
		})
	}

	t.Run("a connector that does not answer times out", func(t *testing.T) {
		start := time.Now()
		got := run(t, shim, client, c.path, "seq", "10.0.0.2:4004", "4", "1", "wild", dst4)
		if want := "own_real=1 open=1 setns=" + e(unix.EAGAIN); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
		if d := time.Since(start); d < 1500*time.Millisecond || d > 3500*time.Millisecond {
			t.Errorf("took %s, want about 2 s", d)
		}
	})
	t.Run("connector down", func(t *testing.T) {
		if got, want := run(t, shim, client, filepath.Join(t.TempDir(), "none.sock"), "seq", "10.0.0.2:4001", "4", "1", "wild", dst4), "own_real=1 open=1 setns="+e(unix.ENOENT); got != want {
			t.Errorf("got  %s\nwant %s", got, want)
		}
	})
	t.Run("the listener port goes to the connector, and without it only after an EINVAL", func(t *testing.T) {
		ok := "own_real=1 open=1 setns=0 socket=1 dead=0 cloexec=1 bind=0 leave=0 connect=" + e(unix.EINPROGRESS) + " connected=0 echo=peer"
		for _, tc := range []struct {
			name, key, want string
			requests        []string
		}{
			{"taken", "10.0.0.2:4001 18443", ok, []string{"socket 10.0.0.2:4001 18443\n"}},
			{"IPv6, taken", "[fd00::2]:4001 18443", ok, []string{"socket [fd00::2]:4001 18443\n"}},
			{"refused with EINVAL: asked again without it", "10.0.0.2:4022 18443", ok,
				[]string{"socket 10.0.0.2:4022 18443\n", "socket 10.0.0.2:4022\n"}},
			{"refused with another errno: not asked again", "10.0.0.2:4013 18443", "own_real=1 open=1 setns=" + e(unix.EACCES),
				[]string{"socket 10.0.0.2:4013 18443\n"}},
			{"another listener port: refused, not asked again", "10.0.0.2:4001 18444", "own_real=1 open=1 setns=" + e(unix.EPERM),
				[]string{"socket 10.0.0.2:4001 18444\n"}},
		} {
			t.Run(tc.name, func(t *testing.T) {
				for len(c.requests) > 0 {
					<-c.requests
				}
				fam, dst := "4", dst4
				if strings.HasPrefix(tc.key, "[") {
					fam, dst = "6", dst6
				}
				got := run(t, shim, client, c.path, "seq", tc.key, fam, "1", "wild", dst)
				if got != tc.want {
					t.Errorf("got  %s\nwant %s", got, tc.want)
				}
				var reqs []string
				for len(c.requests) > 0 {
					reqs = append(reqs, <-c.requests)
				}
				if !slices.Equal(reqs, tc.requests) {
					t.Errorf("requests %q, want %q", reqs, tc.requests)
				}
			})
		}
	})
	t.Run("one request per connection, as the protocol says", func(t *testing.T) {
		for len(c.requests) > 0 {
			<-c.requests
		}
		run(t, shim, client, c.path, "seq", "[fd00::2]:4001", "6", "1", "wild", dst6)
		if got := <-c.requests; got != "socket [fd00::2]:4001\n" {
			t.Errorf("request %q", got)
		}
		if len(c.requests) != 0 {
			t.Errorf("%d more requests", len(c.requests))
		}
	})
}

// TestConnectorCheck: netns-connector-check (run-envoy.sh waits on it) passes only on an "ok" answer.
func TestConnectorCheck(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("no C compiler")
		}
		t.Skip("no C compiler")
	}
	check := filepath.Join(t.TempDir(), "netns-connector-check")
	if out, err := exec.Command(cc, "-O2", "-Wall", "-Wextra", "-Werror", "-o", check, "../../build/envoy/netns-shim/netns_check.c", "-ldl").CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	// answer serves one reply to every request and records the requests.
	answer := func(reply string) (string, chan string) {
		path := filepath.Join(t.TempDir(), "connector.sock")
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = ln.Close() })
		requests := make(chan string, 4)
		go func() {
			for {
				c, err := ln.AcceptUnix()
				if err != nil {
					return
				}
				line, _ := bufio.NewReader(c).ReadString('\n')
				requests <- line
				if reply != "" {
					_, _ = c.Write([]byte(reply))
				}
				_ = c.Close()
			}
		}()
		return path, requests
	}
	for _, tc := range []struct {
		name, reply string
		ok          bool
	}{
		{"ok", "ok\n", true},
		{"not guarded", "err 67\n", false},
		{"a socket reply is not a check reply", "ok 10.0.0.1:80\n", false},
		{"closed without an answer", "", false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			path, requests := answer(tc.reply)
			out, err := exec.Command(check, path).CombinedOutput()
			if (err == nil) != tc.ok {
				t.Errorf("exit error %v, want ok=%v: %s", err, tc.ok, out)
			}
			if got := <-requests; got != "check\n" {
				t.Errorf("request %q", got)
			}
		})
	}
	t.Run("no connector", func(t *testing.T) {
		if out, err := exec.Command(check, filepath.Join(t.TempDir(), "none.sock")).CombinedOutput(); err == nil {
			t.Errorf("passed with no connector: %s", out)
		}
	})
	// -shim: run-envoy.sh's proof that the preload works (glibc ignores one it cannot load).
	shim, _ := build(t)
	empty := filepath.Join(t.TempDir(), "empty.so")
	if err := os.WriteFile(empty, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name, preload string
		ok            bool
	}{
		{"the shim preloaded", shim, true},
		{"an empty file preloaded", empty, false},
		{"nothing preloaded", "", false},
	} {
		t.Run("-shim, "+tc.name, func(t *testing.T) {
			cmd := exec.Command(check, "-shim")
			cmd.Env = []string{"LD_PRELOAD=" + tc.preload}
			if out, err := cmd.CombinedOutput(); (err == nil) != tc.ok {
				t.Errorf("exit error %v, want ok=%v: %s", err, tc.ok, out)
			}
		})
	}
}

// TestShimOpen: open and open64 pass a mode only when the flags carry one (O_CREAT, O_TMPFILE).
func TestShimOpen(t *testing.T) {
	shim, _ := build(t)
	prog := filepath.Join(t.TempDir(), "open")
	if out, err := exec.Command("cc", "-O2", "-Wall", "-o", prog, "testdata/open.c").CombinedOutput(); err != nil {
		t.Fatalf("cc: %v\n%s", err, out)
	}
	// O_TMPFILE needs a file system that has it: tmpfs does, overlayfs on older kernels does not.
	tmpfs, err := os.MkdirTemp("/dev/shm", "shimopen")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(tmpfs) })
	cmd := exec.Command(prog, t.TempDir(), tmpfs)
	cmd.Env = []string{"LD_PRELOAD=" + shim, "NETNS_SHIM_PREFIX=/run/virtual/netns", "NETNS_SHIM_CONNECTOR=/nonexistent.sock"}
	out, err := cmd.CombinedOutput()
	if got, want := strings.TrimSpace(string(out)), "create=640 create64=604 tmpfile=600 read=1 read64=1"; err != nil || got != want {
		t.Errorf("got %q (%v), want %q", got, err, want)
	}
}

// TestShimRace: threads hand off sockets while others connect plain ones, under ThreadSanitizer.
func TestShimRace(t *testing.T) {
	cc, err := exec.LookPath("cc")
	if err != nil {
		if os.Getenv("CI") != "" {
			t.Fatal("no C compiler")
		}
		t.Skip("no C compiler")
	}
	prog := filepath.Join(t.TempDir(), "race")
	if out, err := exec.Command(cc, "-fsanitize=thread", "-g", "-O1", "-o", prog, "testdata/race.c", "-ldl", "-lpthread").CombinedOutput(); err != nil {
		if os.Getenv("CI") != "" {
			t.Fatalf("cc -fsanitize=thread: %v\n%s", err, out)
		}
		t.Skipf("no ThreadSanitizer: %s", out)
	}
	dst4 := echo(t, "tcp4", "127.0.0.1:0")
	c := newConnector(t, dst4, "")
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		for {
			select {
			case <-c.requests:
			case <-stop:
				return
			}
		}
	}()
	// ThreadSanitizer cannot map its shadow memory under high-entropy ASLR: run it with randomization off.
	args := []string{prog, "10.0.0.2:4001", dst4, "8", "200"}
	if setarch, err := exec.LookPath("setarch"); err == nil {
		args = append([]string{setarch, "--addr-no-randomize"}, args...)
	}
	cmd := exec.Command(args[0], args[1:]...)
	cmd.Env = []string{"NETNS_SHIM_PREFIX=/run/virtual/netns", "NETNS_SHIM_CONNECTOR=" + c.path, "TSAN_OPTIONS=halt_on_error=1 exitcode=66"}
	out, err := cmd.CombinedOutput()
	if err != nil || strings.TrimSpace(string(out)) != "ok" {
		t.Errorf("race: %v\n%s", err, out)
	}
}
