// Command envoy-netns-launch starts Envoy with CAP_SYS_ADMIN, for the node controller's
// -netns-upstream. It holds that capability as a permitted file capability, raises it to
// inheritable and ambient, and execs /usr/local/bin/envoy with the arguments after "--".
// It runs no other program: its arguments are only ever Envoy's.
package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

const (
	envoyPath   = "/usr/local/bin/envoy"
	modulesPath = "/usr/local/lib/envoy/modules"
	capSysAdmin = 21
)

// launcher is the launch with its system calls swappable for tests.
type launcher struct {
	envoy string
	// trustedRoot is the last directory checked above envoy: "/" in the image.
	trustedRoot string
	// owner may own envoy and its directories besides root: root in the image.
	owner  uint32
	raise  func() error
	status func() (string, error)
	exec   func(path string, argv, env []string) error
}

var errUsage = errors.New(`usage: envoy-netns-launch -- [envoy arguments]; it runs only ` + envoyPath)

func (l launcher) run(args, env []string) error {
	if len(args) == 0 || args[0] != "--" {
		return errUsage
	}
	if err := l.trusted(); err != nil {
		return err
	}
	if err := l.raise(); err != nil {
		return fmt.Errorf("cannot raise CAP_SYS_ADMIN (%w); add SYS_ADMIN and allowPrivilegeEscalation: true to the container", err)
	}
	status, err := l.status()
	if err != nil {
		return fmt.Errorf("read capabilities: %w", err)
	}
	eff, amb, err := parseCaps(status)
	if err != nil {
		return err
	}
	if eff&(1<<capSysAdmin) == 0 || amb&(1<<capSysAdmin) == 0 {
		return fmt.Errorf("CAP_SYS_ADMIN is not effective and ambient after raising it (CapEff %016x, CapAmb %016x); add SYS_ADMIN and allowPrivilegeEscalation: true to the container", eff, amb)
	}
	return l.exec(l.envoy, append([]string{"envoy"}, args[1:]...), cleanEnv(env))
}

// trusted refuses an envoy, or a directory above it, that anyone but root could replace.
func (l launcher) trusted() error {
	fi, err := os.Lstat(l.envoy)
	if err != nil {
		return fmt.Errorf("refusing to start envoy: %w", err)
	}
	if !fi.Mode().IsRegular() {
		return fmt.Errorf("refusing to start envoy: %s is not a regular file", l.envoy)
	}
	if err := l.safe(l.envoy, fi); err != nil {
		return err
	}
	for dir := filepath.Dir(l.envoy); ; dir = filepath.Dir(dir) {
		fi, err := os.Lstat(dir)
		if err != nil {
			return fmt.Errorf("refusing to start envoy: %w", err)
		}
		if !fi.IsDir() {
			return fmt.Errorf("refusing to start envoy: %s is not a directory", dir)
		}
		if err := l.safe(dir, fi); err != nil {
			return err
		}
		if dir == l.trustedRoot || dir == filepath.Dir(dir) {
			return nil
		}
	}
}

func (l launcher) safe(p string, fi os.FileInfo) error {
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return fmt.Errorf("refusing to start envoy: no owner for %s", p)
	}
	if st.Uid != 0 && st.Uid != l.owner {
		return fmt.Errorf("refusing to start envoy: %s is owned by uid %d, not root", p, st.Uid)
	}
	if fi.Mode().Perm()&0o022 != 0 {
		return fmt.Errorf("refusing to start envoy: %s is writable by group or others (%v)", p, fi.Mode().Perm())
	}
	return nil
}

// parseCaps reads CapEff and CapAmb from a /proc status file.
func parseCaps(status string) (eff, amb uint64, err error) {
	var seenEff, seenAmb bool
	for _, line := range strings.Split(status, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		var dst *uint64
		switch k {
		case "CapEff":
			dst, seenEff = &eff, true
		case "CapAmb":
			dst, seenAmb = &amb, true
		default:
			continue
		}
		if *dst, err = strconv.ParseUint(strings.TrimSpace(v), 16, 64); err != nil {
			return 0, 0, fmt.Errorf("bad %s in the status file: %w", k, err)
		}
	}
	if !seenEff || !seenAmb {
		return 0, 0, errors.New("no CapEff or CapAmb in the status file")
	}
	return eff, amb, nil
}

// unsafeEnv are the variables glibc drops for a privileged program; Envoy, with ambient capabilities, is not run as one.
var unsafeEnv = []string{"GCONV_PATH", "GETCONF_DIR", "GLIBC_TUNABLES", "HOSTALIASES", "LOCALDOMAIN", "LOCPATH",
	"NIS_PATH", "NLSPATH", "RESOLV_HOST_CONF", "RES_OPTIONS", "TMPDIR", "TZDIR"}

// cleanEnv drops the loader's variables and pins the module directory to the image's.
func cleanEnv(env []string) []string {
	out := make([]string, 0, len(env)+1)
	for _, e := range env {
		k, _, _ := strings.Cut(e, "=")
		if strings.HasPrefix(k, "LD_") || strings.HasPrefix(k, "MALLOC_") || k == "ENVOY_DYNAMIC_MODULES_SEARCH_PATH" {
			continue
		}
		unsafe := false
		for _, u := range unsafeEnv {
			unsafe = unsafe || k == u
		}
		if !unsafe {
			out = append(out, e)
		}
	}
	return append(out, "ENVOY_DYNAMIC_MODULES_SEARCH_PATH="+modulesPath)
}

func main() {
	l := launcher{envoy: envoyPath, trustedRoot: "/", raise: raiseSysAdmin, status: threadStatus, exec: syscall.Exec}
	err := l.run(os.Args[1:], os.Environ())
	fmt.Fprintf(os.Stderr, "envoy-netns-launch: %v\n", err)
	os.Exit(1)
}
