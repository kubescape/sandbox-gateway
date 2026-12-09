package main

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const raised = "Name:\tenvoy-netns-lau\nCapInh:\t0000000000200000\nCapPrm:\t0000000000200000\nCapEff:\t0000000000200000\nCapAmb:\t0000000000200000\n"

// fixture is a launcher on a stand-in envoy in a temp dir, recording what it would exec.
type fixture struct {
	l      launcher
	raised bool
	path   string
	argv   []string
	env    []string
}

func newFixture(t *testing.T) *fixture {
	t.Helper()
	root, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(root, "usr", "local", "bin")
	if err := os.MkdirAll(bin, 0o755); err != nil {
		t.Fatal(err)
	}
	envoy := filepath.Join(bin, "envoy")
	if err := os.WriteFile(envoy, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	f := &fixture{}
	f.l = launcher{
		envoy: envoy, trustedRoot: root, owner: uint32(os.Getuid()),
		raise:  func() error { f.raised = true; return nil },
		status: func() (string, error) { return raised, nil },
		exec: func(path string, argv, env []string) error {
			f.path, f.argv, f.env = path, argv, env
			return errors.New("exec stub")
		},
	}
	return f
}

func TestItExecsOnlyEnvoyWithTheArgumentsAfterTheSeparator(t *testing.T) {
	for _, args := range [][]string{
		{"--"},
		{"--", "-c", "/run/sandbox-gateway/envoy.yaml", "--disable-hot-restart"},
		// What looks like a program or a setpriv option is only an argument to envoy.
		{"--", "sh", "-c", "id"},
		{"--", "--inh-caps", "+sys_admin", "--", "/bin/sh"},
	} {
		f := newFixture(t)
		if err := f.l.run(args, nil); err == nil || err.Error() != "exec stub" {
			t.Fatalf("%q: %v", args, err)
		}
		if f.path != f.l.envoy || !slices.Equal(f.argv, append([]string{"envoy"}, args[1:]...)) {
			t.Errorf("%q: exec %s %q", args, f.path, f.argv)
		}
	}
}

func TestItRefusesAnythingButTheSeparatorFirst(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"sh"},
		{"/bin/sh", "--"},
		{"--inh-caps", "+sys_admin", "--ambient-caps", "+sys_admin", "--", "sh"},
		{"--version"},
		{"-c", "/tmp/envoy.yaml"},
	} {
		f := newFixture(t)
		if err := f.l.run(args, nil); !errors.Is(err, errUsage) {
			t.Errorf("%q: got %v, want the usage error", args, err)
		}
		if f.raised || f.path != "" {
			t.Errorf("%q: raised %v, exec %q", args, f.raised, f.path)
		}
	}
}

func TestItRefusesAnEnvoyAnyoneButRootCouldReplace(t *testing.T) {
	for name, spoil := range map[string]func(t *testing.T, f *fixture){
		"missing": func(t *testing.T, f *fixture) { must(t, os.Remove(f.l.envoy)) },
		"a symlink": func(t *testing.T, f *fixture) {
			must(t, os.Rename(f.l.envoy, f.l.envoy+"-real"))
			must(t, os.Symlink(f.l.envoy+"-real", f.l.envoy))
		},
		"a directory": func(t *testing.T, f *fixture) {
			must(t, os.Remove(f.l.envoy))
			must(t, os.Mkdir(f.l.envoy, 0o755))
		},
		"group-writable":          func(t *testing.T, f *fixture) { must(t, os.Chmod(f.l.envoy, 0o775)) },
		"world-writable":          func(t *testing.T, f *fixture) { must(t, os.Chmod(f.l.envoy, 0o757)) },
		"its directory writable":  func(t *testing.T, f *fixture) { must(t, os.Chmod(filepath.Dir(f.l.envoy), 0o777)) },
		"a directory above it":    func(t *testing.T, f *fixture) { must(t, os.Chmod(filepath.Dir(filepath.Dir(f.l.envoy)), 0o775)) },
		"owned by another user":   func(_ *testing.T, f *fixture) { f.l.owner = uint32(os.Getuid()) + 1 },
		"its directory a symlink": func(t *testing.T, f *fixture) { symlinkDir(t, f) },
	} {
		if name == "owned by another user" && os.Getuid() == 0 {
			continue // root may always own it
		}
		f := newFixture(t)
		spoil(t, f)
		err := f.l.run([]string{"--", "--version"}, nil)
		if err == nil || !strings.HasPrefix(err.Error(), "refusing to start envoy") {
			t.Errorf("%s: got %v, want a refusal", name, err)
		}
		if f.raised || f.path != "" {
			t.Errorf("%s: raised %v, exec %q", name, f.raised, f.path)
		}
	}
}

// symlinkDir moves envoy's directory and leaves a link to it in its place.
func symlinkDir(t *testing.T, f *fixture) {
	dir := filepath.Dir(f.l.envoy)
	must(t, os.Rename(dir, dir+"-real"))
	must(t, os.Symlink(dir+"-real", dir))
}

func TestItRefusesWhenTheCapabilityIsNotRaised(t *testing.T) {
	for name, tt := range map[string]struct {
		raise  error
		status string
		says   string
	}{
		"not permitted (no SYS_ADMIN, or no-new-privileges)": {errors.New("not permitted"), raised, "cannot raise CAP_SYS_ADMIN (not permitted)"},
		"not effective":  {nil, "CapEff:\t0000000000000000\nCapAmb:\t0000000000200000\n", "is not effective and ambient"},
		"not ambient":    {nil, "CapEff:\t0000000000200000\nCapAmb:\t0000000000000000\n", "is not effective and ambient"},
		"another one":    {nil, "CapEff:\t0000000000001000\nCapAmb:\t0000000000001000\n", "is not effective and ambient"},
		"no CapAmb":      {nil, "CapEff:\t0000000000200000\n", "no CapEff or CapAmb"},
		"garbage CapEff": {nil, "CapEff:\tzz\nCapAmb:\t0000000000200000\n", "bad CapEff"},
		"empty status":   {nil, "", "no CapEff or CapAmb"},
	} {
		f := newFixture(t)
		f.l.raise = func() error { return tt.raise }
		f.l.status = func() (string, error) { return tt.status, nil }
		err := f.l.run([]string{"--", "--version"}, nil)
		if err == nil || !strings.Contains(err.Error(), tt.says) {
			t.Errorf("%s: got %v, want %q", name, err, tt.says)
		}
		if f.path != "" {
			t.Errorf("%s: exec %q", name, f.path)
		}
	}
	f := newFixture(t)
	f.l.status = func() (string, error) { return "", errors.New("no proc") }
	if err := f.l.run([]string{"--"}, nil); err == nil || f.path != "" {
		t.Errorf("unreadable status: %v, exec %q", err, f.path)
	}
}

func TestEnvoyGetsNoLoaderVariables(t *testing.T) {
	f := newFixture(t)
	env := []string{"PATH=/usr/bin", "LD_PRELOAD=/tmp/x.so", "LD_LIBRARY_PATH=/tmp", "GLIBC_TUNABLES=x", "MALLOC_CHECK_=3",
		"GCONV_PATH=/tmp", "ENVOY_DYNAMIC_MODULES_SEARCH_PATH=/tmp", "SANDBOX_GATEWAY_NETNS_UPSTREAM=true"}
	_ = f.l.run([]string{"--"}, env)
	want := []string{"PATH=/usr/bin", "SANDBOX_GATEWAY_NETNS_UPSTREAM=true", "ENVOY_DYNAMIC_MODULES_SEARCH_PATH=" + modulesPath}
	if !slices.Equal(f.env, want) {
		t.Errorf("env %q, want %q", f.env, want)
	}
}

func must(t *testing.T, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}
