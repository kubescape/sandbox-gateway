package handoff

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

var (
	colorA = Pair{Listener: 18443, Health: 18444}
	colorB = Pair{Listener: 18445, Health: 18446}
)

func writeActive(t *testing.T, dir, body string) string {
	t.Helper()
	path := filepath.Join(dir, "active-port")
	if body != "" {
		if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return path
}

func TestChoose(t *testing.T) {
	cases := []struct {
		name   string
		active uint16
		have   bool
		b      Pair
		want   Pair
	}{
		{"no active file", 0, false, colorB, colorA},
		{"A active: take B", colorA.Listener, true, colorB, colorB},
		{"B active: take A", colorB.Listener, true, colorB, colorA},
		{"unknown active port", 1234, true, colorB, colorA},
		{"no handoff ports", colorA.Listener, true, Pair{}, colorA},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := Choose(c.active, c.have, colorA, c.b); got != c.want {
				t.Fatalf("got %v, want %v", got, c.want)
			}
		})
	}
}

func TestClaimTakesTheOtherColorOnce(t *testing.T) {
	dir := t.TempDir()
	active := writeActive(t, dir, "18443\n")
	out := filepath.Join(dir, "ports.json")
	t0 := time.Date(2026, 12, 21, 10, 0, 0, 0, time.UTC)
	p, err := Claim(out, active, colorA, colorB, "pod-1", t0)
	if err != nil || p.Pair != colorB || !p.StartedAt.Equal(t0) || p.PodUID != "pod-1" {
		t.Fatalf("claim = %+v, %v", p, err)
	}
	// A container restart after node-agent moved to B keeps the pod's color.
	writeActive(t, dir, "18445")
	again, err := Claim(out, active, colorA, colorB, "pod-1", t0.Add(time.Hour))
	if err != nil || again != p {
		t.Fatalf("second claim = %+v, %v; want %+v", again, err, p)
	}
	if loaded, err := Load(out); err != nil || loaded != p {
		t.Fatalf("load = %+v, %v", loaded, err)
	}
}

func TestClaimRefusesOverlappingPorts(t *testing.T) {
	dir := t.TempDir()
	for _, b := range []Pair{{Listener: 18443, Health: 18446}, {Listener: 18445, Health: 18444}, {Listener: 18445, Health: 0}} {
		if _, err := Claim(filepath.Join(dir, "p.json"), filepath.Join(dir, "none"), colorA, b, "", time.Now()); err == nil {
			t.Fatalf("%v: want an error", b)
		}
	}
}

func TestReadActiveRejectsGarbage(t *testing.T) {
	dir := t.TempDir()
	for _, body := range []string{"x", "0", "70000"} {
		if _, _, err := ReadActive(writeActive(t, dir, body)); err == nil {
			t.Fatalf("%q: want an error", body)
		}
	}
}

func TestServing(t *testing.T) {
	dir := t.TempDir()
	p := Ports{Pair: colorB, StartedAt: time.Now()}
	missing := filepath.Join(dir, "missing")
	if ok, _, err := Serving(p, missing); err != nil || !ok {
		t.Fatalf("no active file: %v %v", ok, err)
	}
	active := writeActive(t, dir, "18443")
	if ok, why, err := Serving(p, active); err != nil || ok || why == "" {
		t.Fatalf("A active, pod on B: %v %q %v", ok, why, err)
	}
	writeActive(t, dir, "18445")
	if ok, _, err := Serving(p, active); err != nil || !ok {
		t.Fatalf("B active, pod on B: %v %v", ok, err)
	}
}
