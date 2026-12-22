// Package handoff is the gateway pod's half of the blue/green upgrade.
//
// A node has two port pairs (colors): A (the listener and health ports) and B
// (the handoff ports). Each gateway pod takes one color for its whole life,
// the one node-agent is not redirecting to, so a new pod starts beside the old
// one. node-agent flips its redirect to the new pod once it is healthy and
// writes the port it now redirects to in the active file. The new pod is Ready
// only then, so the DaemonSet controller stops the old pod (which drains) only
// after traffic has moved.
package handoff

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

// Pair is one color: the redirect listener's port and the health listener's.
type Pair struct {
	Listener uint16 `json:"listenerPort"`
	Health   uint16 `json:"healthPort"`
}

// Valid reports two distinct non-zero ports.
func (p Pair) Valid() bool { return p.Listener != 0 && p.Health != 0 && p.Listener != p.Health }

// Ports is the color a pod took, and when. node-agent moves its redirect to
// the newer of two healthy pods by StartedAt.
type Ports struct {
	Pair
	StartedAt time.Time `json:"startedAt"`
	// PodUID lets node-agent check that this pod's outbound limit is attached before it moves the redirect here.
	PodUID string `json:"podUID,omitempty"`
	// ActiveAtClaim is the port node-agent redirected to when the pod took its pair (0: no active file). A pod that
	// took the other pair waits for node-agent's port; a missing file is not readiness for it.
	ActiveAtClaim uint16 `json:"activeAtClaim,omitempty"`
}

// ReadActive returns the listener port node-agent redirects to. ok is false
// when the file does not exist (node-agent runs no redirect, or has not
// written it yet).
func ReadActive(path string) (port uint16, ok bool, err error) {
	b, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, err
	}
	n, err := strconv.ParseUint(strings.TrimSpace(string(b)), 10, 16)
	if err != nil || n == 0 {
		return 0, false, fmt.Errorf("handoff: %s holds %q, not a port", path, strings.TrimSpace(string(b)))
	}
	return uint16(n), true, nil
}

// Choose returns the color a new pod takes: B when node-agent redirects to A,
// A otherwise. A zero b means no handoff ports: always A.
func Choose(active uint16, haveActive bool, a, b Pair) Pair {
	if b == (Pair{}) || !haveActive || active != a.Listener {
		return a
	}
	return b
}

// Claim writes the pod's color to out, once: a file already there (a container
// restart, not a new pod) is kept and returned.
func Claim(out, activeFile string, a, b Pair, podUID string, now time.Time) (Ports, error) {
	if p, err := Load(out); err == nil {
		return p, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return Ports{}, err
	}
	if !a.Valid() || (b != (Pair{}) && (!b.Valid() || b.Listener == a.Listener || b.Listener == a.Health || b.Health == a.Listener || b.Health == a.Health)) {
		return Ports{}, fmt.Errorf("handoff: ports %v and %v overlap or are zero", a, b)
	}
	active, ok, err := ReadActive(activeFile)
	if err != nil {
		return Ports{}, err
	}
	p := Ports{Pair: Choose(active, ok, a, b), StartedAt: now.UTC(), PodUID: podUID}
	if ok && p.Listener != active {
		p.ActiveAtClaim = active
	}
	body, err := json.Marshal(p)
	if err != nil {
		return Ports{}, err
	}
	tmp, err := os.CreateTemp(filepath.Dir(out), ".ports-*")
	if err != nil {
		return Ports{}, err
	}
	defer func() { _ = os.Remove(tmp.Name()) }()
	if _, err := tmp.Write(body); err != nil {
		_ = tmp.Close()
		return Ports{}, err
	}
	if err := tmp.Close(); err != nil {
		return Ports{}, err
	}
	if err := os.Chmod(tmp.Name(), 0o644); err != nil {
		return Ports{}, err
	}
	return p, os.Rename(tmp.Name(), out)
}

// Load reads a pod's color.
func Load(path string) (Ports, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return Ports{}, err
	}
	var p Ports
	if err := json.Unmarshal(b, &p); err != nil {
		return Ports{}, fmt.Errorf("handoff: %s: %w", path, err)
	}
	if !p.Valid() || p.StartedAt.IsZero() {
		return Ports{}, fmt.Errorf("handoff: %s has no ports or start time", path)
	}
	return p, nil
}

// Serving reports whether node-agent redirects to this pod's listener. With no
// active file there is nothing to hand off from, so the pod serves, unless it
// took its pair beside a pod node-agent redirected to (ActiveAtClaim): then the
// file is gone only for a moment, and the pod waits for it.
func Serving(p Ports, activeFile string) (bool, string, error) {
	active, ok, err := ReadActive(activeFile)
	if err != nil {
		return false, "", err
	}
	if !ok && p.ActiveAtClaim != 0 {
		return false, fmt.Sprintf("waiting for node-agent's active port: this pod took port %d beside %d", p.Listener, p.ActiveAtClaim), nil
	}
	if !ok || active == p.Listener {
		return true, "", nil
	}
	return false, fmt.Sprintf("node-agent redirects to port %d, this pod listens on %d", active, p.Listener), nil
}
