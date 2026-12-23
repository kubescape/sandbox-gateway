// Package envoyadmin reads Envoy's admin interface over its unix socket.
//
// The admin interface has no authentication and can stop Envoy. On the host
// network a loopback port is reachable by every process on the node, so the
// gateway serves admin on a socket in its own run directory and nothing else.
package envoyadmin

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// Client talks to one Envoy.
type Client struct{ http *http.Client }

// New returns a client for the admin socket at path.
func New(path string) *Client {
	return &Client{http: &http.Client{
		Timeout: 2 * time.Second,
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "unix", path)
			},
			MaxIdleConns: 2,
		},
	}}
}

func (c *Client) get(ctx context.Context, path string, query url.Values, into any) error {
	u := url.URL{Scheme: "http", Host: "envoy-admin", Path: path, RawQuery: query.Encode()}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return err
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("envoyadmin: %s: status %d", path, resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, 16<<20)).Decode(into)
}

// Stats returns the integer stats whose name matches the regular expression
// filter (RE2, as Envoy applies it).
func (c *Client) Stats(ctx context.Context, filter string) (map[string]int64, error) {
	var doc struct {
		Stats []struct {
			Name  string      `json:"name"`
			Value json.Number `json:"value"`
		} `json:"stats"`
	}
	if err := c.get(ctx, "/stats", url.Values{"format": {"json"}, "filter": {filter}}, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]int64, len(doc.Stats))
	for _, s := range doc.Stats {
		if s.Name == "" {
			continue // histograms come as a nested object with no name
		}
		if v, err := s.Value.Int64(); err == nil {
			out[s.Name] = v
		}
	}
	return out, nil
}

// Info is what /server_info says about the process.
type Info struct {
	// Version is the release, for example "1.40.2".
	Version string
	// Live is true once Envoy has initialized and is serving.
	Live bool
}

// ServerInfo asks Envoy for its version and state.
func (c *Client) ServerInfo(ctx context.Context) (Info, error) {
	var doc struct {
		Version string `json:"version"` // "<commit>/<release>/<status>/<build>/<tls library>"
		State   string `json:"state"`
	}
	if err := c.get(ctx, "/server_info", nil, &doc); err != nil {
		return Info{}, err
	}
	info := Info{Live: doc.State == "LIVE"}
	if parts := strings.Split(doc.Version, "/"); len(parts) >= 2 {
		info.Version = parts[1]
	}
	return info, nil
}

// Listeners returns the active listeners by name with their port: /listeners lists only the listeners Envoy bound and
// serves, so one whose bind failed (the port in use) is absent.
func (c *Client) Listeners(ctx context.Context) (map[string]uint32, error) {
	var doc struct {
		Statuses []struct {
			Name  string `json:"name"`
			Local struct {
				Socket struct {
					Port uint32 `json:"port_value"`
				} `json:"socket_address"`
			} `json:"local_address"`
		} `json:"listener_statuses"`
	}
	if err := c.get(ctx, "/listeners", url.Values{"format": {"json"}}, &doc); err != nil {
		return nil, err
	}
	out := make(map[string]uint32, len(doc.Statuses))
	for _, s := range doc.Statuses {
		out[s.Name] = s.Local.Socket.Port
	}
	return out, nil
}

// ListenerCheck tells whether one listener is active on its port, asking Envoy's admin interface on every call: a
// cached answer could come from an Envoy that has since restarted and no longer serves the listener.
type ListenerCheck struct {
	Admin   *Client
	Name    string
	Port    uint32
	Timeout time.Duration // bound on one admin read; 0 is none
}

// Check reads the listeners once and returns nil when the listener is active on Port.
func (c *ListenerCheck) Check(ctx context.Context) error {
	if c.Timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, c.Timeout)
		defer cancel()
	}
	ls, err := c.Admin.Listeners(ctx)
	switch port, ok := ls[c.Name]; {
	case err != nil:
		return fmt.Errorf("envoyadmin: listeners: %w", err)
	case !ok:
		return fmt.Errorf("envoyadmin: listener %s is not active (its bind may have failed)", c.Name)
	case port != c.Port:
		return fmt.Errorf("envoyadmin: listener %s is on port %d, want %d", c.Name, port, c.Port)
	}
	return nil
}
