// Package capture records what the gateway decrypts, as the capture config
// asks: it picks a level per transaction, builds header and body fragments
// with credential headers masked and the size caps applied, and hands each
// finished transaction to an Exporter.
package capture

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/kubescape/sandbox-gateway/internal/hostname"
)

// Level is how much of a transaction is recorded.
type Level string

const (
	LevelNone    Level = "none"
	LevelHeaders Level = "headers"
	LevelFull    Level = "full"
)

// Default caps, used when the config leaves a cap at 0.
const (
	DefaultMaxFragmentBytes    = 64 << 10
	DefaultMaxTransactionBytes = 1 << 20
)

// Config is the part of the HTTP capture config the gateway reads. The JSON
// names are those of the capture config document.
type Config struct {
	// DefaultLevel applies when no rule matches; empty means none.
	DefaultLevel Level `json:"defaultLevel,omitempty"`
	// Rules are ordered; the first match wins.
	Rules                      []Rule   `json:"rules,omitempty"`
	MaskKnownCredentialHeaders *bool    `json:"maskKnownCredentialHeaders,omitempty"` // nil means true
	ExtraCredentialHeaders     []string `json:"extraCredentialHeaders,omitempty"`
	MaxFragmentBytes           int64    `json:"maxFragmentBytes,omitempty"`
	MaxTransactionBytes        int64    `json:"maxTransactionBytes,omitempty"`
}

// Rule matches a transaction; every set field must hold and an empty one
// matches anything.
type Rule struct {
	Protocol     string `json:"protocol,omitempty"` // http | https
	Host         string `json:"host,omitempty"`     // the host or a subdomain of it
	HostPrefix   string `json:"hostPrefix,omitempty"`
	HostSuffix   string `json:"hostSuffix,omitempty"`
	PathContains string `json:"pathContains,omitempty"` // case-sensitive
	Level        Level  `json:"level"`
}

func (r Rule) matches(protocol, host, path string) bool {
	return (r.Protocol == "" || strings.EqualFold(r.Protocol, protocol)) &&
		(r.Host == "" || host == strings.ToLower(r.Host) || strings.HasSuffix(host, "."+strings.ToLower(r.Host))) &&
		strings.HasPrefix(host, strings.ToLower(r.HostPrefix)) &&
		strings.HasSuffix(host, strings.ToLower(r.HostSuffix)) &&
		strings.Contains(path, r.PathContains)
}

// KnownCredentialHeaders are masked unless the config turns that off.
var KnownCredentialHeaders = []string{
	"authorization", "proxy-authorization", "x-api-key", "api-key", "x-goog-api-key",
	"x-amz-security-token", "x-amzn-authorization", "cookie", "set-cookie",
}

// MaskFunc returns the value to record for one header.
type MaskFunc func(name, value string) string

// Policy is a capture config ready to use. It is safe for concurrent use.
type Policy struct {
	cfg     Config
	mask    MaskFunc
	maxFrag int
	maxTx   int
}

// NewPolicy prepares cfg. A nil mask replaces the value of each credential
// header with "[masked]".
func NewPolicy(cfg Config, mask MaskFunc) *Policy {
	// An IP-literal rule host is compared in the form request hosts take.
	rules := slices.Clone(cfg.Rules)
	for i := range rules {
		if ip, ok := hostname.CanonicalIP(rules[i].Host); ok {
			rules[i].Host = ip
		}
	}
	cfg.Rules = rules
	p := &Policy{cfg: cfg, mask: mask, maxFrag: DefaultMaxFragmentBytes, maxTx: DefaultMaxTransactionBytes}
	if cfg.MaxFragmentBytes > 0 {
		p.maxFrag = int(cfg.MaxFragmentBytes)
	}
	if cfg.MaxTransactionBytes > 0 {
		p.maxTx = int(cfg.MaxTransactionBytes)
	}
	if p.mask == nil {
		p.mask = defaultMask(cfg)
	}
	return p
}

func defaultMask(cfg Config) MaskFunc {
	names := map[string]struct{}{}
	if cfg.MaskKnownCredentialHeaders == nil || *cfg.MaskKnownCredentialHeaders {
		for _, h := range KnownCredentialHeaders {
			names[h] = struct{}{}
		}
	}
	for _, h := range cfg.ExtraCredentialHeaders {
		if h = strings.ToLower(strings.TrimSpace(h)); h != "" {
			names[h] = struct{}{}
		}
	}
	return func(name, value string) string {
		if _, ok := names[strings.ToLower(name)]; ok {
			return "[masked]"
		}
		return value
	}
}

// Level is the level for a transaction: the first matching rule's, else the
// default. A nil policy records nothing.
func (p *Policy) Level(protocol, host, path string) Level {
	if p == nil {
		return LevelNone
	}
	host = normalizeHost(host)
	for _, r := range p.cfg.Rules {
		if r.matches(protocol, host, path) {
			return validLevel(r.Level)
		}
	}
	return validLevel(p.cfg.DefaultLevel)
}

// validLevel turns an unknown level into none.
func validLevel(l Level) Level {
	if l == LevelHeaders || l == LevelFull {
		return l
	}
	return LevelNone
}

// RequestLine is the HTTP/1.1 request line for a header block, as the node-agent tap records it.
func RequestLine(method, path string) string {
	return method + " " + path + " HTTP/1.1"
}

// StatusLine is the HTTP/1.1 status line for a header block, as the node-agent tap records it.
func StatusLine(status string) string {
	code, err := strconv.Atoi(status)
	if err != nil || http.StatusText(code) == "" {
		return "HTTP/1.1 " + status
	}
	return "HTTP/1.1 " + status + " " + http.StatusText(code)
}

// headerBlock writes a start line and the headers, sorted and masked, in
// HTTP/1.1 form.
func (p *Policy) headerBlock(start string, h http.Header) []byte {
	var b strings.Builder
	b.WriteString(start + "\r\n")
	for _, k := range slices.Sorted(maps.Keys(h)) {
		for _, v := range h[k] {
			b.WriteString(k + ": " + p.mask(k, v) + "\r\n")
		}
	}
	b.WriteString("\r\n")
	return []byte(b.String())
}

// normalizeHost drops a port and a trailing dot, and lowers the case; an IP literal, bracketed or not, comes out canonical, IPv4-mapped as IPv4.
func normalizeHost(h string) string {
	h = strings.TrimSpace(h)
	if host, _, err := net.SplitHostPort(h); err == nil {
		h = host
	}
	if ip, ok := hostname.CanonicalIP(h); ok {
		return ip
	}
	return strings.ToLower(strings.TrimSuffix(h, "."))
}

// ParseConfig reads a capture config and refuses unknown fields and levels.
func ParseConfig(r io.Reader) (Config, error) {
	var c Config
	d := json.NewDecoder(r)
	d.DisallowUnknownFields()
	if err := d.Decode(&c); err != nil {
		return c, fmt.Errorf("capture config: %w", err)
	}
	return c, c.validate()
}

// ProtocolMajor is the capture config protocol major version the gateway reads.
const ProtocolMajor = "1"

// ParseDownloaded reads the backend's capture config: lenient on unknown fields, gated on the protocolVersion major.
func ParseDownloaded(r io.Reader) (Config, error) {
	var d *struct {
		ProtocolVersion string `json:"protocolVersion"`
		Enabled         bool   `json:"enabled"`
		Config
	}
	if err := json.NewDecoder(r).Decode(&d); err != nil {
		return Config{}, fmt.Errorf("capture config: %w", err)
	}
	if d == nil {
		return Config{}, errors.New("capture config: null")
	}
	if v := strings.TrimSpace(d.ProtocolVersion); v != "" {
		if major, _, _ := strings.Cut(v, "."); major != ProtocolMajor {
			return Config{}, fmt.Errorf("capture config: protocolVersion %q, want major %s", v, ProtocolMajor)
		}
	}
	if !d.Enabled {
		return Config{}, nil // records nothing, whatever else it says
	}
	if err := d.validate(); err != nil {
		return Config{}, err
	}
	return d.Config, nil
}

// validate refuses unknown levels and negative caps.
func (c Config) validate() error {
	known := func(l Level) bool { return l == LevelNone || l == LevelHeaders || l == LevelFull }
	if c.DefaultLevel != "" && !known(c.DefaultLevel) {
		return fmt.Errorf("capture config: unknown defaultLevel %q", c.DefaultLevel)
	}
	for i, rule := range c.Rules {
		if !known(rule.Level) {
			return fmt.Errorf("capture config: rule %d: unknown level %q", i, rule.Level)
		}
	}
	if c.MaxFragmentBytes < 0 || c.MaxTransactionBytes < 0 {
		return fmt.Errorf("capture config: negative cap (maxFragmentBytes %d, maxTransactionBytes %d)", c.MaxFragmentBytes, c.MaxTransactionBytes)
	}
	return nil
}
