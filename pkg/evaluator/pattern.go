package evaluator

import (
	"errors"
	"strings"
)

// Pattern syntax, as the policy catalog writes it:
//
//	*.example.com                one or more labels before example.com (not example.com itself)
//	bedrock-runtime.*.amazonaws.com   '*' inside a label matches within that label only
//	*-aiplatform.googleapis.com       same, as a label prefix
type pattern struct {
	raw       string
	anyPrefix bool     // leading "*." : one or more whole labels
	labels    []string // remaining labels; '*' matches within one label
}

func parsePattern(p string) (pattern, error) {
	p = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(p), "."))
	if p == "" || p == "*" {
		return pattern{}, errors.New("empty or match-all pattern")
	}
	pt := pattern{raw: p}
	if strings.HasPrefix(p, "*.") {
		pt.anyPrefix = true
		p = p[2:]
	}
	pt.labels = strings.Split(p, ".")
	if len(pt.labels) < 2 {
		return pattern{}, errors.New("pattern needs at least a registrable domain: " + pt.raw)
	}
	for _, l := range pt.labels {
		if l == "" {
			return pattern{}, errors.New("empty label in pattern: " + pt.raw)
		}
	}
	// The last two labels must be literal so a pattern can't span a whole TLD.
	for _, l := range pt.labels[len(pt.labels)-2:] {
		if strings.Contains(l, "*") {
			return pattern{}, errors.New("wildcard in the registrable domain: " + pt.raw)
		}
	}
	return pt, nil
}

func (pt pattern) match(host string) bool {
	hl := strings.Split(host, ".")
	n := len(pt.labels)
	if pt.anyPrefix {
		if len(hl) <= n {
			return false
		}
		hl = hl[len(hl)-n:]
	} else if len(hl) != n {
		return false
	}
	for i, l := range pt.labels {
		if !globLabel(l, hl[i]) {
			return false
		}
	}
	return true
}

// globLabel matches one DNS label against a pattern label where '*' matches any
// run of characters (never a dot: labels are already split).
func globLabel(p, s string) bool {
	if !strings.Contains(p, "*") {
		return p == s
	}
	parts := strings.Split(p, "*")
	if !strings.HasPrefix(s, parts[0]) {
		return false
	}
	s = s[len(parts[0]):]
	for i, part := range parts[1:] {
		last := i == len(parts)-2
		if last {
			return strings.HasSuffix(s, part) && len(s) >= len(part)
		}
		j := strings.Index(s, part)
		if j < 0 {
			return false
		}
		s = s[j+len(part):]
	}
	return true
}

// matchPattern reports whether host matches one host pattern. An invalid
// pattern matches nothing.
func matchPattern(p, host string) bool {
	pt, err := parsePattern(p)
	if err != nil {
		return false
	}
	return pt.match(strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), ".")))
}
