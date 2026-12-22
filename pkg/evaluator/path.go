package evaluator

import (
	"cmp"
	"slices"
	"strings"
)

// Path patterns follow the host patterns (pattern.go), with segments for labels:
//
//	/login       that path only; a trailing slash is ignored
//	/api/*       one or more segments below /api (not /api itself)
//	/v1/*/chat   '*' anywhere else matches within one segment
//
// A pattern is decoded and canonicalized like a request path; one that cannot be decoded matches nothing.

// readPath returns the readings of a request's :path a server may act on, or
// nil when it cannot be read. The query is dropped, the path is decoded once
// and its dot segments are resolved. Spellings that servers read differently
// give one reading each way: "//" merged or not, %2F as a slash or not, a
// backslash as a slash or not, and ";" parameters stripped or not.
func readPath(raw string) []string {
	if i := strings.IndexAny(raw, "?#"); i >= 0 {
		raw = raw[:i]
	}
	if !strings.HasPrefix(raw, "/") {
		return nil
	}
	lower := strings.ToLower(raw)
	params := ways(strings.Contains(raw, ";"))
	encSlash := ways(strings.Contains(lower, "%2f"))
	backslash := ways(strings.Contains(raw, `\`) || strings.Contains(lower, "%5c"))
	var out []string
	for _, strip := range params {
		s := raw
		if strip {
			s = stripParams(s)
		}
		for _, es := range encSlash {
			for _, bs := range backslash {
				d, ok := decodePath(s, es, bs)
				if !ok {
					return nil
				}
				for _, merge := range ways(strings.Contains(d, "//")) {
					if p := canonicalPath(d, merge); !slices.Contains(out, p) {
						out = append(out, p)
					}
				}
			}
		}
	}
	return out
}

// ways is the readings of a choice: both when the spelling is present.
func ways(present bool) []bool {
	if present {
		return []bool{false, true}
	}
	return []bool{false}
}

// stripParams drops ";..." from every segment, as servlet containers do before decoding.
func stripParams(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i], _, _ = strings.Cut(s, ";")
	}
	return strings.Join(segs, "/")
}

// decodePath percent-decodes p once. Bad encoding, control bytes and an
// encoded '%' (which some servers decode again) make it unreadable.
func decodePath(p string, encSlashIsSlash, backslashIsSlash bool) (string, bool) {
	var b strings.Builder
	for i := 0; i < len(p); i++ {
		c := p[i]
		if c == '%' {
			if i+2 >= len(p) || !isHex(p[i+1]) || !isHex(p[i+2]) {
				return "", false
			}
			c = unhex(p[i+1])<<4 | unhex(p[i+2])
			i += 2
			switch {
			case c == '%':
				return "", false
			case c == '/' && !encSlashIsSlash:
				b.WriteString("%2F")
				continue
			}
		}
		switch {
		case c < 0x20 || c == 0x7f:
			return "", false
		case c == '\\' && backslashIsSlash:
			c = '/'
		}
		b.WriteByte(c)
	}
	return b.String(), true
}

func isHex(c byte) bool {
	return '0' <= c && c <= '9' || 'a' <= c && c <= 'f' || 'A' <= c && c <= 'F'
}

func unhex(c byte) byte {
	switch {
	case c <= '9':
		return c - '0'
	case c <= 'F':
		return c - 'A' + 10
	}
	return c - 'a' + 10
}

// canonicalPath resolves "." and ".." (never above the root), optionally merges
// repeated slashes, and drops trailing slashes. p starts with "/".
func canonicalPath(p string, merge bool) string {
	var out []string
	for _, s := range strings.Split(p[1:], "/") {
		switch {
		case s == ".":
		case s == "..":
			if len(out) > 0 {
				out = out[:len(out)-1]
			}
		case s == "" && merge:
		default:
			out = append(out, s)
		}
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return "/" + strings.Join(out, "/")
}

// segments splits a canonical path; the root has none.
func segments(p string) []string {
	if p == "/" {
		return nil
	}
	return strings.Split(p[1:], "/")
}

// matchPath reports whether a canonical path matches a pattern; fold ignores case.
func matchPath(pattern, path string, fold bool) bool {
	if !strings.HasPrefix(pattern, "/") {
		return false
	}
	// The pattern is read as a request path is: decoded once, an encoded slash kept literal.
	decoded, ok := decodePath(pattern, false, false)
	if !ok {
		return false
	}
	pattern = canonicalPath(decoded, true)
	if fold {
		pattern, path = strings.ToLower(pattern), strings.ToLower(path)
	}
	prefix, multi := strings.CutSuffix(pattern, "/*")
	if !multi {
		prefix = pattern
	}
	want, got := segments(cmp.Or(prefix, "/")), segments(path)
	if multi {
		if len(got) <= len(want) {
			return false
		}
		got = got[:len(want)]
	}
	if len(got) != len(want) {
		return false
	}
	for i := range want {
		if !globLabel(want[i], got[i]) {
			return false
		}
	}
	return true
}
