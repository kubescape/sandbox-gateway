// Package jsonrpc reads the routing fields of a JSON-RPC 2.0 message, or a
// batch of them, in constant memory: each call's method, id and params.name.
// MCP's streamable HTTP transport sends these as request bodies and as the
// data of server-sent events. A body can be large (a tool's arguments, a
// resource's contents) while the fields a gateway routes on are a few bytes,
// so the Scanner is fed the body chunk by chunk and never holds it.
package jsonrpc

import (
	"encoding/json"
	"strings"
)

// Default limits.
const (
	MaxValue = 256 // bytes kept per field value
	MaxCalls = 64  // messages read from one batch

	maxKey = 44 // "jsonrpc", the longest routing key, with every byte escaped and its quotes
)

// Call is one JSON-RPC message.
type Call struct {
	// Method is empty for a response.
	Method string
	// ID is the id as raw JSON, a valid string with its quotes or a number;
	// empty for a notification. Any other id, or one longer than MaxValue,
	// is dropped.
	ID string
	// Name is params.name, which tools/call and prompts/get carry.
	Name string
	// Unreadable is set when a routing field (method, id, params.name) was
	// longer than MaxValue, or appeared twice spelled in different cases,
	// which decoders read differently: the call's fields cannot be trusted.
	Unreadable bool
}

// Message is what a Scanner read.
type Message struct {
	Version   string // the last "jsonrpc" read, as decoders keep the last of a repeated key
	Calls     []Call
	Batch     bool // the body is a JSON array of messages
	Truncated bool // a batch held more than MaxCalls messages
	RPC       bool // some message, past MaxCalls included, has "jsonrpc": "2.0" or a method; sticky
	Complete  bool // the outermost value ended
	Trailing  bool // something other than whitespace follows the outermost value
}

// IsJSONRPC reports whether the body is JSON-RPC: some message has
// "jsonrpc": "2.0" or a method (RPC), and there is at least one message. A
// method alone counts, so a wrong version, another batch element's version
// or a message past MaxCalls cannot hide a call from the gateway.
func (m Message) IsJSONRPC() bool {
	return m.RPC && (len(m.Calls) > 0 || m.Truncated)
}

// Parse reads one complete message from data.
func Parse(data []byte) Message {
	var s Scanner
	_, _ = s.Write(data)
	return s.Message()
}

type frame struct {
	obj       bool
	expectKey bool
	key       string
}

// Scanner reads a message from the chunks written to it. The zero value is
// ready to use. It is not a validator: it checks structure only as far as it
// needs to find the fields, and stops at the first byte that cannot start a
// JSON object or array.
type Scanner struct {
	stack   []frame // at most msgAt+1 frames: deeper containers are only counted
	deeper  int     // containers open below the last frame
	msgAt   int     // stack depth of a message object: 1, or 2 in a batch
	started bool
	stopped bool // not JSON, or data after the outermost value
	msg     Message
	cur     *Call
	past    bool              // cur is a message past MaxCalls: read for RPC, not kept
	seen    map[string]string // routing keys of cur and of its params, folded to the spelling first seen

	inStr, esc, isKey bool
	inScalar          bool
	field             string // what the token being read is: "", key, method, id, name, jsonrpc
	buf               []byte
	over              bool
}

// Write feeds the next chunk. It never fails.
func (s *Scanner) Write(p []byte) (int, error) {
	for _, c := range p {
		if s.stopped {
			break
		}
		if s.msg.Complete {
			s.trailing(c)
			continue
		}
		s.step(c)
	}
	return len(p), nil
}

// Done reports that the scanner reads no more: later bytes cannot change the Message.
func (s *Scanner) Done() bool { return s.stopped }

// Message returns what has been read so far.
func (s *Scanner) Message() Message {
	m := s.msg
	m.Calls = append([]Call(nil), m.Calls...)
	return m
}

func (s *Scanner) step(c byte) {
	if s.inStr {
		s.strByte(c)
		return
	}
	if s.inScalar {
		if !isDelim(c) {
			s.keep(c)
			return
		}
		s.endScalar()
	}
	if isSpace(c) {
		return
	}
	if !s.started && (c == 0xEF || c == 0xBB || c == 0xBF) {
		return // a UTF-8 byte order mark, which decoders that strip it accept
	}
	if !s.started {
		s.started = true
		switch c {
		case '{':
			s.msgAt = 1
		case '[':
			s.msgAt, s.msg.Batch = 2, true
		default:
			s.stopped = true
			return
		}
	}
	switch c {
	case '{', '[':
		if f := s.valueField(); f != "" {
			s.begin(f)
			s.store(false) // a container in a routing slot clears its earlier value
		}
		s.push(c == '{')
	case '}', ']':
		s.pop()
	case ',':
		if t := s.top(); t != nil && t.obj && s.deeper == 0 {
			t.expectKey, t.key = true, ""
		}
	case ':':
	case '"':
		s.inStr, s.esc = true, false
		s.isKey = s.deeper == 0 && s.top() != nil && s.top().obj && s.top().expectKey
		if s.isKey {
			s.begin("key")
		} else {
			s.begin(s.valueField())
		}
		s.keep(c)
	default:
		s.inScalar = true
		s.begin(s.valueField())
		s.keep(c)
	}
}

// trailing checks a byte after the outermost value: a streaming decoder may run a second value.
func (s *Scanner) trailing(c byte) {
	if !isSpace(c) {
		s.msg.Trailing, s.stopped = true, true
	}
}

func isSpace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\n' || c == '\r'
}

func isDelim(c byte) bool {
	return isSpace(c) || c == ',' || c == '}' || c == ']' || c == ':'
}

func (s *Scanner) top() *frame {
	if len(s.stack) == 0 {
		return nil
	}
	return &s.stack[len(s.stack)-1]
}

// valueField names the field the value about to start fills, if any.
func (s *Scanner) valueField() string {
	d := len(s.stack)
	t := s.top()
	if t == nil || !t.obj || s.cur == nil || s.deeper > 0 {
		return ""
	}
	switch {
	case d == s.msgAt:
		for _, k := range []string{"method", "id", "jsonrpc"} {
			if strings.EqualFold(t.key, k) {
				return k
			}
		}
	case d == s.msgAt+1 && strings.EqualFold(t.key, "name") && strings.EqualFold(s.stack[s.msgAt-1].key, "params"):
		return "name"
	}
	return ""
}

// noteKey marks the call Unreadable when a routing key comes back spelled in
// another case: Go's decoder matches keys case-insensitively, others do not.
func (s *Scanner) noteKey(key string) {
	d := len(s.stack)
	if s.cur == nil || s.deeper > 0 {
		return
	}
	var slot string
	switch {
	case d == s.msgAt:
		for _, k := range []string{"method", "id", "jsonrpc", "params"} {
			if strings.EqualFold(key, k) {
				slot = k
			}
		}
	case d == s.msgAt+1 && strings.EqualFold(s.stack[s.msgAt-1].key, "params") && strings.EqualFold(key, "name"):
		slot = "params.name"
	}
	if slot == "" {
		return
	}
	if first, ok := s.seen[slot]; !ok {
		s.seen[slot] = key
	} else if first != key {
		s.cur.Unreadable = true
	}
}

func (s *Scanner) begin(field string) {
	s.field, s.buf, s.over = field, s.buf[:0], false
}

func (s *Scanner) keep(c byte) {
	if s.field == "" || s.over {
		return
	}
	limit := MaxValue + 2 // the quotes do not count against the limit
	if s.field == "key" {
		limit = maxKey // a longer key is no routing key, so it is not decoded
	}
	if len(s.buf) >= limit {
		s.over = true
		return
	}
	s.buf = append(s.buf, c)
}

func (s *Scanner) strByte(c byte) {
	s.keep(c)
	switch {
	case s.esc:
		s.esc = false
	case c == '\\':
		s.esc = true
	case c == '"':
		s.inStr = false
		if s.isKey {
			if t := s.top(); t != nil {
				t.key, t.expectKey = s.text(), false
				s.noteKey(t.key)
			}
			return
		}
		s.store(true)
	}
}

func (s *Scanner) endScalar() {
	s.inScalar = false
	s.store(false)
}

// text decodes the captured string, or "" when it ran over the limit.
func (s *Scanner) text() string {
	if s.over {
		return ""
	}
	if plainASCII(s.buf) {
		return string(s.buf[1 : len(s.buf)-1])
	}
	var v string
	if json.Unmarshal(s.buf, &v) != nil {
		return ""
	}
	return v
}

// plainASCII reports a quoted string of printable ASCII with no escapes, which decodes to itself.
func plainASCII(b []byte) bool {
	if len(b) < 2 || b[0] != '"' || b[len(b)-1] != '"' {
		return false
	}
	for _, c := range b[1 : len(b)-1] {
		if c < 0x20 || c > 0x7e || c == '\\' || c == '"' {
			return false
		}
	}
	return true
}

// store records the value just read. Like a decoder, a repeated key takes
// the later value, so a later value that is null, invalid or too long clears
// the earlier one; one too long also marks the call Unreadable.
func (s *Scanner) store(quoted bool) {
	field := s.field
	s.field = ""
	if field == "" || s.cur == nil {
		return
	}
	if s.over && field != "jsonrpc" {
		s.cur.Unreadable = true
	}
	switch field {
	case "id":
		s.cur.ID = ""
		if !s.over && validID(s.buf) {
			s.cur.ID = string(s.buf)
		}
	case "method":
		s.cur.Method = ""
		if quoted {
			s.cur.Method = s.text()
			// A method too long to read is still a method.
			s.msg.RPC = s.msg.RPC || s.cur.Method != "" || s.over
		}
	case "name":
		s.cur.Name = ""
		if quoted {
			s.cur.Name = s.text()
		}
	case "jsonrpc":
		if quoted && !s.over {
			s.msg.Version = s.text()
			s.msg.RPC = s.msg.RPC || s.msg.Version == "2.0"
		}
	}
}

// validID reports whether raw is an id JSON-RPC allows besides null: a valid
// JSON string or number.
func validID(raw []byte) bool {
	if len(raw) == 0 || !json.Valid(raw) {
		return false
	}
	c := raw[0]
	return c == '"' || c == '-' || (c >= '0' && c <= '9')
}

func (s *Scanner) push(obj bool) {
	if len(s.stack) > s.msgAt {
		s.deeper++
		return
	}
	s.stack = append(s.stack, frame{obj: obj, expectKey: obj})
	if obj && len(s.stack) == s.msgAt {
		s.cur, s.past = &Call{}, len(s.msg.Calls) >= MaxCalls
		if s.seen == nil {
			s.seen = map[string]string{}
		}
		clear(s.seen)
		s.msg.Truncated = s.msg.Truncated || s.past
	}
}

func (s *Scanner) pop() {
	if s.deeper > 0 {
		s.deeper--
		return
	}
	if len(s.stack) == 0 {
		s.stopped = true
		return
	}
	t := s.stack[len(s.stack)-1]
	if t.obj && len(s.stack) == s.msgAt && s.cur != nil {
		if !s.past {
			s.msg.Calls = append(s.msg.Calls, *s.cur)
		}
		s.cur = nil
	}
	s.stack = s.stack[:len(s.stack)-1]
	if len(s.stack) == 0 {
		s.msg.Complete = true
	}
}
