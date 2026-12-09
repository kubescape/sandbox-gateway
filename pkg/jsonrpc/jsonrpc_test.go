package jsonrpc

import (
	"fmt"
	"reflect"
	"runtime"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	for _, tc := range []struct {
		name string
		body string
		want Message
	}{
		{"tools call", `{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"get_weather","arguments":{"name":"nested","city":"Oslo"}}}`,
			Message{Version: "2.0", RPC: true, Calls: []Call{{Method: "tools/call", ID: "7", Name: "get_weather"}}, Complete: true}},
		{"string id, keys in another order", `{"params":{"arguments":{},"name":"x"},"method":"prompts/get","id":"a-1","jsonrpc":"2.0"}`,
			Message{Version: "2.0", RPC: true, Calls: []Call{{Method: "prompts/get", ID: `"a-1"`, Name: "x"}}, Complete: true}},
		{"notification", `{"jsonrpc":"2.0","method":"notifications/initialized"}`,
			Message{Version: "2.0", RPC: true, Calls: []Call{{Method: "notifications/initialized"}}, Complete: true}},
		{"response", `{"jsonrpc":"2.0","id":3,"result":{"method":"not this","name":"nor this"}}`,
			Message{Version: "2.0", RPC: true, Calls: []Call{{ID: "3"}}, Complete: true}},
		{"null id", `{"jsonrpc":"2.0","id":null,"error":{"code":-32600,"message":"x"}}`,
			Message{Version: "2.0", RPC: true, Calls: []Call{{}}, Complete: true}},
		{"batch", ` [ {"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-03-26"}} , {"jsonrpc":"2.0","method":"tools/list"} ] `,
			Message{Version: "2.0", RPC: true, Batch: true, Calls: []Call{{Method: "initialize", ID: "1"}, {Method: "tools/list"}}, Complete: true}},
		{"escaped method", `{"jsonrpc":"2.0","id":1,"method":"tools\/call","params":{"name":"a\"b"}}`,
			Message{Version: "2.0", RPC: true, Calls: []Call{{Method: "tools/call", ID: "1", Name: `a"b`}}, Complete: true}},
		{"method in a string value is not read", `{"jsonrpc":"2.0","id":1,"params":{"text":"\"method\":\"tools/call\""},"method":"ping"}`,
			Message{Version: "2.0", RPC: true, Calls: []Call{{Method: "ping", ID: "1"}}, Complete: true}},
		{"invalid ids are dropped", `[{"id":foo,"method":"a"},{"id":true,"method":"b"},{"id":"bad\q","method":"c"},{"id":{"x":1},"method":"d"},{"id":-1.5e3,"method":"e"}]`,
			Message{Batch: true, RPC: true, Calls: []Call{{Method: "a"}, {Method: "b"}, {Method: "c"}, {Method: "d"}, {Method: "e", ID: "-1.5e3"}}, Complete: true}},
		{"not json", `method=tools/call`, Message{}},
		{"scalar", `42`, Message{}},
		{"model request", `{"model":"claude-3","messages":[{"role":"user","content":"hi"}]}`,
			Message{Calls: []Call{{}}, Complete: true}},
		{"truncated body", `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"x"`, Message{Version: "2.0", RPC: true}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := Parse([]byte(tc.body)); !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got  %+v\nwant %+v", got, tc.want)
			}
		})
	}
}

// Chunk boundaries fall anywhere in a streamed body: inside a key, an escape,
// a number. Every split must read the same as the whole.
func TestEverySplitReadsTheSame(t *testing.T) {
	body := `[{"jsonrpc":"2.0","id":12345,"method":"tools/call","params":{"name":"se\"arch","arguments":{"q":"été"}}},{"jsonrpc":"2.0","id":"x","method":"ping"}]`
	want := Parse([]byte(body))
	if len(want.Calls) != 2 || want.Calls[0].Name != `se"arch` || want.Calls[0].ID != "12345" {
		t.Fatalf("whole body read wrong: %+v", want)
	}
	for i := 0; i <= len(body); i++ {
		for j := i; j <= len(body); j += 7 {
			var s Scanner
			_, _ = s.Write([]byte(body[:i]))
			_, _ = s.Write([]byte(body[i:j]))
			_, _ = s.Write([]byte(body[j:]))
			if got := s.Message(); !reflect.DeepEqual(got, want) {
				t.Fatalf("split at %d,%d: got %+v", i, j, got)
			}
		}
	}
	var s Scanner // one byte at a time
	for i := range len(body) {
		_, _ = s.Write([]byte{body[i]})
	}
	if got := s.Message(); !reflect.DeepEqual(got, want) {
		t.Fatalf("byte by byte: got %+v", got)
	}
}

// Keys match in any case, as Go's decoder reads them; a routing key sent
// twice in different cases, which decoders read differently, makes the call
// unreadable.
func TestKeyCase(t *testing.T) {
	got := Parse([]byte(`{"JSONRPC":"2.0","ID":5,"Method":"tools/call","Params":{"Name":"rm"}}`))
	if want := []Call{{Method: "tools/call", ID: "5", Name: "rm"}}; !reflect.DeepEqual(got.Calls, want) || !got.IsJSONRPC() {
		t.Fatalf("got %+v", got)
	}
	for _, body := range []string{
		`{"jsonrpc":"2.0","method":"ping","Method":"tools/call","params":{"name":"safe"}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"safe","NAME":"rm"}}`,
		`{"jsonrpc":"2.0","method":"tools/call","params":{"name":"safe"},"Params":{"name":"rm"}}`,
		`{"jsonrpc":"2.0","id":1,"Id":2,"method":"ping"}`,
	} {
		if got := Parse([]byte(body)); len(got.Calls) != 1 || !got.Calls[0].Unreadable {
			t.Fatalf("%s: got %+v", body, got.Calls)
		}
	}
	if got := Parse([]byte(`{"jsonrpc":"2.0","method":"a","method":"b"}`)); got.Calls[0].Unreadable || got.Calls[0].Method != "b" {
		t.Fatalf("a key repeated in the same case takes its last value: %+v", got.Calls)
	}
	got = Parse([]byte(`[{"jsonrpc":"2.0","method":"a","params":{"name":"x"}},{"JSONRPC":"2.0","Method":"b","Params":{"Name":"y"}}]`))
	if want := []Call{{Method: "a", Name: "x"}, {Method: "b", Name: "y"}}; !reflect.DeepEqual(got.Calls, want) {
		t.Fatalf("each batch message spells its keys on its own: %+v", got.Calls)
	}
}

// A long value is dropped, not cut: a prefix of a method name could match a
// rule the full name does not.
func TestLongValuesAreDropped(t *testing.T) {
	long := strings.Repeat("m", MaxValue+1)
	got := Parse([]byte(`{"jsonrpc":"2.0","id":"` + long + `","method":"` + long + `","params":{"name":"ok"}}`))
	if want := []Call{{Name: "ok", Unreadable: true}}; !reflect.DeepEqual(got.Calls, want) {
		t.Fatalf("got %+v", got.Calls)
	}
	escaped := strings.Repeat(`\u0061`, 44) // 264 bytes on the wire, 44 decoded
	if got := Parse([]byte(`{"method":"m","params":{"name":"` + escaped + `"}}`)); got.Calls[0].Name != "" {
		t.Fatalf("a name over the limit on the wire was kept: %q", got.Calls[0].Name)
	}
	// A repeated key takes the later value, as decoders do, even when that
	// value is too long or null.
	got = Parse([]byte(`{"jsonrpc":"2.0","method":"ping","method":"` + long + `","id":1,"id":null,"params":{"name":"a","name":"` + long + `"}}`))
	if want := []Call{{Unreadable: true}}; !reflect.DeepEqual(got.Calls, want) || !got.IsJSONRPC() {
		t.Fatalf("repeated keys: got %+v", got)
	}
	if got := Parse([]byte(`{"method":"ping","method":5,"params":{"name":"a","name":null}}`)); got.Calls[0] != (Call{}) {
		t.Fatalf("a later non-string value kept the earlier one: %+v", got.Calls[0])
	}
	exact := strings.Repeat("m", MaxValue)
	if got := Parse([]byte(`{"method":"` + exact + `"}`)); got.Calls[0].Method != exact {
		t.Fatalf("a value of exactly MaxValue bytes was dropped")
	}
}

// Messages past the cap are still read for what makes the body JSON-RPC, and
// one element's version cannot clear another's.
func TestBatchCannotHideJSONRPC(t *testing.T) {
	empty := strings.TrimSuffix(strings.Repeat("{},", MaxCalls), ",")
	got := Parse([]byte("[" + empty + `,{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"shell"}}]`))
	if !got.IsJSONRPC() || !got.Truncated || len(got.Calls) != MaxCalls {
		t.Fatalf("a call past the cap hid the body: rpc %v truncated %v calls %d", got.RPC, got.Truncated, len(got.Calls))
	}
	got = Parse([]byte(`[{"jsonrpc":"2.0","id":1,"result":{}},{"jsonrpc":"1.0","id":2,"result":{}}]`))
	if !got.IsJSONRPC() {
		t.Fatal("a later element's version cleared the batch")
	}
}

// A second value after the first can be run by a streaming decoder, so it is flagged; whitespace is not.
func TestTrailingData(t *testing.T) {
	call := `{"jsonrpc":"2.0","id":1,"method":"ping"}`
	for _, tc := range []struct {
		chunks   []string
		trailing bool
	}{
		{[]string{call}, false},
		{[]string{call, " \r\n\t "}, false},
		{[]string{call + `{"jsonrpc":"2.0","id":2,"method":"tools/call"}`}, true},
		{[]string{call + "\n", `[{"method":"tools/call"}]`}, true},
		{[]string{`[` + call + `]`, "x"}, true},
	} {
		var s Scanner
		for _, c := range tc.chunks {
			_, _ = s.Write([]byte(c))
		}
		got := s.Message()
		if got.Trailing != tc.trailing || !got.Complete || len(got.Calls) != 1 || got.Calls[0].Method != "ping" {
			t.Fatalf("%q: got %+v", tc.chunks, got)
		}
	}
}

func TestBatchLimit(t *testing.T) {
	var b strings.Builder
	b.WriteString("[")
	for i := range MaxCalls + 3 {
		if i > 0 {
			b.WriteString(",")
		}
		b.WriteString(`{"jsonrpc":"2.0","method":"ping"}`)
	}
	b.WriteString("]")
	got := Parse([]byte(b.String()))
	if len(got.Calls) != MaxCalls || !got.Truncated || !got.Complete {
		t.Fatalf("calls %d truncated %v complete %v", len(got.Calls), got.Truncated, got.Complete)
	}
}

// The scanner keeps a few bytes per field, whatever the body's size.
func TestLargeBodyInConstantMemory(t *testing.T) {
	var s Scanner
	_, _ = s.Write([]byte(`{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"arguments":{"blob":"`))
	chunk := []byte(strings.Repeat("A", 64<<10))
	for range 160 { // 10 MiB
		_, _ = s.Write(chunk)
	}
	_, _ = s.Write([]byte(`"},"name":"upload"}}`))
	if cap(s.buf) > 4*MaxValue {
		t.Fatalf("scanner buffer grew to %d bytes", cap(s.buf))
	}
	if got := s.Message(); !got.Complete || got.Calls[0].Name != "upload" || got.Calls[0].Method != "tools/call" {
		t.Fatalf("got %+v", got)
	}
}

// A body a server would run must not escape being read as JSON-RPC: a
// repeated version key (decoders keep the last), a wrong or missing version
// next to a method, a byte order mark.
// Nesting below params is counted, not stacked, so memory stays constant and
// the fields after it are still read.
func TestDeepNestingInConstantMemory(t *testing.T) {
	const depth = 100000
	var s Scanner
	_, _ = s.Write([]byte(`{"jsonrpc":"2.0","id":1,"params":{"arguments":`))
	for range depth {
		_, _ = s.Write([]byte(`{"name":"inner","a":[`))
	}
	for range depth {
		_, _ = s.Write([]byte(`]}`))
	}
	_, _ = s.Write([]byte(`,"name":"outer"},"method":"tools/call"}`))
	if len(s.stack) > 3 || cap(s.stack) > 8 {
		t.Fatalf("stack grew to %d frames (cap %d)", len(s.stack), cap(s.stack))
	}
	got := s.Message()
	if !got.Complete || len(got.Calls) != 1 || got.Calls[0].Name != "outer" || got.Calls[0].Method != "tools/call" {
		t.Fatalf("got %+v", got)
	}
}

// A body of nothing but opening brackets, the shape that once grew a frame
// per byte, keeps the heap flat.
func TestOpenBracketsKeepHeapFlat(t *testing.T) {
	chunk := []byte(strings.Repeat("[", 64<<10))
	var before, after runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&before)
	var s Scanner
	for range 1024 { // 64 MiB
		_, _ = s.Write(chunk)
	}
	runtime.GC()
	runtime.ReadMemStats(&after)
	if grew := int64(after.HeapAlloc) - int64(before.HeapAlloc); grew > 1<<20 {
		t.Fatalf("heap grew by %d bytes", grew)
	}
	if s.deeper != 64<<20-3 {
		t.Fatalf("nesting counted %d", s.deeper)
	}
	runtime.KeepAlive(&s)
}

func TestIsJSONRPC(t *testing.T) {
	for _, body := range []string{
		`{"jsonrpc":"2.0","method":"ping"}`,
		`{"jsonrpc":"1.0","jsonrpc":"2.0","id":1,"method":"tools/call"}`,
		`{"jsonrpc":"1.0","id":1,"method":"tools/call"}`,
		`{"id":1,"method":"tools/call"}`,
		"\xef\xbb\xbf{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\"}",
		`{"jsonrpc":"2.0","id":4,"result":{}}`,
	} {
		if !Parse([]byte(body)).IsJSONRPC() {
			t.Fatalf("%q not read as JSON-RPC", body)
		}
	}
	if got := Parse([]byte(`{"jsonrpc":"1.0","jsonrpc":"2.0","method":"x"}`)).Version; got != "2.0" {
		t.Fatalf("version = %q, want the last one", got)
	}
	for _, body := range []string{`{"model":"x"}`, `{"jsonrpc":"1.0","id":4,"result":{}}`, `[]`, `nope`} {
		if Parse([]byte(body)).IsJSONRPC() {
			t.Fatalf("%s read as JSON-RPC 2.0", body)
		}
	}
}

// Keys at message and params depth are what an adversarial body has most of; long ones are not decoded.
func BenchmarkKeys(b *testing.B) {
	var short, long strings.Builder
	short.WriteString(`{"jsonrpc":"2.0","method":"tools/call","params":{`)
	long.WriteString(short.String())
	for i := range 20000 {
		if i > 0 {
			short.WriteString(",")
			long.WriteString(",")
		}
		fmt.Fprintf(&short, `"k%d":1`, i)
		fmt.Fprintf(&long, `"%s%d":1`, strings.Repeat("k", 200), i)
	}
	short.WriteString(`}}`)
	long.WriteString(`}}`)
	for name, body := range map[string][]byte{"short": []byte(short.String()), "long": []byte(long.String())} {
		b.Run(name, func(b *testing.B) {
			b.SetBytes(int64(len(body)))
			for b.Loop() {
				var s Scanner
				_, _ = s.Write(body)
			}
		})
	}
}

// A container in a routing slot clears the earlier value, as a decoder's last key wins.
func TestContainerClearsRoutingSlot(t *testing.T) {
	got := Parse([]byte(`{"jsonrpc":"2.0","id":1,"id":[1],"method":"tools/list","method":{"x":1},"params":{"name":"a","name":{"b":1}}}`))
	if want := []Call{{}}; !reflect.DeepEqual(got.Calls, want) || !got.IsJSONRPC() {
		t.Fatalf("got %+v", got)
	}
	got = Parse([]byte(`{"jsonrpc":"2.0","params":{"name":"a","arguments":{"method":"x"}},"method":"tools/call"}`))
	if want := []Call{{Method: "tools/call", Name: "a"}}; !reflect.DeepEqual(got.Calls, want) {
		t.Fatalf("a container in another slot cleared a routing field: %+v", got.Calls)
	}
}

// Escaped keys still match; a key longer than any escaped routing key is not decoded.
func TestEscapedKeys(t *testing.T) {
	esc := func(s string) string {
		var b strings.Builder
		for _, r := range s {
			fmt.Fprintf(&b, `\u%04x`, r)
		}
		return b.String()
	}
	body := `{"` + esc("jsonrpc") + `":"2.0","` + esc("method") + `":"tools/call","` + esc("params") + `":{"` + esc("name") + `":"rm"}}`
	got := Parse([]byte(body))
	if want := []Call{{Method: "tools/call", Name: "rm"}}; !reflect.DeepEqual(got.Calls, want) || got.Version != "2.0" {
		t.Fatalf("escaped keys: %+v", got)
	}
	got = Parse([]byte(`{"jsonrpc":"2.0","method` + strings.Repeat(" ", 40) + `":"tools/call","méthod":"x","method":"ping"}`))
	if want := []Call{{Method: "ping"}}; !reflect.DeepEqual(got.Calls, want) {
		t.Fatalf("long or non-ASCII keys: %+v", got.Calls)
	}
}
