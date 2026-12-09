package extproc

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"mime"
	"net/http"
	"slices"
	"strings"

	"github.com/kubescape/sandbox-gateway/internal/sse"
	"github.com/kubescape/sandbox-gateway/pkg/jsonrpc"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// maxMCPServerRequests caps the server-sent methods a record lists.
const maxMCPServerRequests = 16

// MCPRecord is what the record keeps of an MCP transaction.
type MCPRecord struct {
	ProtocolVersion  string   `json:"protocol_version,omitempty"`
	Methods          []string `json:"methods,omitempty"`
	Tools            []string `json:"tools,omitempty"`
	Batch            bool     `json:"batch,omitempty"`
	Truncated        bool     `json:"truncated,omitempty"`
	Unreadable       bool     `json:"unreadable,omitempty"`
	ResponseMessages int      `json:"response_messages,omitempty"` // JSON-RPC messages in an event-stream response
	ServerRequests   []string `json:"server_requests,omitempty"`   // methods of the requests among them
}

// maxInflated caps what a compressed request body is decoded to; past it the body is unreadable.
const maxInflated = 4 << 20

// mcpState follows one transaction's MCP headers, its JSON-RPC body as it streams, and its event-stream response.
type mcpState struct {
	version    string
	hasSession bool
	methods    []string // the non-empty Mcp-Method headers
	streamable bool     // a POST that accepts both JSON and an event stream, as MCP clients send
	sseOnly    bool     // the client accepts an event stream and not JSON
	coding     string   // the one content coding the scanner undoes (gzip or deflate), or none
	badCoding  bool     // a content coding it cannot undo, or one that failed
	jsonBody   bool     // some Content-Type mentions JSON, or there is none
	charset    charsetKind
	highBytes  bool   // the decoded body has a NUL or a byte over 0x7f
	head       []byte // the decoded body's first bytes, to spot UTF-16 and UTF-32
	sawBody    bool
	body       jsonrpc.Scanner
	inflate    *inflater          // decodes a compressed body; it owns head, highBytes and body until finish
	finished   bool               // the body is read: later bytes are not
	fixed      bool               // the class is fixed: req is the request's class from then on
	req        *plugin.MCPRequest // what Evaluate and block got: nil for a model request or before Classify returns
	rec        *MCPRecord
	recDone    bool // rec is final, nil included
}

func (m *mcpState) headersSeen(method string, h http.Header) {
	m.version, m.hasSession = h.Get("Mcp-Protocol-Version"), h.Get("Mcp-Session-Id") != ""
	for _, v := range h.Values("Mcp-Method") {
		if v != "" {
			m.methods = append(m.methods, v)
		}
	}
	jsonType, sse := accepts(h, "application/json"), accepts(h, "text/event-stream")
	m.streamable = method == http.MethodPost && jsonType && sse
	m.sseOnly = sse && !jsonType && !accepts(h, "application/*") && !accepts(h, "*/*")
	m.coding, m.badCoding = contentCoding(h)
	m.charset, m.jsonBody = bodyCharset(h), jsonContent(h)
}

// contentCoding returns the one coding the scanner can undo, or bad for any other coding or more than one.
func contentCoding(h http.Header) (coding string, bad bool) {
	var all []string
	for _, v := range h.Values("Content-Encoding") {
		for ce := range strings.SplitSeq(v, ",") {
			if ce = strings.ToLower(strings.TrimSpace(ce)); ce != "" && ce != "identity" {
				all = append(all, ce)
			}
		}
	}
	switch {
	case len(all) == 0:
		return "", false
	case len(all) == 1 && (all[0] == "gzip" || all[0] == "x-gzip" || all[0] == "deflate"):
		return all[0], false
	}
	return "", true
}

// charsetKind is how far the scanner, which reads UTF-8, can read a declared charset.
type charsetKind int

const (
	charsetUTF8    charsetKind = iota // none, or UTF-8
	charsetASCII                      // ASCII-compatible: read as is while the body is 7-bit
	charsetForeign                    // UTF-7, UTF-16, UTF-32, any other, or one that does not parse
)

// asciiCharsets are charsets whose 7-bit bytes are ASCII; a prefix ends in "-" or "125".
var asciiCharsets = []string{"us-ascii", "ascii", "ansi_x3.4-1968", "latin1", "latin-1", "l1", "cp819", "koi8-r", "koi8-u",
	"iso-8859-", "iso8859-", "iso_8859-", "windows-125", "cp125"}

// bodyCharset is the least readable charset any Content-Type names.
func bodyCharset(h http.Header) charsetKind {
	worst := charsetUTF8
	for _, v := range h.Values("Content-Type") {
		_, params, err := mime.ParseMediaType(v)
		if err != nil {
			if strings.Contains(strings.ToLower(v), "charset") {
				return charsetForeign
			}
			continue
		}
		cs, ok := params["charset"]
		if !ok {
			continue
		}
		cs = strings.ToLower(strings.TrimSpace(cs))
		switch {
		case cs == "utf-8" || cs == "utf8":
		case charsetListed(asciiCharsets, cs):
			worst = max(worst, charsetASCII)
		default:
			return charsetForeign
		}
	}
	return worst
}

// charsetListed reports cs equal to an entry, or extending an entry that ends in "-" or "125".
func charsetListed(entries []string, cs string) bool {
	for _, e := range entries {
		if cs == e || ((strings.HasSuffix(e, "-") || strings.HasSuffix(e, "125")) && strings.HasPrefix(cs, e) && len(cs) > len(e)) {
			return true
		}
	}
	return false
}

// jsonContent reports a Content-Type that mentions JSON in any value, or none, as the routes stream them.
func jsonContent(h http.Header) bool {
	vs := h.Values("Content-Type")
	if len(vs) == 0 {
		return true
	}
	for _, ct := range vs {
		if strings.TrimSpace(ct) == "" || strings.Contains(strings.ToLower(ct), "json") {
			return true
		}
	}
	return false
}

// badBytes: the body's bytes are not UTF-8 the scanner can read, by its coding or its charset.
func (m *mcpState) badBytes() bool {
	return m.badCoding || m.charset == charsetForeign || (m.charset == charsetASCII && m.highBytes)
}

// unreadableJSON: a JSON body the scanner cannot read: a coding or charset it cannot undo, or UTF-16 or UTF-32 (a wide byte order mark, or NULs around a JSON start).
func (m *mcpState) unreadableJSON() bool {
	if !m.sawBody || !m.jsonBody {
		return false
	}
	if m.badBytes() || hasPrefix(m.head, "\xfe\xff", "\xff\xfe", "\x00\x00\xfe\xff") {
		return true
	}
	rest := bytes.Trim(m.head, "\x00")
	return len(rest) > 0 && len(rest) < len(m.head) && strings.IndexByte("{[ \t\r\n", rest[0]) >= 0
}

// highByte reports a NUL or a byte over 0x7f, which an ASCII-compatible charset does not read as UTF-8.
func highByte(p []byte) bool {
	return slices.ContainsFunc(p, func(c byte) bool { return c == 0 || c >= 0x80 })
}

func hasPrefix(b []byte, prefixes ...string) bool {
	for _, p := range prefixes {
		if bytes.HasPrefix(b, []byte(p)) {
			return true
		}
	}
	return false
}

// accepts reports whether an Accept header lists the media type.
func accepts(h http.Header, mediaType string) bool {
	for _, v := range h.Values("Accept") {
		for r := range strings.SplitSeq(v, ",") {
			t, _, _ := strings.Cut(r, ";")
			if strings.EqualFold(strings.TrimSpace(t), mediaType) {
				return true
			}
		}
	}
	return false
}

// write feeds a request body chunk to the scanner, through the decoder for a compressed body.
func (m *mcpState) write(chunk []byte) {
	if len(chunk) == 0 || m.finished {
		return
	}
	m.sawBody = true
	switch {
	case m.badCoding:
		// Bytes the scanner cannot read: not scanned.
	case m.coding != "":
		if m.inflate == nil {
			m.inflate = newInflater(m.coding, m.scan)
		}
		_, _ = m.inflate.pw.Write(chunk) // returns once the decoder has taken the chunk, or has stopped
	default:
		m.scan(chunk)
	}
}

// scan reads decoded body bytes; done once more bytes cannot change what the request is.
func (m *mcpState) scan(p []byte) (done bool) {
	if n := min(4-len(m.head), len(p)); n > 0 {
		m.head = append(m.head, p[:n]...)
	}
	if m.charset == charsetASCII && !m.highBytes {
		m.highBytes = highByte(p)
	}
	_, _ = m.body.Write(p)
	// The scanner stopped (not JSON, or data after the message), and the head is read: the rest changes nothing.
	return m.body.Done() && len(m.head) == 4
}

// finish ends the body: the decoder, if any, has read all it got and its fields are the caller's again.
func (m *mcpState) finish() {
	if m.finished {
		return
	}
	m.finished = true
	if m.inflate != nil {
		_ = m.inflate.pw.Close()
		<-m.inflate.done
		m.badCoding = m.badCoding || m.inflate.err != nil
	}
}

// request is the request as the evaluator sees it, nil without MCP headers, a JSON-RPC body or a JSON body it cannot read; unsent: the route did not send the body.
func (m *mcpState) request(unsent bool) *plugin.MCPRequest {
	m.finish()
	msg := m.body.Message()
	rpc := msg.IsJSONRPC()
	if m.version == "" && !m.hasSession && len(m.methods) == 0 && !m.streamable && !rpc && !m.unreadableJSON() {
		return nil
	}
	r := &plugin.MCPRequest{ProtocolVersion: m.version, HasSession: m.hasSession, EventStream: m.sseOnly}
	if rpc {
		r.Batch, r.Truncated = msg.Batch, msg.Truncated
		r.Calls = make([]plugin.MCPCall, 0, len(msg.Calls))
		for _, c := range msg.Calls {
			r.Calls = append(r.Calls, plugin.MCPCall{Method: c.Method, ID: c.ID, Tool: c.Name, Unreadable: c.Unreadable})
			r.Unreadable = r.Unreadable || c.Unreadable
		}
	}
	// A body not read in full, or a method header it contradicts, hides what the server will run.
	if unsent || (m.sawBody && (m.badBytes() || !msg.Complete || msg.Trailing || !rpc)) {
		r.Unreadable = true
	}
	for _, want := range m.methods {
		if !methodsAre(r.Calls, want) {
			r.Unreadable = true
		}
	}
	return r
}

// classify fixes the class once Classify has run: a model request is not MCP, nor is one to a provider host unless its body is JSON-RPC.
func (m *mcpState) classify(provider string, hasModel, unsent bool) *plugin.MCPRequest {
	m.finish()
	m.fixed, m.req = true, nil
	if !hasModel && (provider == "" || m.body.Message().IsJSONRPC()) {
		m.req = m.request(unsent)
	}
	return m.req
}

// fix fixes the class as it stands, not MCP when Classify never returned, so the deny and the record agree.
func (m *mcpState) fix() {
	m.fixed = true
}

// inflater decodes a compressed body on its own goroutine, handing the decoded bytes to scan.
type inflater struct {
	pw   *io.PipeWriter
	done chan struct{}
	err  error // set before done closes
}

var (
	errInflateDone    = errors.New("extproc: decoder stopped")
	errInflateTooBig  = errors.New("extproc: decoded body over the cap")
	errInflateTrailer = errors.New("extproc: data after the compressed body")
)

func newInflater(coding string, scan func([]byte) bool) *inflater {
	pr, pw := io.Pipe()
	f := &inflater{pw: pw, done: make(chan struct{})}
	go func() {
		defer close(f.done)
		f.err = inflate(coding, pr, scan)
		_ = pr.CloseWithError(errInflateDone) // a writer returns at once from then on
	}()
	return f
}

// inflate decodes r to scan until scan is done; the decoder's errors are inflate's.
func inflate(coding string, r io.Reader, scan func([]byte) bool) error {
	dec := newDecoder(coding, r)
	defer func() { _ = dec.Close() }()
	if _, err := io.Copy(scanWriter(scan), dec); !errors.Is(err, errScanDone) {
		return err
	}
	return nil
}

// decoder reads r through one gzip or deflate coding, up to maxInflated bytes; a coding that fails, runs over or is followed by data is an error.
type decoder struct {
	coding string
	br     *bufio.Reader // the decoders read from it as is, so data after the stream stays in it
	dec    io.ReadCloser // opened by the first Read, which reads the header
	n      int
	err    error
}

func newDecoder(coding string, r io.Reader) *decoder {
	return &decoder{coding: coding, br: bufio.NewReader(r)}
}

func (d *decoder) Read(p []byte) (int, error) {
	if d.err != nil {
		return 0, d.err
	}
	if d.dec == nil {
		if d.dec, d.err = openDecoder(d.coding, d.br); d.err != nil {
			if errors.Is(d.err, io.EOF) {
				d.err = io.ErrUnexpectedEOF // an empty body is no stream in the coding
			}
			return 0, d.err
		}
	}
	n, err := d.dec.Read(p)
	d.n += n
	switch {
	case d.n > maxInflated:
		err = errInflateTooBig
	case errors.Is(err, io.EOF):
		if _, e := d.br.ReadByte(); e == nil {
			err = errInflateTrailer
		}
	}
	d.err = err
	return n, err
}

func (d *decoder) Close() error {
	if d.dec == nil {
		return nil
	}
	return d.dec.Close()
}

func openDecoder(coding string, r io.Reader) (io.ReadCloser, error) {
	if coding == "deflate" {
		return zlib.NewReader(r)
	}
	z, err := gzip.NewReader(r)
	if err != nil {
		return nil, err // not a nil *gzip.Reader in the interface
	}
	return z, nil
}

// errScanDone stops the decoder once the scanner needs no more.
var errScanDone = errors.New("extproc: scanner done")

type scanWriter func([]byte) bool

func (w scanWriter) Write(p []byte) (int, error) {
	if w(p) {
		return len(p), errScanDone
	}
	return len(p), nil
}

// methodsAre reports whether calls hold a method and every method is want.
func methodsAre(calls []plugin.MCPCall, want string) bool {
	n := 0
	for _, c := range calls {
		if c.Method == "" {
			continue
		}
		if c.Method != want {
			return false
		}
		n++
	}
	return n > 0
}

// record returns the record's MCP part, built on the first call; nil for a transaction that is not MCP.
func (m *mcpState) record() *MCPRecord {
	if m.recDone {
		return m.rec
	}
	m.recDone = true
	r := m.req
	if !m.fixed {
		r = m.request(false)
	}
	if r == nil {
		return nil
	}
	m.rec = &MCPRecord{ProtocolVersion: r.ProtocolVersion, Batch: r.Batch, Truncated: r.Truncated, Unreadable: r.Unreadable}
	for _, c := range r.Calls {
		if c.Method != "" {
			m.rec.Methods = append(m.rec.Methods, c.Method)
		}
		if c.Tool != "" {
			m.rec.Tools = append(m.rec.Tools, c.Tool)
		}
	}
	return m.rec
}

// event reads one event of the response stream as a JSON-RPC message.
func (m *mcpState) event(ev sse.Event) {
	rec := m.record()
	if rec == nil {
		return
	}
	msg := jsonrpc.Parse([]byte(ev.Data))
	if !msg.IsJSONRPC() {
		return
	}
	for _, c := range msg.Calls {
		rec.ResponseMessages++
		if c.Method != "" && c.ID != "" && len(rec.ServerRequests) < maxMCPServerRequests {
			rec.ServerRequests = append(rec.ServerRequests, c.Method)
		}
	}
}

// gatewayAttrs adds the MCP part of a record to its gateway attributes.
func (r *MCPRecord) gatewayAttrs(g map[string]any, server string) {
	if r == nil {
		return
	}
	g["mcp_server"] = server
	for k, v := range map[string]string{
		"mcp_method": strings.Join(r.Methods, ","), "mcp_tool": strings.Join(r.Tools, ","),
		"mcp_protocol_version": r.ProtocolVersion, "mcp_server_requests": strings.Join(r.ServerRequests, ","),
	} {
		if v != "" {
			g[k] = v
		}
	}
	if r.Batch {
		g["mcp_batch"] = true
	}
	if r.Truncated {
		g["mcp_truncated"] = true
	}
	if r.Unreadable {
		g["mcp_unreadable"] = true
	}
	if r.ResponseMessages > 0 {
		g["mcp_response_messages"] = r.ResponseMessages
	}
}
