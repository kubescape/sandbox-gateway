package plugin

import "net/http"

// MCPRequest is a request in the shape of MCP's streamable HTTP transport:
// what the framework read from its headers and its JSON-RPC body. It is set
// on Request.MCP only for such a request.
type MCPRequest struct {
	// ProtocolVersion is the MCP-Protocol-Version header.
	ProtocolVersion string
	// HasSession is set when the request carries an Mcp-Session-Id.
	HasSession bool
	// Calls are the JSON-RPC messages in the body, in order. A GET that opens
	// the server's event stream, or a DELETE that ends the session, has none.
	Calls []MCPCall
	// Batch is set when the body is a JSON-RPC batch.
	Batch bool
	// Truncated is set when the body held more messages than were read.
	Truncated bool
	// Unreadable: the body or a call was not read in full, or Mcp-Method contradicts it; a cut batch sets Truncated instead.
	Unreadable bool
	// EventStream: the client accepts an event stream and not JSON, so an answer must be one.
	EventStream bool
}

// MCPCall is one JSON-RPC message of an MCP request.
type MCPCall struct {
	// Method is empty for a response to a request the server sent.
	Method string
	// ID is the JSON-RPC id as raw JSON, empty for a notification.
	ID string
	// Tool is params.name: the tool of tools/call, the prompt of prompts/get.
	Tool string
	// Unreadable is set when the method, id or tool was too long to read, or
	// was sent twice in different cases: treat the call as unknown.
	Unreadable bool
}

// MCPDenier is implemented by an Evaluator that answers a blocked MCP request
// in JSON-RPC terms. The framework calls it instead of DenyResponse when the
// request has an MCPRequest, so the client can match the error to its call.
type MCPDenier interface {
	MCPDenyResponse(r MCPRequest, v Verdict) (status int, headers http.Header, body []byte)
}
