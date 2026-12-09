package evaluator

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	sdkrpc "github.com/modelcontextprotocol/go-sdk/jsonrpc"
	"github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/kubescape/sandbox-gateway/pkg/jsonrpc"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
)

// mcpGateway stands for an MCP server behind the gateway: it answers the
// handshake itself and blocks the methods in deny with MCPDenyResponse, as the
// processor does. It counts the POSTs per method.
type mcpGateway struct {
	deny  map[string]bool
	sse   bool // answer a block as an event stream
	mu    sync.Mutex
	posts map[string]int
}

func (g *mcpGateway) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed) // no standalone stream
		return
	}
	body, _ := io.ReadAll(r.Body)
	msg := jsonrpc.Parse(body)
	req := plugin.MCPRequest{Batch: msg.Batch, EventStream: g.sse}
	for _, c := range msg.Calls {
		req.Calls = append(req.Calls, plugin.MCPCall{Method: c.Method, ID: c.ID, Tool: c.Name})
	}
	if len(req.Calls) == 0 {
		w.WriteHeader(http.StatusBadRequest)
		return
	}
	method := req.Calls[0].Method
	g.mu.Lock()
	g.posts[method]++
	g.mu.Unlock()
	if g.deny[method] {
		status, h, b := New(nil).MCPDenyResponse(req, plugin.Verdict{Rule: mcpConfine, Origin: "http/T1"})
		for k, v := range h {
			w.Header()[k] = v
		}
		w.WriteHeader(status)
		_, _ = w.Write(b)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	switch method {
	case "server/discover": // a server on an older revision: the client falls back to initialize
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + req.Calls[0].ID + `,"error":{"code":-32601,"message":"method not found"}}`))
	case "initialize":
		_, _ = w.Write([]byte(`{"jsonrpc":"2.0","id":` + req.Calls[0].ID + `,"result":{"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"mock","version":"1"}}}`))
	default:
		w.WriteHeader(http.StatusAccepted)
	}
}

func (g *mcpGateway) count(method string) int {
	g.mu.Lock()
	defer g.mu.Unlock()
	return g.posts[method]
}

func connectMCP(ctx context.Context, url string) (*mcp.ClientSession, error) {
	c := mcp.NewClient(&mcp.Implementation{Name: "sdk-test", Version: "1"}, nil)
	return c.Connect(ctx, &mcp.StreamableClientTransport{Endpoint: url, DisableStandaloneSSE: true}, nil)
}

// The official Go SDK raises the JSON-RPC error of a blocked tool call to the
// caller, with its code and message, in JSON or as an event, and sends the call once.
func TestMCPDenyResponseGoSDKToolCall(t *testing.T) {
	t.Parallel()
	for _, sse := range []bool{false, true} {
		g := &mcpGateway{deny: map[string]bool{"tools/call": true}, sse: sse, posts: map[string]int{}}
		srv := httptest.NewServer(g)
		t.Cleanup(srv.Close)
		ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		defer cancel()
		s, err := connectMCP(ctx, srv.URL)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = s.Close() }()

		_, err = s.CallTool(ctx, &mcp.CallToolParams{Name: "search"})
		var rpcErr *sdkrpc.Error
		if !errors.As(err, &rpcErr) || rpcErr.Code != MCPDeniedCode || !strings.Contains(rpcErr.Message, mcpConfine) {
			t.Fatalf("sse %v: want the JSON-RPC error, got %v", sse, err)
		}
		if n := g.count("tools/call"); n != 1 {
			t.Fatalf("sse %v: tools/call sent %d times", sse, n)
		}
		if ctx.Err() != nil {
			t.Fatalf("sse %v: the error came only at the timeout", sse)
		}
	}
}

// A blocked server fails the client's connect with the error. The SDK tries
// server/discover first and falls back to initialize once; neither is retried.
func TestMCPDenyResponseGoSDKInitialize(t *testing.T) {
	t.Parallel()
	g := &mcpGateway{deny: map[string]bool{"server/discover": true, "initialize": true}, posts: map[string]int{}}
	srv := httptest.NewServer(g)
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	_, err := connectMCP(ctx, srv.URL)
	var rpcErr *sdkrpc.Error
	if !errors.As(err, &rpcErr) || rpcErr.Code != MCPDeniedCode {
		t.Fatalf("want the JSON-RPC error, got %v", err)
	}
	if d, i := g.count("server/discover"), g.count("initialize"); d > 1 || i != 1 {
		t.Fatalf("server/discover sent %d times, initialize %d", d, i)
	}
	if ctx.Err() != nil {
		t.Fatal("the error came only at the timeout")
	}
}
