// Command mock serves the gateway's provider-shaped answers to the provider
// SDKs: under /deny every request gets the evaluator's DenyResponse; under
// /overload the answer to a request shed under overload; under
// /stream a stream starts and ends with its StreamError; under /fail a 500,
// which the SDKs retry, as the control for the request count. The provider
// comes from the path. GET /_count gives the requests seen per path and resets them;
// GET /_gaps gives the seconds between those requests, before /_count resets them.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"flag"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/sandbox-gateway/pkg/providers"
)

var ev = evaluator.New(providers.Registry{})

// hostOf is a host each provider serves inference on.
var hostOf = map[string]string{
	"anthropic": "api.anthropic.com",
	"openai":    "api.openai.com",
	"bedrock":   "bedrock-runtime.us-east-1.amazonaws.com",
	"sagemaker": "runtime.sagemaker.us-east-1.amazonaws.com",
}

// providerOf picks the provider from the API path.
func providerOf(path string) string {
	switch {
	case strings.Contains(path, "/v1/messages"):
		return "anthropic"
	case strings.HasPrefix(path, "/model/"):
		return "bedrock"
	case strings.HasPrefix(path, "/endpoints/"):
		return "sagemaker"
	}
	return "openai"
}

func main() {
	addr := flag.String("addr", "127.0.0.1:18090", "listen address")
	flag.Parse()
	var mu sync.Mutex
	counts := map[string]int{}
	var times []time.Time
	http.HandleFunc("/_gaps", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		gaps := []float64{}
		for i := 1; i < len(times); i++ {
			gaps = append(gaps, float64(times[i].Sub(times[i-1]).Milliseconds())/1000)
		}
		_ = json.NewEncoder(w).Encode(gaps)
	})
	http.HandleFunc("/_count", func(w http.ResponseWriter, _ *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		_ = json.NewEncoder(w).Encode(counts)
		counts, times = map[string]int{}, nil
	})
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		counts[r.URL.Path]++
		times = append(times, time.Now())
		mu.Unlock()
		kind, path, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
		path = "/" + path
		provider := providerOf(path)
		if kind == "fail" {
			http.Error(w, `{"error":{"type":"api_error","message":"control"}}`, http.StatusInternalServerError)
			return
		}
		if kind == "overload" {
			st, h, body := evaluator.OverloadResponse(providers.Registry{}, hostOf[provider])
			for k, vs := range h {
				w.Header()[k] = vs
			}
			w.WriteHeader(st)
			_, _ = w.Write(body)
			return
		}
		if kind == "deny" {
			st, h, body := ev.DenyResponse(provider, plugin.Verdict{Rule: "approvedModelProviders/http-confine"})
			for k, vs := range h {
				w.Header()[k] = vs
			}
			w.WriteHeader(st)
			_, _ = w.Write(body)
			return
		}
		ct, lead := "text/event-stream", leadFor(provider, path)
		if provider == "bedrock" {
			ct = "application/vnd.amazon.eventstream"
		}
		w.Header().Set("Content-Type", ct)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(lead)
		w.(http.Flusher).Flush()
		time.Sleep(50 * time.Millisecond)
		_, _ = w.Write(ev.StreamError(provider, "watchdog"))
	})
	log.Printf("listening on %s", *addr)
	log.Fatal(http.ListenAndServe(*addr, nil)) //nolint:gosec // a local spike server
}

// leadFor is the start of a normal stream, before the gateway cuts it.
func leadFor(provider, path string) []byte {
	switch provider {
	case "anthropic":
		return []byte(sse("message_start", `{"type":"message_start","message":{"id":"msg_1","type":"message","role":"assistant","model":"claude-x","content":[],"stop_reason":null,"stop_sequence":null,"usage":{"input_tokens":1,"output_tokens":1}}}`) +
			sse("content_block_start", `{"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`) +
			sse("content_block_delta", `{"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"hel"}}`))
	case "bedrock":
		if strings.HasSuffix(path, "/converse-stream") {
			return awsEvent("messageStart", `{"role":"assistant"}`)
		}
		chunk, _ := json.Marshal(map[string]string{"bytes": base64.StdEncoding.EncodeToString([]byte(`{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","content":[],"model":"claude","usage":{"input_tokens":1,"output_tokens":1}}}`))})
		return awsEvent("chunk", string(chunk))
	}
	if strings.HasSuffix(path, "/responses") {
		return []byte(sse("response.created", `{"type":"response.created","sequence_number":0,"response":{"id":"resp_1","object":"response","created_at":1,"status":"in_progress","model":"gpt-4o","output":[],"parallel_tool_calls":true,"tool_choice":"auto","tools":[]}}`))
	}
	return []byte(sse("", `{"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"role":"assistant","content":"hel"},"finish_reason":null}]}`))
}

func sse(event, data string) string {
	if event == "" {
		return "data: " + data + "\n\n"
	}
	return "event: " + event + "\ndata: " + data + "\n\n"
}

func awsEvent(eventType, payload string) []byte {
	var buf bytes.Buffer
	_ = eventstream.NewEncoder().Encode(&buf, eventstream.Message{
		Headers: eventstream.Headers{
			{Name: ":message-type", Value: eventstream.StringValue("event")},
			{Name: ":event-type", Value: eventstream.StringValue(eventType)},
			{Name: ":content-type", Value: eventstream.StringValue("application/json")},
		},
		Payload: []byte(payload),
	})
	return buf.Bytes()
}
