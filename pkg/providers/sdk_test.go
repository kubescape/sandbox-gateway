package providers_test

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/anthropics/anthropic-sdk-go"
	anthropicopt "github.com/anthropics/anthropic-sdk-go/option"
	"github.com/armosec/armoapi-go/armotypes/aiproviders"
	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/aws/protocol/eventstream"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/bedrockruntime"
	brtypes "github.com/aws/aws-sdk-go-v2/service/bedrockruntime/types"
	"github.com/kubescape/sandbox-gateway/pkg/evaluator"
	"github.com/kubescape/sandbox-gateway/pkg/plugin"
	"github.com/kubescape/sandbox-gateway/pkg/providers"
	"github.com/openai/openai-go/v3"
	openaiopt "github.com/openai/openai-go/v3/option"
)

const rule = "approvedModelProviders/http-confine"

// server answers every request with the evaluator's deny for provider, or with
// a stream of lead then its stream error, and counts requests so a retry shows.
func server(t *testing.T, provider string, stream bool, contentType string, lead []byte) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	ev := evaluator.New(providers.Registry{})
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		if !stream {
			st, h, body := ev.DenyResponse(provider, plugin.Verdict{Rule: rule})
			for k, vs := range h {
				w.Header()[k] = vs
			}
			w.WriteHeader(st)
			_, _ = w.Write(body)
			return
		}
		w.Header().Set("Content-Type", contentType)
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(lead)
		_, _ = w.Write(ev.StreamError(provider, "watchdog"))
	}))
	t.Cleanup(srv.Close)
	return srv, &n
}

// Each SDK retries twice on a retryable error, so one request means no retry.
func anthropicClient(url string) anthropic.Client {
	return anthropic.NewClient(anthropicopt.WithBaseURL(url), anthropicopt.WithAPIKey("x"), anthropicopt.WithMaxRetries(2))
}

func openaiClient(url string) openai.Client {
	return openai.NewClient(openaiopt.WithBaseURL(url+"/v1"), openaiopt.WithAPIKey("x"), openaiopt.WithMaxRetries(2))
}

func bedrockClient(url string) *bedrockruntime.Client {
	return bedrockruntime.New(bedrockruntime.Options{
		Region: "us-east-1", BaseEndpoint: aws.String(url), RetryMaxAttempts: 3,
		Credentials: credentials.NewStaticCredentialsProvider("AKIDEXAMPLE", "secret", ""),
	})
}

var (
	anthropicParams = anthropic.MessageNewParams{Model: "claude-x", MaxTokens: 5,
		Messages: []anthropic.MessageParam{anthropic.NewUserMessage(anthropic.NewTextBlock("hi"))}}
	openaiParams = openai.ChatCompletionNewParams{Model: "gpt-4o",
		Messages: []openai.ChatCompletionMessageParamUnion{openai.UserMessage("hi")}}
)

func requestOnce(t *testing.T, n *atomic.Int32) {
	t.Helper()
	if got := n.Load(); got != 1 {
		t.Errorf("%d requests: the SDK retried", got)
	}
}

func TestDenyAnthropicSDK(t *testing.T) {
	t.Parallel()
	srv, n := server(t, "anthropic", false, "", nil)
	c := anthropicClient(srv.URL)
	_, err := c.Messages.New(context.Background(), anthropicParams)
	var apiErr *anthropic.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || apiErr.Type() != "permission_error" {
		t.Fatalf("got %v", err)
	}
	requestOnce(t, n)
}

func TestDenyOpenAISDK(t *testing.T) {
	t.Parallel()
	srv, n := server(t, "openai", false, "", nil)
	c := openaiClient(srv.URL)
	_, err := c.Chat.Completions.New(context.Background(), openaiParams)
	var apiErr *openai.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusForbidden || apiErr.Code != "sandbox_policy_denied" {
		t.Fatalf("got %v", err)
	}
	requestOnce(t, n)
}

func TestDenyBedrockSDK(t *testing.T) {
	t.Parallel()
	srv, n := server(t, "bedrock", false, "", nil)
	_, err := bedrockClient(srv.URL).InvokeModel(context.Background(),
		&bedrockruntime.InvokeModelInput{ModelId: aws.String("anthropic.claude-v2"), Body: []byte("{}")})
	var denied *brtypes.AccessDeniedException
	if !errors.As(err, &denied) || !strings.Contains(denied.ErrorMessage(), rule) {
		t.Fatalf("got %v", err)
	}
	requestOnce(t, n)
}

func TestStreamErrorAnthropicSDK(t *testing.T) {
	t.Parallel()
	lead := []byte("event: ping\ndata: {\"type\":\"ping\"}\n\n")
	srv, n := server(t, "anthropic", true, "text/event-stream", lead)
	c := anthropicClient(srv.URL)
	s := c.Messages.NewStreaming(context.Background(), anthropicParams)
	for s.Next() {
	}
	if s.Err() == nil || !strings.Contains(s.Err().Error(), "stream ended by the sandbox gateway: watchdog") {
		t.Fatalf("got %v", s.Err())
	}
	requestOnce(t, n)
}

func TestStreamErrorOpenAISDK(t *testing.T) {
	t.Parallel()
	lead := []byte(`data: {"id":"c1","object":"chat.completion.chunk","created":1,"model":"gpt-4o","choices":[{"index":0,"delta":{"content":"hi"}}]}` + "\n\n")
	srv, n := server(t, "openai", true, "text/event-stream", lead)
	c := openaiClient(srv.URL)
	s := c.Chat.Completions.NewStreaming(context.Background(), openaiParams)
	chunks := 0
	for s.Next() {
		chunks++
	}
	if chunks != 1 || s.Err() == nil || !strings.Contains(s.Err().Error(), "stream ended by the sandbox gateway: watchdog") {
		t.Fatalf("%d chunks, error %v", chunks, s.Err())
	}
	requestOnce(t, n)
}

func TestStreamErrorBedrockSDK(t *testing.T) {
	t.Parallel()
	srv, n := server(t, "bedrock", true, "application/vnd.amazon.eventstream", chunkEvent(t, `{"type":"ping"}`))
	out, err := bedrockClient(srv.URL).InvokeModelWithResponseStream(context.Background(),
		&bedrockruntime.InvokeModelWithResponseStreamInput{ModelId: aws.String("anthropic.claude-v2"), Body: []byte("{}")})
	if err != nil {
		t.Fatal(err)
	}
	stream := out.GetStream()
	events := 0
	for range stream.Events() {
		events++
	}
	var ise *brtypes.InternalServerException
	if events != 1 || !errors.As(stream.Err(), &ise) || !strings.Contains(ise.ErrorMessage(), "watchdog") {
		t.Fatalf("%d events, error %v", events, stream.Err())
	}
	requestOnce(t, n)
}

// chunkEvent is one Bedrock event-stream chunk event carrying payload.
func chunkEvent(t *testing.T, payload string) []byte {
	t.Helper()
	body, _ := json.Marshal(map[string]string{"bytes": base64.StdEncoding.EncodeToString([]byte(payload))})
	var buf bytes.Buffer
	err := eventstream.NewEncoder().Encode(&buf, eventstream.Message{
		Headers: eventstream.Headers{
			{Name: ":message-type", Value: eventstream.StringValue("event")},
			{Name: ":event-type", Value: eventstream.StringValue("chunk")},
			{Name: ":content-type", Value: eventstream.StringValue("application/json")},
		},
		Payload: body,
	})
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// overloadServer answers every request with the overload answer for host, and records when each came.
func overloadServer(t *testing.T, host string) (*httptest.Server, *arrivals) {
	t.Helper()
	n := &arrivals{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.add()
		st, h, body := evaluator.OverloadResponse(providers.Registry{}, host)
		for k, vs := range h {
			w.Header()[k] = vs
		}
		w.WriteHeader(st)
		_, _ = w.Write(body)
	}))
	t.Cleanup(srv.Close)
	return srv, n
}

type arrivals struct {
	mu    sync.Mutex
	times []time.Time
}

func (a *arrivals) add() {
	a.mu.Lock()
	defer a.mu.Unlock()
	a.times = append(a.times, time.Now())
}

// retried checks that the SDK retried the overload twice (three requests), each after
// at least minGap; minGap is the Retry-After for an SDK that reads it, else 0.
func retried(t *testing.T, a *arrivals, minGap time.Duration) {
	t.Helper()
	a.mu.Lock()
	defer a.mu.Unlock()
	if len(a.times) != 3 {
		t.Fatalf("%d requests, want 3: the SDK did not retry", len(a.times))
	}
	for i := 1; i < len(a.times); i++ {
		if gap := a.times[i].Sub(a.times[i-1]); gap < minGap {
			t.Errorf("retry %d came after %v, before the Retry-After of %v", i, gap, minGap)
		}
	}
	t.Logf("gaps: %v, %v", a.times[1].Sub(a.times[0]), a.times[2].Sub(a.times[1]))
}

func TestOverloadAnthropicSDK(t *testing.T) {
	t.Parallel()
	srv, n := overloadServer(t, "api.anthropic.com")
	c := anthropicClient(srv.URL)
	_, err := c.Messages.New(context.Background(), anthropicParams)
	var apiErr *anthropic.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != 529 || apiErr.Type() != "overloaded_error" {
		t.Fatalf("got %v", err)
	}
	retried(t, n, aiproviders.GatewayOverloadRetryAfter)
}

func TestOverloadOpenAISDK(t *testing.T) {
	t.Parallel()
	srv, n := overloadServer(t, "api.openai.com")
	c := openaiClient(srv.URL)
	_, err := c.Chat.Completions.New(context.Background(), openaiParams)
	var apiErr *openai.Error
	if !errors.As(err, &apiErr) || apiErr.StatusCode != http.StatusServiceUnavailable || apiErr.Code != "sandbox_gateway_overloaded" {
		t.Fatalf("got %v", err)
	}
	retried(t, n, aiproviders.GatewayOverloadRetryAfter)
}

func TestOverloadBedrockSDK(t *testing.T) {
	t.Parallel()
	srv, n := overloadServer(t, "bedrock-runtime.us-east-1.amazonaws.com")
	_, err := bedrockClient(srv.URL).InvokeModel(context.Background(),
		&bedrockruntime.InvokeModelInput{ModelId: aws.String("anthropic.claude-v2"), Body: []byte("{}")})
	var busy *brtypes.ServiceUnavailableException
	if !errors.As(err, &busy) || busy.ErrorMessage() != evaluator.OverloadMessage {
		t.Fatalf("got %v", err)
	}
	retried(t, n, 0)
}
