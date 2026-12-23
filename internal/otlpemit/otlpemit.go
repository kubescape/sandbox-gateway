// Package otlpemit is stage 4 (gap 6): transaction records leave the node as
// OTLP log records, the transport the sandbox pipeline already ingests.
// Records are batched and POSTed as protobuf to <endpoint>/v1/logs, or handed
// to a build's own Sender.
//
// Event family: R-L7-GW (new; the backend would need to accept it). Identity
// attributes reuse the sandbox event schema's keys where the gateway has them;
// cgroup id and pid come from the 5-tuple table, and pod / container names would
// be resolved from them by the node agent.
package otlpemit

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"

	collogs "go.opentelemetry.io/proto/otlp/collector/logs/v1"
	commonv1 "go.opentelemetry.io/proto/otlp/common/v1"
	logsv1 "go.opentelemetry.io/proto/otlp/logs/v1"

	"github.com/kubescape/sandbox-gateway/internal/record"
	resv1 "go.opentelemetry.io/proto/otlp/resource/v1"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
)

// EventFamily is the event name and family of gateway records.
const EventFamily = "R-L7-GW"

// Sender uploads one OTLP logs request.
type Sender func(ctx context.Context, req *collogs.ExportLogsServiceRequest) error

// flushTimeout bounds one whole flush, however many requests it takes.
const flushTimeout = 5 * time.Second

// maxRecordsPerRequest caps the records in one request.
const maxRecordsPerRequest = 1000

// maxRequestBytes is a gRPC collector's default limit on one encoded request.
const maxRequestBytes = 4 << 20

// Exporter batches records and sends them.
type Exporter struct {
	send     Sender
	timeout  time.Duration
	resource []*commonv1.KeyValue
	mu       sync.Mutex
	batch    []*logsv1.LogRecord
	Sent     int
	Failed   int
}

// New returns an exporter for an OTLP/HTTP endpoint (e.g. http://collector:4318).
// accountID is the tenant, sent as the "account" resource attribute, which
// the backend's ingester keys records on (SUB-9954).
func New(endpoint, nodeName, accountID string) *Exporter {
	return NewWithSender(httpSender(endpoint), nodeName, accountID)
}

// NewWithSender returns an exporter that uploads through send.
func NewWithSender(send Sender, nodeName, accountID string) *Exporter {
	return &Exporter{
		send:    send,
		timeout: flushTimeout,
		resource: []*commonv1.KeyValue{
			kv("service.name", "sandbox-egress-gateway"), kv("schema_version", "0.1"),
			kv("k8s.node.name", nodeName), kv("account", accountID),
		},
	}
}

// WithCluster adds the k8s.cluster.name resource attribute; an empty name adds nothing. Call it before the first Add.
func (e *Exporter) WithCluster(name string) *Exporter {
	if name != "" {
		e.resource = append(e.resource, kv("k8s.cluster.name", name))
	}
	return e
}

// A partial rejection is final. Retrying would duplicate the accepted records.
type rejectedRecords int64

func (n rejectedRecords) Error() string {
	return fmt.Sprintf("otlp: collector rejected_log_records=%d", int64(n))
}

// httpSender POSTs each request as protobuf to <endpoint>/v1/logs.
func httpSender(endpoint string) Sender {
	client := &http.Client{}
	return func(ctx context.Context, req *collogs.ExportLogsServiceRequest) error {
		b, err := proto.Marshal(req)
		if err != nil {
			return err
		}
		hreq, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint+"/v1/logs", bytes.NewReader(b))
		if err != nil {
			return err
		}
		hreq.Header.Set("Content-Type", "application/x-protobuf")
		resp, err := client.Do(hreq)
		if err != nil {
			return err
		}
		defer resp.Body.Close()
		if resp.StatusCode/100 != 2 {
			_, _ = io.Copy(io.Discard, resp.Body)
			return fmt.Errorf("otlp: status %d", resp.StatusCode)
		}
		// Full and partial success both use HTTP 200. Bound the decoded body
		// before unmarshalling it, including when net/http decompresses it.
		const maxResponseBytes = 4 << 20
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxResponseBytes+1))
		if err != nil {
			return fmt.Errorf("otlp: read response: %w", err)
		}
		if len(body) > maxResponseBytes {
			return fmt.Errorf("otlp: response exceeds %d bytes", maxResponseBytes)
		}
		var result collogs.ExportLogsServiceResponse
		if err := proto.Unmarshal(body, &result); err != nil {
			return fmt.Errorf("otlp: decode response: %w", err)
		}
		if n := result.GetPartialSuccess().GetRejectedLogRecords(); n != 0 {
			return rejectedRecords(n)
		}
		return nil
	}
}

// Add queues one record. attrs values are strings, ints, floats or bools.
func (e *Exporter) Add(at time.Time, attrs map[string]any) {
	r := &logsv1.LogRecord{TimeUnixNano: uint64(at.UnixNano()), ObservedTimeUnixNano: uint64(time.Now().UnixNano()),
		EventName: EventFamily, SeverityText: "INFO"}
	r.Attributes = append(r.Attributes, kv("event.family", EventFamily))
	for k, v := range attrs {
		if a := anyKV(k, v); a != nil {
			r.Attributes = append(r.Attributes, a)
		}
	}
	e.mu.Lock()
	e.batch = append(e.batch, r)
	e.mu.Unlock()
}

// Flush sends what is queued, in requests under the count and size limits.
// A failed request or an oversized record counts only its own records failed;
// records not sent before the flush deadline count failed.
func (e *Exporter) Flush() error {
	e.mu.Lock()
	batch := e.batch
	e.batch = nil
	e.mu.Unlock()
	if len(batch) == 0 {
		return nil
	}
	// Budget for the records: the limit less the empty request, and the room
	// the two enclosing length prefixes take as they grow.
	budget := maxRequestBytes - proto.Size(e.request(nil)) - 2*binary.MaxVarintLen32
	var errs []error
	sent, failed := 0, 0
	ctx, cancel := context.WithTimeout(context.Background(), e.timeout)
	defer cancel()
	expired := 0
	send := func(recs []*logsv1.LogRecord) {
		if ctx.Err() != nil {
			expired += len(recs)
			failed += len(recs)
			return
		}
		if err := e.send(ctx, e.request(recs)); err != nil {
			if n, ok := err.(rejectedRecords); ok {
				if n > 0 && n <= rejectedRecords(len(recs)) {
					sent += len(recs) - int(n)
					failed += int(n)
					errs = append(errs, err)
					return
				}
				err = fmt.Errorf("otlp: invalid rejection count %d for %d records", int64(n), len(recs))
			}
			errs = append(errs, err)
			failed += len(recs)
			return
		}
		sent += len(recs)
	}
	var chunk []*logsv1.LogRecord
	size := 0
	for _, r := range batch {
		n := proto.Size(r)
		n += 1 + protowire.SizeVarint(uint64(n)) // field tag and length prefix
		if n > budget {
			errs = append(errs, fmt.Errorf("otlp: dropped a %d-byte record over the %d-byte request limit", n, maxRequestBytes))
			failed++
			continue
		}
		if len(chunk) == maxRecordsPerRequest || size+n > budget {
			send(chunk)
			chunk, size = nil, 0
		}
		chunk = append(chunk, r)
		size += n
	}
	if len(chunk) > 0 {
		send(chunk)
	}
	if expired > 0 {
		errs = append(errs, fmt.Errorf("otlp: flush deadline passed, %d records not sent", expired))
	}
	e.mu.Lock()
	defer e.mu.Unlock()
	e.Sent += sent
	e.Failed += failed
	return errors.Join(errs...)
}

func (e *Exporter) request(recs []*logsv1.LogRecord) *collogs.ExportLogsServiceRequest {
	return &collogs.ExportLogsServiceRequest{ResourceLogs: []*logsv1.ResourceLogs{{
		Resource:  &resv1.Resource{Attributes: e.resource},
		ScopeLogs: []*logsv1.ScopeLogs{{Scope: &commonv1.InstrumentationScope{Name: record.Family}, LogRecords: recs}},
	}}}
}

// Run flushes every interval until stop is closed.
func (e *Exporter) Run(interval time.Duration, stop <-chan struct{}, onErr func(error)) {
	t := time.NewTicker(interval)
	defer t.Stop()
	for {
		select {
		case <-stop:
			if err := e.Flush(); err != nil && onErr != nil {
				onErr(err)
			}
			return
		case <-t.C:
			if err := e.Flush(); err != nil && onErr != nil {
				onErr(err)
			}
		}
	}
}

func kv(k, v string) *commonv1.KeyValue {
	return &commonv1.KeyValue{Key: k, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_StringValue{StringValue: v}}}
}

func anyKV(k string, v any) *commonv1.KeyValue {
	switch x := v.(type) {
	case string:
		if x == "" {
			return nil
		}
		return kv(k, x)
	case int:
		return &commonv1.KeyValue{Key: k, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_IntValue{IntValue: int64(x)}}}
	case int64:
		return &commonv1.KeyValue{Key: k, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_IntValue{IntValue: x}}}
	case float64:
		return &commonv1.KeyValue{Key: k, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_DoubleValue{DoubleValue: x}}}
	case bool:
		return &commonv1.KeyValue{Key: k, Value: &commonv1.AnyValue{Value: &commonv1.AnyValue_BoolValue{BoolValue: x}}}
	}
	return nil
}
