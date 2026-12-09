// Package accesslog receives Envoy's gRPC access log; Recv only queues, so Envoy never waits on it.
package accesslog

import (
	"context"
	"errors"
	"io"
	"net/netip"
	"sync/atomic"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/grpc"
)

// DefaultQueue is how many entries wait for the worker before new ones are dropped.
const DefaultQueue = 4096

// ChainTag is the custom tag the loggers put the filter chain name in.
const ChainTag = "chain"

// MaxMessageBytes bounds one message from Envoy; Envoy flushes at 16 KiB.
const MaxMessageBytes = 1 << 20

// MaxStreams bounds the streams open at once on one connection; each Envoy worker logs over its own, one stream per logger.
const MaxStreams = 1024

// Entry is what the gateway reads from one access log entry.
type Entry struct {
	// Log is the logger's log_name.
	Log string
	// Type tells a periodic or start entry from the final one.
	Type datav3.AccessLogType
	// Source is the downstream remote address: the pod.
	Source netip.AddrPort
	// ServerName is the requested server name: the SNI, or the listener filter's synthetic name.
	ServerName string
	Chain      string
	// DownstreamFailure is why the downstream TLS handshake failed, if it did.
	DownstreamFailure string
	// UpstreamFailure is why the upstream TLS connection failed, if it did.
	UpstreamFailure string
	// BytesReceived counts the bytes read from the pod.
	BytesReceived uint64
	Flags         *datav3.ResponseFlags
	// Destination is the downstream local address: the original destination.
	Destination netip.AddrPort
	// Protocol is the HTTP version; on a connection entry, unset means no bytes reached the HTTP layer.
	Protocol datav3.HTTPAccessLogEntry_HTTPVersion
	// Details is the response code details, which carry an upstream reset's TLS error.
	Details string
}

// Stats are the receiver's counters.
type Stats struct {
	// Streams is the number of streams open now.
	Streams atomic.Int64
	// Messages and Entries count what Envoy sent.
	Messages, Entries atomic.Int64
	// Touched counts entries whose server name was passed to Touch.
	Touched atomic.Int64
	// Dropped counts entries that found the queue full.
	Dropped atomic.Int64
}

// Server is the access log service.
type Server struct {
	accesslogv3.UnimplementedAccessLogServiceServer
	// Touch marks a server name as in use.
	Touch func(name string)
	// OnEntry, when set, also gets every entry, on the worker.
	OnEntry func(Entry)
	Stats   Stats

	queue chan Entry
}

// New returns a server whose queue holds size entries (DefaultQueue when size <= 0).
func New(touch func(string), size int) *Server {
	if size <= 0 {
		size = DefaultQueue
	}
	return &Server{Touch: touch, queue: make(chan Entry, size)}
}

// Register adds the service to g.
func (s *Server) Register(g *grpc.Server) { accesslogv3.RegisterAccessLogServiceServer(g, s) }

// Run drains the queue until ctx ends, touching each name once per batch.
func (s *Server) Run(ctx context.Context) {
	names := map[string]int{}
	for {
		select {
		case <-ctx.Done():
			return
		case e := <-s.queue:
			s.handle(e, names)
			for n := len(s.queue); n > 0; n-- {
				s.handle(<-s.queue, names)
			}
			for name, entries := range names {
				s.Touch(name)
				s.Stats.Touched.Add(int64(entries))
			}
			clear(names)
		}
	}
}

func (s *Server) handle(e Entry, names map[string]int) {
	if e.ServerName != "" {
		names[e.ServerName]++
	}
	if s.OnEntry != nil {
		s.OnEntry(e)
	}
}

// StreamAccessLogs reads one Envoy stream. The log name comes only in the first message.
func (s *Server) StreamAccessLogs(stream grpc.ClientStreamingServer[accesslogv3.StreamAccessLogsMessage, accesslogv3.StreamAccessLogsResponse]) error {
	s.Stats.Streams.Add(1)
	defer s.Stats.Streams.Add(-1)
	var log string
	for {
		msg, err := stream.Recv()
		if errors.Is(err, io.EOF) {
			return stream.SendAndClose(&accesslogv3.StreamAccessLogsResponse{})
		}
		if err != nil {
			return err
		}
		s.Stats.Messages.Add(1)
		if id := msg.GetIdentifier(); id != nil {
			log = id.GetLogName()
		}
		for _, h := range msg.GetHttpLogs().GetLogEntry() {
			e := common(log, h.GetCommonProperties())
			e.BytesReceived = h.GetCommonProperties().GetDownstreamWireBytesReceived()
			e.Protocol = h.GetProtocolVersion()
			e.Details = h.GetResponse().GetResponseCodeDetails()
			s.offer(e)
		}
		for _, t := range msg.GetTcpLogs().GetLogEntry() {
			e := common(log, t.GetCommonProperties())
			e.BytesReceived = t.GetConnectionProperties().GetReceivedBytes()
			s.offer(e)
		}
	}
}

func (s *Server) offer(e Entry) {
	s.Stats.Entries.Add(1)
	select {
	case s.queue <- e:
	default:
		s.Stats.Dropped.Add(1)
	}
}

func common(log string, c *datav3.AccessLogCommon) Entry {
	e := Entry{
		Log: log, Type: c.GetAccessLogType(),
		ServerName:        c.GetTlsProperties().GetTlsSniHostname(),
		Chain:             c.GetCustomTags()[ChainTag],
		DownstreamFailure: c.GetDownstreamTransportFailureReason(),
		UpstreamFailure:   c.GetUpstreamTransportFailureReason(),
		Flags:             c.GetResponseFlags(),
	}
	e.Source = addrPort(c.GetDownstreamRemoteAddress())
	e.Destination = addrPort(c.GetDownstreamLocalAddress())
	return e
}

func addrPort(a *corev3.Address) netip.AddrPort {
	sa := a.GetSocketAddress()
	if sa == nil {
		return netip.AddrPort{}
	}
	ip, err := netip.ParseAddr(sa.GetAddress())
	if err != nil {
		return netip.AddrPort{}
	}
	return netip.AddrPortFrom(ip.Unmap(), uint16(sa.GetPortValue()))
}

// Snapshot returns the counters for the debug page.
func (s *Server) Snapshot() map[string]int64 {
	return map[string]int64{
		"streams": s.Stats.Streams.Load(), "messages": s.Stats.Messages.Load(), "entries": s.Stats.Entries.Load(),
		"touched": s.Stats.Touched.Load(), "dropped": s.Stats.Dropped.Load(), "queued": int64(len(s.queue)),
	}
}
