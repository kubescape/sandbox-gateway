package accesslog

import (
	"context"
	"net"
	"net/netip"
	"slices"
	"sync"
	"testing"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	datav3 "github.com/envoyproxy/go-control-plane/envoy/data/accesslog/v3"
	accesslogv3 "github.com/envoyproxy/go-control-plane/envoy/service/accesslog/v3"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/test/bufconn"

	"github.com/kubescape/sandbox-gateway/internal/ads"
	"github.com/kubescape/sandbox-gateway/internal/ca"
)

// serve starts s on an in-memory listener and returns a client connected to it.
func serve(t *testing.T, s *Server) accesslogv3.AccessLogServiceClient {
	t.Helper()
	lis := bufconn.Listen(1 << 20)
	g := grpc.NewServer(grpc.MaxRecvMsgSize(MaxMessageBytes))
	s.Register(g)
	go func() { _ = g.Serve(lis) }()
	t.Cleanup(g.Stop)
	conn, err := grpc.NewClient("passthrough:///als", grpc.WithTransportCredentials(insecure.NewCredentials()),
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	return accesslogv3.NewAccessLogServiceClient(conn)
}

func addr(ip string, port uint32) *corev3.Address {
	return &corev3.Address{Address: &corev3.Address_SocketAddress{SocketAddress: &corev3.SocketAddress{
		Address: ip, PortSpecifier: &corev3.SocketAddress_PortValue{PortValue: port},
	}}}
}

func tlsCommon(sni string) *datav3.AccessLogCommon {
	return &datav3.AccessLogCommon{
		DownstreamRemoteAddress: addr("10.0.0.7", 40000),
		TlsProperties:           &datav3.TLSProperties{TlsSniHostname: sni},
		CustomTags:              map[string]string{ChainTag: "tls"},
	}
}

func httpLogs(log string, snis ...string) *accesslogv3.StreamAccessLogsMessage {
	var entries []*datav3.HTTPAccessLogEntry
	for _, n := range snis {
		entries = append(entries, &datav3.HTTPAccessLogEntry{CommonProperties: tlsCommon(n)})
	}
	return &accesslogv3.StreamAccessLogsMessage{
		Identifier: &accesslogv3.StreamAccessLogsMessage_Identifier{Node: &corev3.Node{Id: "n"}, LogName: log},
		LogEntries: &accesslogv3.StreamAccessLogsMessage_HttpLogs{HttpLogs: &accesslogv3.StreamAccessLogsMessage_HTTPAccessLogEntries{LogEntry: entries}},
	}
}

// send streams msgs and waits for the server to answer the close.
func send(t *testing.T, c accesslogv3.AccessLogServiceClient, msgs ...*accesslogv3.StreamAccessLogsMessage) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	st, err := c.StreamAccessLogs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	for _, m := range msgs {
		if err := st.Send(m); err != nil {
			t.Fatal(err)
		}
	}
	if _, err := st.CloseAndRecv(); err != nil {
		t.Fatalf("close: %v", err)
	}
}

type touches struct {
	mu    sync.Mutex
	names []string
}

func (r *touches) touch(n string) { r.mu.Lock(); r.names = append(r.names, n); r.mu.Unlock() }
func (r *touches) get() []string  { r.mu.Lock(); defer r.mu.Unlock(); return slices.Clone(r.names) }

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); time.Now().Before(deadline); time.Sleep(5 * time.Millisecond) {
		if ok() {
			return
		}
	}
	t.Fatalf("timed out waiting for %s", what)
}

func TestEveryEntryWithAServerNameIsTouched(t *testing.T) {
	var got touches
	s := New(got.touch, 0)
	var entries []Entry
	var mu sync.Mutex
	s.OnEntry = func(e Entry) { mu.Lock(); entries = append(entries, e); mu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	c := serve(t, s)

	// TCP entries, as a listener log sends them: a failed handshake, and a connection with no server name.
	failed := tlsCommon("pinned.example.com")
	failed.DownstreamTransportFailureReason = "TLS_error:|268435574:SSL routines:OPENSSL_internal:TLSV1_ALERT_UNKNOWN_CA:TLS_error_end"
	failed.UpstreamTransportFailureReason = "up"
	failed.ResponseFlags = &datav3.ResponseFlags{DownstreamProtocolError: true}
	plain := &datav3.AccessLogCommon{DownstreamRemoteAddress: addr("::ffff:10.0.0.8", 1), CustomTags: map[string]string{ChainTag: "l4"}}
	tcp := &accesslogv3.StreamAccessLogsMessage{
		Identifier: &accesslogv3.StreamAccessLogsMessage_Identifier{LogName: "egress_listener"},
		LogEntries: &accesslogv3.StreamAccessLogsMessage_TcpLogs{TcpLogs: &accesslogv3.StreamAccessLogsMessage_TCPAccessLogEntries{LogEntry: []*datav3.TCPAccessLogEntry{
			{CommonProperties: failed, ConnectionProperties: &datav3.ConnectionProperties{ReceivedBytes: 517}},
			{CommonProperties: plain},
		}}},
	}
	// The second message of a stream carries no identifier: the log name stays the first one's.
	second := httpLogs("", "ip-10-0-0-9-p443.nosni.invalid")
	second.Identifier = nil
	send(t, c, httpLogs("egress_http", "api.example.com", "Mixed.Example.com"), second, tcp)

	want := []string{"Mixed.Example.com", "api.example.com", "ip-10-0-0-9-p443.nosni.invalid", "pinned.example.com"}
	waitFor(t, "4 touches", func() bool { return len(got.get()) == 4 })
	if touched := got.get(); !slices.Equal(slices.Sorted(slices.Values(touched)), want) {
		t.Fatalf("touched %v, want %v", got.get(), want)
	}
	waitFor(t, "5 entries", func() bool { mu.Lock(); defer mu.Unlock(); return len(entries) == 5 })
	if e := entries[2]; e.Log != "egress_http" || e.Chain != "tls" || e.Source != netip.MustParseAddrPort("10.0.0.7:40000") {
		t.Errorf("second message entry = %+v", e)
	}
	if e := entries[3]; e.Log != "egress_listener" || e.BytesReceived != 517 || e.UpstreamFailure != "up" ||
		e.DownstreamFailure != failed.DownstreamTransportFailureReason || !e.Flags.GetDownstreamProtocolError() {
		t.Errorf("failed handshake entry = %+v", e)
	}
	if e := entries[4]; e.ServerName != "" || e.Chain != "l4" || e.Source != netip.MustParseAddrPort("10.0.0.8:1") {
		t.Errorf("plain entry = %+v", e)
	}
	if n := s.Stats.Touched.Load(); n != 4 || s.Stats.Entries.Load() != 5 || s.Stats.Messages.Load() != 3 || s.Stats.Dropped.Load() != 0 {
		t.Errorf("stats = %v", s.Snapshot())
	}
}

// A worker that falls behind costs dropped entries, never a stalled Envoy stream or a growing queue.
func TestAFullQueueDropsAndCountsWithoutBlockingEnvoy(t *testing.T) {
	var got touches
	s := New(got.touch, 3) // no worker yet: the queue only fills
	c := serve(t, s)
	names := slices.Repeat([]string{"n.example.com"}, 50)
	send(t, c, httpLogs("egress_http", names...), httpLogs("egress_http", names...)) // returns: Recv never waited
	if s.Stats.Entries.Load() != 100 || s.Stats.Dropped.Load() != 97 || len(s.queue) != 3 {
		t.Fatalf("stats = %v", s.Snapshot())
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	waitFor(t, "the queued entries", func() bool { return s.Stats.Touched.Load() == 3 })
	// One batch of the same name takes the minter's lock once.
	waitFor(t, "the touch", func() bool { return len(got.get()) > 0 })
	if !slices.Equal(got.get(), []string{"n.example.com"}) {
		t.Fatalf("touched %v, want the name once", got.get())
	}
}

func TestAMessageOverTheBoundEndsOnlyItsStream(t *testing.T) {
	var got touches
	s := New(got.touch, 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	c := serve(t, s)
	big := httpLogs("egress_http", string(make([]byte, MaxMessageBytes)))
	st, err := c.StreamAccessLogs(ctx)
	if err != nil {
		t.Fatal(err)
	}
	_ = st.Send(big)
	if _, err := st.CloseAndRecv(); err == nil {
		t.Fatal("a message over the bound was accepted")
	}
	send(t, c, httpLogs("egress_http", "next.example.com")) // a new stream works
	waitFor(t, "the next stream's touch", func() bool { return slices.Equal(got.get(), []string{"next.example.com"}) })
}

// leaves is the minimum ads.Leaves for a minter that never renews.
type leaves struct{}

func (leaves) Leaf(string) (ca.Leaf, error) { return ca.Leaf{}, nil }
func (leaves) Forget(string)                {}
func (leaves) Signable(string) bool         { return true }

// A name with traffic is touched by its access log entries and survives idle-after; one without is released.
func TestABusyNameSurvivesIdleAfterAndAnIdleOneIsReleased(t *testing.T) {
	var mu sync.Mutex
	now := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)
	clock := func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
	m := ads.NewMinter(leaves{}, ads.MinterConfig{IdleAfter: 20 * time.Minute, Now: clock})
	for _, n := range []string{"busy.example.com", "idle.example.com"} {
		if _, err := m.Get(context.Background(), n); err != nil {
			t.Fatal(err)
		}
	}
	s := New(m.Touch, 0)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	c := serve(t, s)
	// One periodic entry a minute for an hour, as a long stream flushes them.
	for i := 1; i <= 60; i++ {
		advance(time.Minute)
		send(t, c, httpLogs("egress_http", "BUSY.example.com"))
		want := int64(i)
		waitFor(t, "the touch", func() bool { return s.Stats.Touched.Load() == want })
		m.Sweep()
	}
	if names := m.Names(); !slices.Equal(names, []string{"busy.example.com"}) {
		t.Fatalf("after an hour: names %v, want only the busy one", names)
	}
}

// A connection entry carries its original destination and protocol; a request entry its response details.
func TestTheFieldsTheFailureReportsReadAreParsed(t *testing.T) {
	s := New(func(string) {}, 0)
	var mu sync.Mutex
	var entries []Entry
	s.OnEntry = func(e Entry) { mu.Lock(); entries = append(entries, e); mu.Unlock() }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go s.Run(ctx)
	c := serve(t, s)
	conn := tlsCommon("redis.example.com")
	conn.DownstreamLocalAddress = addr("::ffff:172.30.0.30", 443)
	req := tlsCommon("mtls.example.com")
	send(t, c, &accesslogv3.StreamAccessLogsMessage{
		Identifier: &accesslogv3.StreamAccessLogsMessage_Identifier{LogName: "egress_conn"},
		LogEntries: &accesslogv3.StreamAccessLogsMessage_HttpLogs{HttpLogs: &accesslogv3.StreamAccessLogsMessage_HTTPAccessLogEntries{LogEntry: []*datav3.HTTPAccessLogEntry{
			{CommonProperties: conn, ProtocolVersion: datav3.HTTPAccessLogEntry_HTTP11},
			{CommonProperties: req, Response: &datav3.HTTPResponseProperties{ResponseCodeDetails: "upstream_reset_before_response_started{remote_connection_failure|TLS_error:...}"}},
		}}},
	})
	waitFor(t, "2 entries", func() bool { mu.Lock(); defer mu.Unlock(); return len(entries) == 2 })
	if e := entries[0]; e.Destination != netip.MustParseAddrPort("172.30.0.30:443") || e.Protocol != datav3.HTTPAccessLogEntry_HTTP11 {
		t.Errorf("connection entry = %+v", e)
	}
	if e := entries[1]; e.Destination.IsValid() || e.Protocol != datav3.HTTPAccessLogEntry_PROTOCOL_UNSPECIFIED || e.Details == "" {
		t.Errorf("request entry = %+v", e)
	}
}
