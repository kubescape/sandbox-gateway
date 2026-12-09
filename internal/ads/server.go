// Package ads serves Envoy its listeners, routes and leaf certificates over
// one delta ADS stream.
//
// Listeners and routes are set by the reconcile loop and pushed as they
// change. A route change reaches Envoy over RDS, so no listener changes. Leaves
// are asked for by Envoy's on_demand_secret selector, one name per SNI, and
// every ask is answered: with a leaf, or with the name in removed_resources,
// which fails that handshake at once. Envoy never asks again for a name it
// holds, so renewed leaves are pushed, and idle names are released with
// removed_resources.
package ads

import (
	"context"
	"errors"
	"hash/fnv"
	"io"
	"log/slog"
	"sort"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	corev3 "github.com/envoyproxy/go-control-plane/envoy/config/core/v3"
	listenerv3 "github.com/envoyproxy/go-control-plane/envoy/config/listener/v3"
	routev3 "github.com/envoyproxy/go-control-plane/envoy/config/route/v3"
	tlsv3 "github.com/envoyproxy/go-control-plane/envoy/extensions/transport_sockets/tls/v3"
	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/anypb"

	"github.com/kubescape/sandbox-gateway/internal/ca"
)

// xDS type URLs served here.
const (
	ListenerTypeURL = "type.googleapis.com/envoy.config.listener.v3.Listener"
	RouteTypeURL    = "type.googleapis.com/envoy.config.route.v3.RouteConfiguration"
	SecretTypeURL   = "type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.Secret"
)

// maxPerResponse bounds the resources in one pushed response.
const maxPerResponse = 1000

// Stats are counters for the debug page.
type Stats struct {
	Streams      atomic.Int64 // open streams
	Answered     atomic.Int64 // secret asks answered with a leaf
	Refused      atomic.Int64 // secret asks answered with removed_resources
	Renewed      atomic.Int64 // leaves pushed because they changed
	Released     atomic.Int64 // names pushed in removed_resources as idle
	ListenerPush atomic.Int64
	RoutePush    atomic.Int64
	Acks, Nacks  atomic.Int64
}

// Server implements the delta Aggregated Discovery Service.
type Server struct {
	discoveryv3.UnimplementedAggregatedDiscoveryServiceServer
	minter *Minter
	log    *slog.Logger
	Stats  Stats
	// OnReject, when set, is called after an Envoy refuses listeners or routes, with the type URL.
	OnReject func(typeURL string)
	// RenewEvery is how often cached leaves are checked for renewal and idle
	// names swept. Default 1m.
	RenewEvery time.Duration

	nonce atomic.Uint64

	mu      sync.Mutex
	kinds   map[string]*kind // by type URL: listeners and routes
	changed chan struct{}    // closed and remade on every listener or route change
	streams map[*stream]struct{}
	kick    chan struct{}
}

// kind is one resource type the reconcile loop sets as a whole.
type kind struct {
	what string // for logs
	// wildcard: every resource goes to every stream, else only subscribed names.
	wildcard  bool
	res       map[string]*discoveryv3.Resource // name -> resource with its version
	version   string                           // hash over every resource
	acked     string                           // last version an Envoy accepted
	rejected  string
	rejectMsg string
	pushes    *atomic.Int64
	// seq numbers each version set, so a wait can ask for "this one or a later one".
	seq                   uint64
	ackedSeq, rejectedSeq uint64
	answered              chan struct{} // closed and remade on every ACK or NACK
}

// ErrListenersRejected is a listener version at or past the one waited for that Envoy refused.
var ErrListenersRejected = errors.New("ads: envoy rejected the listeners")

func newKind(what string, wildcard bool, pushes *atomic.Int64) *kind {
	return &kind{what: what, wildcard: wildcard, res: map[string]*discoveryv3.Resource{}, pushes: pushes,
		answered: make(chan struct{})}
}

// setLocked takes a new version and numbers it.
func (k *kind) setLocked(version string) {
	k.version = version
	k.seq++
}

// ackLocked records that an Envoy holds version, numbered seq.
func (k *kind) ackLocked(version string, seq uint64) {
	k.acked = version
	if seq > k.ackedSeq {
		k.ackedSeq = seq
	}
	k.wakeLocked()
}

// rejectLocked records that an Envoy refused version, numbered seq.
func (k *kind) rejectLocked(version, msg string, seq uint64) {
	k.rejected, k.rejectMsg = version, msg
	if seq > k.rejectedSeq {
		k.rejectedSeq = seq
	}
	k.wakeLocked()
}

func (k *kind) wakeLocked() {
	close(k.answered)
	k.answered = make(chan struct{})
}

// New returns a server that mints through minter.
func New(minter *Minter, log *slog.Logger) *Server {
	if log == nil {
		log = slog.Default()
	}
	s := &Server{
		minter: minter, log: log,
		changed: make(chan struct{}),
		streams: map[*stream]struct{}{},
		kick:    make(chan struct{}, 1),
	}
	s.kinds = map[string]*kind{
		ListenerTypeURL: newKind("listeners", true, &s.Stats.ListenerPush),
		RouteTypeURL:    newKind("routes", false, &s.Stats.RoutePush),
	}
	return s
}

type namedMsg interface {
	proto.Message
	GetName() string
}

// SetListeners replaces the listeners. It reports whether they changed;
// when they did not, nothing is pushed.
func (s *Server) SetListeners(listeners ...*listenerv3.Listener) (bool, error) {
	return set(s, ListenerTypeURL, listeners)
}

// SetRoutes replaces the route configurations, as SetListeners does.
func (s *Server) SetRoutes(routes ...*routev3.RouteConfiguration) (bool, error) {
	return set(s, RouteTypeURL, routes)
}

func set[T namedMsg](s *Server, typeURL string, msgs []T) (bool, error) {
	byName, version, err := encode(typeURL, msgs)
	if err != nil {
		return false, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.kinds[typeURL]
	if version == k.version {
		return false, nil
	}
	k.res = byName
	k.setLocked(version)
	close(s.changed)
	s.changed = make(chan struct{})
	return true, nil
}

// ListenerSeq returns the sequence number of the listener version set last; 0 before any.
func (s *Server) ListenerSeq() uint64 {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.kinds[ListenerTypeURL].seq
}

// WaitListenersAcked returns once an Envoy (any of them) accepted listener version seq or a later one, and fails on a refusal or ctx.
func (s *Server) WaitListenersAcked(ctx context.Context, seq uint64) error {
	if seq == 0 {
		return errors.New("ads: no listener version to wait for")
	}
	for {
		s.mu.Lock()
		k := s.kinds[ListenerTypeURL]
		acked, rejected, answered := k.ackedSeq, k.rejectedSeq, k.answered
		s.mu.Unlock()
		switch {
		case acked >= seq:
			return nil
		case rejected >= seq:
			return ErrListenersRejected
		}
		select {
		case <-answered:
		case <-ctx.Done():
			return ctx.Err()
		}
	}
}

// RoutesRejected reports whether an Envoy refused exactly these route configurations last.
func (s *Server) RoutesRejected(routes ...*routev3.RouteConfiguration) bool {
	_, version, err := encode(RouteTypeURL, routes)
	s.mu.Lock()
	defer s.mu.Unlock()
	return err == nil && version == s.kinds[RouteTypeURL].rejected
}

// encode gives each resource its version, and the version of the whole set.
func encode[T namedMsg](typeURL string, msgs []T) (map[string]*discoveryv3.Resource, string, error) {
	byName := make(map[string]*discoveryv3.Resource, len(msgs))
	names := make([]string, 0, len(msgs))
	all := fnv.New64a()
	for _, m := range msgs {
		raw, err := proto.MarshalOptions{Deterministic: true}.Marshal(m)
		if err != nil {
			return nil, "", err
		}
		h := fnv.New64a()
		_, _ = h.Write(raw)
		byName[m.GetName()] = &discoveryv3.Resource{
			Name: m.GetName(), Version: strconv.FormatUint(h.Sum64(), 16),
			Resource: &anypb.Any{TypeUrl: typeURL, Value: raw},
		}
		names = append(names, m.GetName())
	}
	sort.Strings(names)
	for _, n := range names {
		_, _ = all.Write([]byte(n + "@" + byName[n].GetVersion() + "\x00"))
	}
	return byName, strconv.FormatUint(all.Sum64(), 16), nil
}

// Connected reports whether at least one Envoy has an ADS stream open.
func (s *Server) Connected() bool { return s.Stats.Streams.Load() > 0 }

// Version returns the listener version set last, the last one an Envoy
// accepted, and the last one refused with its reason.
func (s *Server) Version() (current, acked, rejected, reason string) {
	return s.version(ListenerTypeURL)
}

// RouteVersion is Version for the route configurations.
func (s *Server) RouteVersion() (current, acked, rejected, reason string) {
	return s.version(RouteTypeURL)
}

func (s *Server) version(typeURL string) (current, acked, rejected, reason string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.kinds[typeURL]
	return k.version, k.acked, k.rejected, k.rejectMsg
}

// Kick checks every cached leaf now. Call it after the intermediate changed.
func (s *Server) Kick() {
	select {
	case s.kick <- struct{}{}:
	default:
	}
}

// Run renews leaves and releases idle names until ctx ends. replaced, when
// set, returns a channel closed when the intermediate is replaced.
func (s *Server) Run(ctx context.Context, replaced func() <-chan struct{}) {
	every := s.RenewEvery
	if every <= 0 {
		every = time.Minute
	}
	t := time.NewTicker(every)
	defer t.Stop()
	next := func() <-chan struct{} {
		if replaced == nil {
			return nil
		}
		return replaced()
	}
	r := next()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		case <-s.kick:
		case <-r:
		}
		// Taken before Maintain, so a replace during it runs Maintain again.
		r = next()
		s.Maintain()
	}
}

// Maintain releases idle names and pushes every leaf that changed since it
// was sent: renewed, or re-minted under a new intermediate.
func (s *Server) Maintain() {
	if gone := s.minter.Sweep(); len(gone) > 0 {
		s.Stats.Released.Add(int64(len(gone)))
		for _, st := range s.allStreams() {
			st.remove(gone)
		}
		s.log.Info("released idle names", "names", len(gone))
	}
	for _, st := range s.allStreams() {
		st.renew()
	}
}

func (s *Server) allStreams() []*stream {
	s.mu.Lock()
	defer s.mu.Unlock()
	out := make([]*stream, 0, len(s.streams))
	for st := range s.streams {
		out = append(out, st)
	}
	return out
}

func (s *Server) nextNonce() string { return strconv.FormatUint(s.nonce.Add(1), 10) }

// StreamAggregatedResources is not served: the bootstrap asks for delta.
func (s *Server) StreamAggregatedResources(discoveryv3.AggregatedDiscoveryService_StreamAggregatedResourcesServer) error {
	return status.Error(codes.Unimplemented, "ads: only the delta transport is served")
}

// stream is one Envoy's ADS stream.
type stream struct {
	s      *Server
	gs     discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesServer
	ctx    context.Context
	mu     sync.Mutex            // guards Send and the maps below
	closed bool                  // no Send after the handler returned
	leaves map[string]string     // secret name -> version sent
	sent   map[string]*sentState // by type URL: listeners and routes
}

// sentState is what one stream holds of one kind.
type sentState struct {
	versions map[string]string      // name -> version sent
	nonces   map[string]sentVersion // response nonce -> kind version
	subs     map[string]bool        // names subscribed to; unused for a wildcard kind
	held     bool                   // versions came from Envoy's initial_resource_versions
	asked    bool                   // Envoy asked for this kind on this stream
}

// DeltaAggregatedResources serves one stream.
func (s *Server) DeltaAggregatedResources(gs discoveryv3.AggregatedDiscoveryService_DeltaAggregatedResourcesServer) error {
	ctx, cancel := context.WithCancel(gs.Context())
	defer cancel()
	st := &stream{s: s, gs: gs, ctx: ctx, leaves: map[string]string{}, sent: map[string]*sentState{}}
	for typeURL := range s.kinds {
		st.sent[typeURL] = &sentState{versions: map[string]string{}, nonces: map[string]sentVersion{}, subs: map[string]bool{}}
	}
	s.mu.Lock()
	s.streams[st] = struct{}{}
	s.mu.Unlock()
	s.Stats.Streams.Add(1)
	defer func() {
		s.mu.Lock()
		delete(s.streams, st)
		s.mu.Unlock()
		st.mu.Lock()
		st.closed = true
		st.mu.Unlock()
		s.Stats.Streams.Add(-1)
	}()

	recvErr := make(chan error, 1)
	reqs := make(chan *discoveryv3.DeltaDiscoveryRequest)
	go func() {
		for {
			req, err := gs.Recv()
			if err != nil {
				recvErr <- err
				return
			}
			select {
			case reqs <- req:
			case <-ctx.Done():
				return
			}
		}
	}()

	for {
		// One snapshot of every kind per pass, then routes before listeners: a pushed
		// listener never comes ahead of the routes set before it.
		s.mu.Lock()
		changed := s.changed
		snap := make(map[string]kindSnap, len(s.kinds))
		for typeURL, k := range s.kinds {
			snap[typeURL] = kindSnap{k: k, version: k.version, seq: k.seq, res: k.res, wildcard: k.wildcard}
		}
		s.mu.Unlock()
		for _, typeURL := range []string{RouteTypeURL, ListenerTypeURL} {
			if err := st.push(typeURL, snap[typeURL]); err != nil {
				return err
			}
			if f := betweenPushes.Load(); typeURL == RouteTypeURL && f != nil {
				(*f)()
			}
		}
		select {
		case <-ctx.Done():
			return nil
		case err := <-recvErr:
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		case req := <-reqs:
			switch req.GetTypeUrl() {
			case ListenerTypeURL, RouteTypeURL:
				st.onRequest(req)
			case SecretTypeURL:
				st.onSecretRequest(req)
			default:
				return status.Errorf(codes.InvalidArgument, "ads: type %q is not served here", req.GetTypeUrl())
			}
		case <-changed:
		}
	}
}

func (st *stream) sendLocked(resp *discoveryv3.DeltaDiscoveryResponse) error {
	if st.closed {
		return nil
	}
	resp.Nonce = st.s.nextNonce()
	return st.gs.Send(resp)
}

// onRequest records subscriptions, held versions and an ACK or NACK.
func (st *stream) onRequest(req *discoveryv3.DeltaDiscoveryRequest) {
	s := st.s
	st.mu.Lock()
	ss := st.sent[req.GetTypeUrl()]
	ss.asked = true
	sent := ss.nonces[req.GetResponseNonce()]
	version := sent.version
	delete(ss.nonces, req.GetResponseNonce())
	if req.GetResponseNonce() == "" && len(req.GetInitialResourceVersions()) > 0 {
		for name, v := range req.GetInitialResourceVersions() {
			ss.versions[name] = v
			ss.subs[name] = true
		}
		ss.held = true
	}
	for _, n := range req.GetResourceNamesSubscribe() {
		ss.subs[n] = true
	}
	for _, n := range req.GetResourceNamesUnsubscribe() {
		delete(ss.subs, n)
		delete(ss.versions, n)
	}
	st.mu.Unlock()
	if req.GetResponseNonce() == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.kinds[req.GetTypeUrl()]
	if d := req.GetErrorDetail(); d != nil {
		s.Stats.Nacks.Add(1)
		k.rejectLocked(version, d.GetMessage(), sent.seq)
		s.log.Error("envoy rejected the "+k.what, "version", version, "error", d.GetMessage())
		if s.OnReject != nil {
			go s.OnReject(req.GetTypeUrl())
		}
		return
	}
	s.Stats.Acks.Add(1)
	if version != "" {
		k.ackLocked(version, sent.seq)
	}
}

// sentVersion is the kind version a response carried, and its sequence number.
type sentVersion struct {
	version string
	seq     uint64
}

// push sends what differs from what this stream holds, once Envoy asked for the kind.
// kindSnap is one kind's state as a push pass saw it.
type kindSnap struct {
	k        *kind
	version  string
	seq      uint64
	res      map[string]*discoveryv3.Resource
	wildcard bool
}

func (st *stream) push(typeURL string, snap kindSnap) error {
	s := st.s
	k, version, current, wildcard := snap.k, snap.version, snap.res, snap.wildcard
	st.mu.Lock()
	defer st.mu.Unlock()
	ss := st.sent[typeURL]
	if !ss.asked || version == "" {
		return nil // not asked for, or nothing set yet; Envoy waits
	}
	resp := &discoveryv3.DeltaDiscoveryResponse{TypeUrl: typeURL, SystemVersionInfo: version}
	for name, r := range current {
		if (wildcard || ss.subs[name]) && ss.versions[name] != r.GetVersion() {
			resp.Resources = append(resp.Resources, r)
		}
	}
	for name := range ss.versions {
		if _, ok := current[name]; !ok {
			resp.RemovedResources = append(resp.RemovedResources, name)
		}
	}
	if len(resp.Resources) == 0 && len(resp.RemovedResources) == 0 {
		// A reconnecting Envoy that already holds every current resource has
		// accepted them; nothing is sent, so no ACK will come.
		if ss.held && holdsAll(ss.versions, current) {
			ss.held = false
			s.mu.Lock()
			if k.version == version {
				k.ackLocked(version, snap.seq)
			}
			s.mu.Unlock()
		}
		return nil
	}
	ss.held = false
	sort.Slice(resp.Resources, func(i, j int) bool { return resp.Resources[i].GetName() < resp.Resources[j].GetName() })
	sort.Strings(resp.RemovedResources)
	if err := st.sendLocked(resp); err != nil {
		return err
	}
	for _, r := range resp.Resources {
		ss.versions[r.GetName()] = r.GetVersion()
	}
	for _, n := range resp.RemovedResources {
		delete(ss.versions, n)
	}
	ss.nonces[resp.GetNonce()] = sentVersion{version, snap.seq}
	k.pushes.Add(1)
	return nil
}

// holdsAll reports whether held has every resource of current at its version.
func holdsAll(held map[string]string, current map[string]*discoveryv3.Resource) bool {
	for name, r := range current {
		if held[name] != r.GetVersion() {
			return false
		}
	}
	return true
}

// onSecretRequest answers every name asked for. Names Envoy already holds
// from an earlier stream are adopted, not rate limited.
func (st *stream) onSecretRequest(req *discoveryv3.DeltaDiscoveryRequest) {
	s := st.s
	if d := req.GetErrorDetail(); d != nil {
		s.Stats.Nacks.Add(1)
		s.log.Warn("envoy rejected secrets", "nonce", req.GetResponseNonce(), "error", d.GetMessage())
	} else if req.GetResponseNonce() != "" {
		s.Stats.Acks.Add(1)
	}
	if gone := req.GetResourceNamesUnsubscribe(); len(gone) > 0 {
		st.mu.Lock()
		for _, n := range gone {
			delete(st.leaves, n)
		}
		st.mu.Unlock()
	}
	held := req.GetInitialResourceVersions()
	if len(held) > 0 {
		names := make([]string, 0, len(held))
		for n := range held {
			names = append(names, n)
		}
		sort.Strings(names)
		go st.adopt(names, held)
	}
	for _, name := range req.GetResourceNamesSubscribe() {
		if _, ok := held[name]; ok {
			continue // adopted above
		}
		go st.answer(name)
	}
}

// answer sends a leaf for name, or refuses it. It never leaves an ask
// unanswered: a stream that ends first has no one left to answer.
func (st *stream) answer(name string) {
	leaf, err := st.s.minter.Get(st.ctx, name)
	if err != nil {
		if st.ctx.Err() != nil {
			return
		}
		st.refuse([]string{name}, err)
		return
	}
	st.sendLeaves([]named{{name, leaf}}, false)
}

// adopt takes the names Envoy kept across a reconnect. A name whose version
// is current is left as Envoy holds it.
func (st *stream) adopt(names []string, held map[string]string) {
	var out []named
	var refused []string
	var why error
	for _, name := range names {
		if st.ctx.Err() != nil {
			return // the stream is gone; nothing to adopt for
		}
		leaf, err := st.s.minter.Adopt(st.ctx, name)
		switch {
		case errors.Is(err, ca.ErrNoIntermediate):
			// Envoy's copy keeps serving; Maintain adopts it once there is
			// an intermediate.
			st.mu.Lock()
			st.leaves[name] = held[name]
			st.mu.Unlock()
		case err != nil:
			refused, why = append(refused, name), err
		case version(leaf) == held[name]:
			st.mu.Lock()
			st.leaves[name] = held[name]
			st.mu.Unlock()
		default:
			out = append(out, named{name, leaf})
		}
	}
	if len(refused) > 0 {
		st.refuse(refused, why)
	}
	st.sendLeaves(out, false)
}

type named struct {
	name string
	leaf ca.Leaf
}

func (st *stream) refuse(names []string, why error) {
	for i := 0; i < len(names); i += maxPerResponse {
		chunk := names[i:min(i+maxPerResponse, len(names))]
		st.mu.Lock()
		for _, n := range chunk {
			delete(st.leaves, n)
		}
		err := st.sendLocked(&discoveryv3.DeltaDiscoveryResponse{TypeUrl: SecretTypeURL, RemovedResources: chunk})
		st.mu.Unlock()
		if err != nil {
			return
		}
		st.s.Stats.Refused.Add(int64(len(chunk)))
	}
	st.s.log.Debug("refused names", "names", len(names), "first", names[0], "reason", why.Error())
}

func (st *stream) sendLeaves(leaves []named, renewal bool) {
	for i := 0; i < len(leaves); i += maxPerResponse {
		chunk := leaves[i:min(i+maxPerResponse, len(leaves))]
		resp := &discoveryv3.DeltaDiscoveryResponse{TypeUrl: SecretTypeURL}
		for _, l := range chunk {
			res, err := secretResource(l.name, l.leaf)
			if err != nil {
				st.s.log.Error("encode secret", "name", l.name, "error", err)
				continue
			}
			resp.Resources = append(resp.Resources, res)
		}
		st.mu.Lock()
		err := st.sendLocked(resp)
		if err == nil {
			for _, r := range resp.Resources {
				st.leaves[r.GetName()] = r.GetVersion()
			}
		}
		st.mu.Unlock()
		if err != nil {
			return
		}
		if renewal {
			st.s.Stats.Renewed.Add(int64(len(resp.Resources)))
		} else {
			st.s.Stats.Answered.Add(int64(len(resp.Resources)))
		}
	}
}

// remove tells Envoy the names are gone.
func (st *stream) remove(names []string) {
	for i := 0; i < len(names); i += maxPerResponse {
		// Under one lock with the send, so a fresh leaf for one of these names
		// goes out either before the removal or after it, never in between.
		st.mu.Lock()
		var held []string
		for _, n := range names[i:min(i+maxPerResponse, len(names))] {
			if _, ok := st.leaves[n]; ok {
				held = append(held, n)
				delete(st.leaves, n)
			}
		}
		if onRemove != nil {
			onRemove(st, held)
		}
		var err error
		if len(held) > 0 {
			err = st.sendLocked(&discoveryv3.DeltaDiscoveryResponse{TypeUrl: SecretTypeURL, RemovedResources: held})
		}
		st.mu.Unlock()
		if err != nil {
			return
		}
	}
}

// betweenPushes, set only by tests, runs after a pass's route push and before its listener push.
var betweenPushes atomic.Pointer[func()]

// onRemove, set only by tests, runs inside remove's lock before the send.
var onRemove func(st *stream, names []string)

// renew pushes every leaf whose version moved on since it was sent. A name
// held from before a reconnect and not cached yet is adopted here.
func (st *stream) renew() {
	st.mu.Lock()
	sent := make(map[string]string, len(st.leaves))
	for n, v := range st.leaves {
		sent[n] = v
	}
	st.mu.Unlock()
	names := make([]string, 0, len(sent))
	for n := range sent {
		names = append(names, n)
	}
	sort.Strings(names)
	var out []named
	var refused []string
	var why error
	for _, name := range names {
		if st.ctx.Err() != nil {
			return
		}
		leaf, ok, err := st.s.minter.Current(name)
		if !ok {
			leaf, err = st.s.minter.Adopt(st.ctx, name)
			if err != nil && !errors.Is(err, ca.ErrNoIntermediate) {
				refused, why = append(refused, name), err
				continue
			}
		}
		if errors.Is(err, ca.ErrIntermediateExpired) || errors.Is(err, ca.ErrNameConstrained) {
			refused, why = append(refused, name), err // Envoy's copy has expired too, or the new intermediate may not sign it
			continue
		}
		if err != nil {
			continue // no intermediate: what Envoy holds keeps serving
		}
		if version(leaf) != sent[name] {
			out = append(out, named{name, leaf})
		}
	}
	if len(refused) > 0 {
		st.refuse(refused, why)
	}
	st.sendLeaves(out, true)
}

// version names one leaf: its serial, or its expiry when it has none.
func version(leaf ca.Leaf) string {
	if leaf.Serial != "" {
		return leaf.Serial
	}
	return strconv.FormatInt(leaf.NotAfter.UnixNano(), 10)
}

func secretResource(name string, leaf ca.Leaf) (*discoveryv3.Resource, error) {
	sec := &tlsv3.Secret{
		Name: name,
		Type: &tlsv3.Secret_TlsCertificate{TlsCertificate: &tlsv3.TlsCertificate{
			CertificateChain: &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: leaf.CertPEM}},
			PrivateKey:       &corev3.DataSource{Specifier: &corev3.DataSource_InlineBytes{InlineBytes: leaf.KeyPEM}},
		}},
	}
	a, err := anypb.New(sec)
	if err != nil {
		return nil, err
	}
	return &discoveryv3.Resource{Name: name, Version: version(leaf), Resource: a}, nil
}
