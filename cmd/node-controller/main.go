// Command node-controller is the gateway's control process on one node. It
// serves Envoy its listeners, its routes and, on demand, a leaf certificate
// for every SNI over one delta ADS stream, answers the certificate health path, holds the
// node's intermediate CA, downloads the capture config for the processor and
// writes the node's SandboxGatewayNodeStatus.
package main

import (
	"context"
	"crypto"
	"crypto/x509"
	"encoding/json"
	"errors"
	"flag"
	"log/slog"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"path/filepath"
	"sync/atomic"
	"syscall"
	"time"

	discoveryv3 "github.com/envoyproxy/go-control-plane/envoy/service/discovery/v3"
	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	"google.golang.org/grpc"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/rest"

	"github.com/kubescape/sandbox-gateway/internal/accesslog"
	"github.com/kubescape/sandbox-gateway/internal/ads"
	"github.com/kubescape/sandbox-gateway/internal/ca"
	"github.com/kubescape/sandbox-gateway/internal/captureconfig"
	"github.com/kubescape/sandbox-gateway/internal/controller"
	"github.com/kubescape/sandbox-gateway/internal/envoyadmin"
	"github.com/kubescape/sandbox-gateway/internal/failures"
	"github.com/kubescape/sandbox-gateway/internal/gatewaysock"
	"github.com/kubescape/sandbox-gateway/internal/handoff"
	"github.com/kubescape/sandbox-gateway/internal/intermediate"
	"github.com/kubescape/sandbox-gateway/internal/nodestatus"
	"github.com/kubescape/sandbox-gateway/internal/nodeview"
	"github.com/kubescape/sandbox-gateway/internal/nosni"
	"github.com/kubescape/sandbox-gateway/internal/runutil"
	"github.com/kubescape/sandbox-gateway/internal/xds"
	"github.com/kubescape/sandbox-gateway/pkg/capture"
)

func main() {
	listen := flag.String("listen", "unix:///run/kubescape-sandbox/xds.sock", "gRPC address of the ADS server Envoy fetches listeners and certificates from: unix:///path or host:port")
	accessLogListen := flag.String("access-log-listen", "unix:///run/kubescape-sandbox/access-log.sock", "gRPC address of the access log service Envoy sends the HTTP chains' log to; each SNI logged keeps its leaf from idle release")
	accessLogFlush := flag.Duration("access-log-flush-interval", time.Minute, "how often a long HTTP stream is logged before it ends; at least 1ms, and keep it under half of -idle-after")
	gatewaySock := flag.String("gateway-socket", "unix:///run/kubescape-sandbox/gateway.sock", "HTTP address of the health listener's certificate path (GET /healthz/certs)")
	adminSock := flag.String("envoy-admin", "/run/sandbox-gateway/envoy-admin.sock", "Envoy's admin unix socket; read for the node status")
	processorHealth := flag.String("processor-health-socket", "/run/kubescape-sandbox/processor-health.sock", "the processor's health unix socket; read for the node status")
	node := flag.String("node-name", os.Getenv("NODE_NAME"), "name of the node this pod runs on (default $NODE_NAME)")
	viewFile := flag.String("view-file", "", "read pods and policy objects from this YAML file, not from the API server (test stacks)")
	nameCap := flag.Int("name-cap", 5000, "most names with a cached leaf on this node; a new name past it fails its handshake")
	mintRate := flag.Float64("mint-rate", 100, "new names minted per second across the node; negative turns the limit off")
	mintBurst := flag.Int("mint-burst", 50, "new names that may be minted at once")
	mintMaxDelay := flag.Duration("mint-max-delay", 1500*time.Millisecond, "longest a new name waits for the mint rate limit before it is refused")
	idleAfter := flag.Duration("idle-after", 20*time.Minute, "release a name not asked for in this long; negative never releases")
	leafTTL := flag.Duration("leaf-ttl", time.Hour, "leaf validity; a leaf is renewed at half of it")
	renew := flag.Duration("renew-every", time.Minute, "how often cached leaves are checked for renewal and idle names released")
	port := flag.Uint("listener-port", 18443, "port of the redirect listener")
	healthPort := flag.Uint("health-port", 18444, "port of the health listener node-agent probes")
	portsFile := flag.String("ports-file", "", "the pod's blue/green color from drainctl color; overrides -listener-port and -health-port, and its start time is reported on /healthz/certs")
	filterTimeout := flag.Duration("listener-filter-timeout", time.Second, "how long the redirect listener waits for a client's first bytes before it goes to the L4 chain")
	tlsTimeout := flag.Duration("tls-connect-timeout", 5*time.Second, "bound on a downstream TLS handshake, the wait for its leaf included")
	listenerFilter := flag.String("listener-filter", xds.ListenerFilterStock, "protocol detection on the redirect listener: stock (Envoy's tls_inspector and http_inspector, any Envoy image) or module (the gateway's sniff filter, and late_bytes on an L4 chain per mode; needs the gateway's Envoy image)")
	noSNICap := flag.Int("nosni-chain-cap", 64, "with -listener-filter=module: most destinations with a chain for ClientHellos with no SNI; 0 turns them off, so such a handshake fails")
	noSNIIdle := flag.Duration("nosni-idle-after", 10*time.Minute, "release a no-SNI chain not asked for in this long; must be over -nosni-cache; negative never releases")
	noSNIPerSource := flag.Int("nosni-chains-per-source", 0, "most no-SNI chains one pod address may add; 0 is a quarter of -nosni-chain-cap, at least 1")
	noSNICache := flag.Duration("nosni-cache", 10*time.Second, "how long the sniff filter uses a confirmed no-SNI chain before asking again")
	tlsCluster := flag.String("tls-cluster", "", "bootstrap cluster decrypted TLS requests go to (default orig_dst_tls, or orig_dst_tls_netns with -netns-upstream); test stacks point it at a mock")
	netnsUpstream := flag.Bool("netns-upstream", false, "open every upstream connection in the source pod's network namespace, through node-agent's connector and the Envoy image's netns shim (SANDBOX_GATEWAY_NETNS_UPSTREAM=true); a connection the connector refuses gets no upstream")
	netnsLinkDir := flag.String("netns-link-dir", xds.DefaultNetnsLinkDir, "with -netns-upstream: the virtual directory the filter state names (<dir>/<pod ip:port> <listener port>), the shim's NETNS_SHIM_PREFIX; never opened")
	issuerURL := flag.String("issuer-url", "", "base URL of the operator's intermediate signing endpoint, e.g. https://operator.kubescape.svc:8446")
	issuerToken := flag.String("issuer-token", "/var/run/secrets/sandbox-gateway/token", "projected service-account token sent to the issuer; read on every request")
	trustBundle := flag.String("trust-bundle", "/etc/sandbox-gateway/trust/ca.crt", "PEM roots the issuer and its answers are checked against (the trust ConfigMap's ca.crt)")
	rotationFile := flag.String("rotation-file", "/etc/sandbox-gateway/trust/rotation.json", "root rotation state (the trust ConfigMap's rotation.json)")
	devSelfSigned := flag.Bool("dev-self-signed", false, "sign the intermediate from a local stand-in root, not the operator (test stacks only)")
	interTTL := flag.Duration("intermediate-ttl", 24*time.Hour, "with -dev-self-signed: validity of the stand-in intermediate; replaced at half of it")
	rootCert := flag.String("ca-cert", "", "with -dev-self-signed: root certificate (PEM) the stand-in intermediate is signed by; empty creates one in memory")
	rootKey := flag.String("ca-key", "", "with -dev-self-signed: key of -ca-cert (PEM)")
	genRoot := flag.Bool("gen-ca", false, "with -dev-self-signed: create the -ca-cert and -ca-key files if they do not exist")
	reportReceiver := flag.String("report-receiver-url", "", "base URL of the report receiver the capture config is downloaded from; empty turns the download off")
	clusterData := flag.String("cloud-config", "/etc/config/clusterData.json", "the cloud config (clusterName, accountID) for the capture config download")
	credentials := flag.String("credentials-dir", "/etc/credentials", "the cloud secret (files account and accessKey) for the capture config download; read on every download")
	captureFile := flag.String("capture-config-file", "/run/sandbox-gateway-capture/config.json", "where the downloaded capture config is written for the processor; read back for the routes, so point it at the processor's file when nothing is downloaded")
	streamAll := flag.Bool("stream-all-bodies", false, "stream every request body to the processor, whatever the processor declares")
	captureEvery := flag.Duration("capture-config-interval", captureconfig.DefaultInterval, "how often the capture config is downloaded")
	failureEvery := flag.Duration("failure-report-interval", nodestatus.DefaultFailuresEvery, "how often the failure reports per pod and host are written to the node status")
	failuresPerPod := flag.Int("failures-per-pod", failures.DefaultPerPod, "most hosts and kinds of failure kept per pod; the node keeps at most 64")
	failureTTL := flag.Duration("failure-ttl", failures.DefaultTTL, "forget a pod's failure to a host not seen for this long")
	debug := flag.String("debug-addr", "", "debug HTTP address (/stats, /debug/vars); it has no authentication, so keep it on loopback; empty disables")
	flag.Parse()
	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	slog.SetDefault(log)
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGTERM, syscall.SIGINT)
	defer stop()
	if *idleAfter > 0 && 2**accessLogFlush >= *idleAfter {
		log.Warn("-access-log-flush-interval is not under half of -idle-after: a long stream's name can be released while it streams",
			"access_log_flush_interval", *accessLogFlush, "idle_after", *idleAfter)
	}
	var startedAt *time.Time
	// The shared-port pod has no ports file: node-agent still needs its UID to move the redirect back to it.
	podUID := os.Getenv("POD_UID")
	if *portsFile != "" {
		p, err := handoff.Load(*portsFile)
		if err != nil {
			fatal(log, "-ports-file", err)
		}
		*port, *healthPort = uint(p.Listener), uint(p.Health)
		at := p.StartedAt.UTC()
		startedAt = &at
		if p.PodUID != "" {
			podUID = p.PodUID
		}
		log.Info("blue/green color", "listener_port", p.Listener, "health_port", p.Health, "started_at", at)
	}
	listeners := xds.Config{
		Port: uint32(*port), HealthPort: uint32(*healthPort),
		ListenerFilterTimeout: *filterTimeout, TLSConnectTimeout: *tlsTimeout,
		TLSCluster: *tlsCluster, ListenerFilter: *listenerFilter, AccessLogFlushInterval: *accessLogFlush,
		NoSNI: *listenerFilter == xds.ListenerFilterModule && *noSNICap > 0, NoSNICache: *noSNICache,
		NetnsUpstream: *netnsUpstream, NetnsLinkDir: *netnsLinkDir,
	}
	hasIPv6, probeErr := ipv6Support(openIPv6Socket, 5, time.Second)
	if probeErr != nil {
		fatal(log, "probe for IPv6", probeErr)
	}
	listeners.IPv4Only = !hasIPv6
	if listeners.NoSNI {
		warning, err := nosni.CheckIdle(*noSNIIdle, *noSNICache, *accessLogFlush)
		if err != nil {
			fatal(log, "-nosni-idle-after", err)
		}
		if warning != "" {
			log.Warn("-nosni-idle-after: "+warning, "nosni_idle_after", *noSNIIdle, "access_log_flush_interval", *accessLogFlush)
		}
	}
	if _, err := listeners.Egress(nil, nil); err != nil {
		fatal(log, "listener config", err)
	}
	log.Info("redirect listener", "listenerFilter", *listenerFilter, "nosni_chains", listeners.NoSNI, "ipv4_only", listeners.IPv4Only,
		"netns_upstream", *netnsUpstream, "netns_link_dir", *netnsLinkDir)

	// The intermediate: from the operator, or from a stand-in root in test stacks.
	authority := ca.NewAuthority(*leafTTL, nil)
	var issuer *intermediate.Client
	switch {
	case *devSelfSigned && *issuerURL != "":
		fatal(log, "intermediate", errors.New("-dev-self-signed and -issuer-url are exclusive"))
	case *devSelfSigned:
		if err := runStandIn(ctx, log, authority, *rootCert, *rootKey, *genRoot, *interTTL); err != nil {
			fatal(log, "stand-in intermediate", err)
		}
	case *issuerURL != "":
		if *rootCert != "" || *rootKey != "" || *genRoot {
			fatal(log, "intermediate", errors.New("-ca-cert, -ca-key and -gen-ca need -dev-self-signed"))
		}
		var err error
		issuer, err = intermediate.New(intermediate.Config{
			URL: *issuerURL, TokenPath: *issuerToken, BundlePath: *trustBundle, RotationPath: *rotationFile,
			Node: *node, Authority: authority, Log: log,
		})
		if err != nil {
			fatal(log, "intermediate issuer", err)
		}
		go issuer.Run(ctx)
	default:
		fatal(log, "intermediate", errors.New("set -issuer-url, or -dev-self-signed in test stacks"))
	}

	// The node view.
	var err error
	var view nodeview.Source
	var client dynamic.Interface // nil with -view-file: no API server, so no status object
	if *viewFile != "" {
		if view, err = nodeview.LoadStatic(*viewFile, *node); err != nil {
			fatal(log, "view file", err)
		}
	} else {
		if *node == "" {
			fatal(log, "node name", errors.New("set -node-name or NODE_NAME"))
		}
		restCfg, err := rest.InClusterConfig()
		if err != nil {
			fatal(log, "in-cluster config", err)
		}
		if client, err = dynamic.NewForConfig(restCfg); err != nil {
			fatal(log, "kubernetes client", err)
		}
		view = nodeview.NewInformers(client, *node)
	}
	go view.Run(ctx)

	admin := envoyadmin.New(*adminSock)
	// /healthz/certs answers only while Envoy has bound the redirect listener on this pod's port: Envoy accepts or
	// rejects each listener on its own, so a health listener can serve while the redirect port is taken. Checked on
	// every probe, within the health route's 300 ms timeout.
	egress := &envoyadmin.ListenerCheck{Admin: admin, Name: xds.EgressListener, Port: uint32(*port), Timeout: 150 * time.Millisecond}
	var chains *nosni.Chains // nil while no-SNI chains are off
	minter := ads.NewMinter(authority, ads.MinterConfig{
		Cap: *nameCap, Rate: *mintRate, Burst: *mintBurst, MaxDelay: *mintMaxDelay, IdleAfter: *idleAfter,
		NoSNIChain: func(name string) bool { return chains != nil && chains.Has(name) },
	})
	server := ads.New(minter, log)
	server.RenewEvery = *renew
	// Envoy's access log: every server name in it is in use, a no-SNI chain's made-up name included.
	accessLog := accesslog.New(func(name string) {
		minter.Touch(name)
		if chains != nil {
			chains.Touch(name)
		}
	}, 0)
	// The same entries are counted as failures per pod and host, for the node status.
	failed := failures.New(failures.Config{PerPod: *failuresPerPod, TTL: *failureTTL, Refusals: refusedNames{signable: authority.Signable}})
	accessLog.OnEntry = failed.Observe
	// The capture config the processor reads decides which routes stream bodies.
	var captureCfg atomic.Pointer[capture.Config]
	ctrl := &controller.Controller{
		View: view, XDS: server, Log: log, NodeAddrs: localAddrs, Capture: captureCfg.Load,
		Config: listeners, Pods: failed.SetPods,
	}
	captureWatch := &captureconfig.Watcher{Path: *captureFile, Log: log, OnChange: func(c capture.Config) {
		captureCfg.Store(&c)
		ctrl.Kick()
	}}
	if err := captureWatch.Load(); err != nil {
		log.Warn("capture config not read; every route streams until it is", "error", err)
	}
	go captureWatch.Run(ctx)
	// The processor declares which bodies its evaluator needs; until it says per-route, every route streams.
	probe := nodestatus.ProbeProcessor(*processorHealth)
	bodies := &controller.Bodies{Changed: ctrl.Kick, Probe: func(ctx context.Context) string { return probe(ctx).Bodies }}
	ctrl.StreamAll = func() bool { return *streamAll || !bodies.PerRoute() }
	go bodies.Run(ctx)
	// A refused route set is replaced by one that streams everything.
	server.OnReject = func(typeURL string) {
		if typeURL == ads.RouteTypeURL {
			ctrl.Kick()
		}
	}
	if listeners.NoSNI {
		chains = nosni.New(nosni.Config{Cap: *noSNICap, PerSource: *noSNIPerSource, IdleAfter: *noSNIIdle, CalloutTimeout: listeners.NoSNICalloutTimeout()}, nosni.Hooks{
			Push: func(ctx context.Context) (uint64, error) {
				if err := ctrl.Reconcile(ctx); err != nil {
					return 0, err
				}
				return server.ListenerSeq(), nil
			},
			WaitAcked: server.WaitListenersAcked,
			Admit:     minter.Admit,
			Changed:   ctrl.Kick,
		})
		ctrl.NoSNI = chains.Destinations
		go chains.Run(ctx)
	}
	// Started once chains is set: the minter and the access log read it.
	go server.Run(ctx, authority.Replaced)
	go accessLog.Run(ctx)
	go ctrl.Run(ctx)

	// The node's status object, for the backend. The debug server shows it too.
	status := &nodestatus.Writer{
		Client: client, Node: *node, Log: log,
		Sources: nodestatus.Sources{
			Envoy: admin.ServerInfo, Stats: admin.Stats, Processor: nodestatus.ProbeProcessor(*processorHealth),
			NodeController: server.Connected, Names: minter.Counts, Certs: authority.State,
			Failures: func() ([]v1alpha1.GatewayFailure, int64) {
				r := failed.Report()
				return r.Failures, r.Dropped
			},
		},
		FailuresEvery: *failureEvery,
	}
	if client != nil {
		go status.Run(ctx)
	}

	// The capture config, downloaded for the processor.
	var poller *captureconfig.Poller
	if *reportReceiver != "" {
		if err := captureconfig.CheckURL(*reportReceiver); err != nil {
			fatal(log, "capture config download", err)
		}
		poller = &captureconfig.Poller{
			Fetch: captureconfig.Source{BaseURL: *reportReceiver, ClusterDataPath: *clusterData, CredentialsDir: *credentials}.Fetch,
			Path:  *captureFile, Interval: *captureEvery, Log: log,
		}
		go poller.Run(ctx)
	}

	// The certificate health path, reached through Envoy's health listener.
	sock := &gatewaysock.Handler{Ready: egress.Check, Certs: func() gatewaysock.Certs {
		state := authority.State()
		c := gatewaysock.Certs{CanDecrypt: state.CanDecrypt, RootFingerprint: state.RootFingerprint, StartedAt: startedAt, PodUID: podUID, PolicyWithoutHTTP: true}
		if !state.ValidUntil.IsZero() {
			until := state.ValidUntil.UTC()
			c.DecryptValidUntil = &until
		}
		return c
	}}
	if chains != nil {
		sock.NoSNIChains = chains
	}
	gl, err := runutil.Listen(*gatewaySock)
	if err != nil {
		fatal(log, "listen "+*gatewaySock, err)
	}
	go func() {
		srv := &http.Server{Handler: sock.Mux(), ReadHeaderTimeout: 5 * time.Second}
		if err := srv.Serve(gl); err != nil && !errors.Is(err, http.ErrServerClosed) {
			log.Error("gateway socket", "error", err)
		}
	}()

	runutil.ServeDebugWith(*debug, func() any {
		current, acked, rejected, reason := server.Version()
		state := authority.State()
		vars := map[string]any{
			"names":            minter.Counts(),
			"view_synced":      view.Synced(),
			"reconciles":       ctrl.Reconciles.Load(),
			"reconcile_errors": ctrl.Errors.Load(),
			"route_fallbacks":  ctrl.RouteFallbacks.Load(),
			"listeners":        map[string]any{"version": current, "acked": acked, "rejected": rejected, "reject_reason": reason, "pushes": server.Stats.ListenerPush.Load()},
			"routes":           routeVars(server),
			"processor_bodies": bodies.Get(),
			"capture_watch":    captureWatch.Stats(),
			"access_log":       accessLog.Snapshot(),
			"failures":         failed.Snapshot(),
			"failure_report":   failed.Report(),
			"ads": map[string]any{
				"streams": server.Stats.Streams.Load(), "answered": server.Stats.Answered.Load(), "refused": server.Stats.Refused.Load(),
				"renewed": server.Stats.Renewed.Load(), "released": server.Stats.Released.Load(),
				"acks": server.Stats.Acks.Load(), "nacks": server.Stats.Nacks.Load(),
			},
			"certs": map[string]any{"can_decrypt": state.CanDecrypt, "valid_until": state.ValidUntil, "root_fingerprint": state.RootFingerprint, "leaves": len(authority.Held())},
		}
		if issuer != nil {
			vars["issuer"] = issuer.Status()
		}
		if poller != nil {
			vars["capture_config"] = poller.Stats()
		}
		if chains != nil {
			vars["nosni"] = chains.Counts()
		}
		sctx, cancel := context.WithTimeout(ctx, 2*time.Second)
		defer cancel()
		vars["status"] = status.Build(sctx)
		return vars
	}, map[string]http.HandlerFunc{"/names": func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("content-type", "application/json")
		_ = json.NewEncoder(w).Encode(minter.Names())
	}})

	lis, err := runutil.Listen(*listen)
	if err != nil {
		fatal(log, "listen "+*listen, err)
	}
	g := grpc.NewServer()
	discoveryv3.RegisterAggregatedDiscoveryServiceServer(g, server)
	al, err := runutil.Listen(*accessLogListen)
	if err != nil {
		fatal(log, "listen "+*accessLogListen, err)
	}
	ag := grpc.NewServer(grpc.MaxRecvMsgSize(accesslog.MaxMessageBytes), grpc.MaxConcurrentStreams(accesslog.MaxStreams))
	accessLog.Register(ag)
	go func() {
		if err := ag.Serve(al); err != nil {
			log.Error("access log service", "error", err)
		}
	}()
	go func() {
		<-ctx.Done()
		g.Stop()
		ag.Stop()
	}()
	log.Info("node controller listening", "ads", *listen, "access_log", *accessLogListen, "gateway_socket", *gatewaySock, "node", *node,
		"name_cap", *nameCap, "mint_rate", *mintRate, "mint_max_delay", *mintMaxDelay, "idle_after", *idleAfter,
		"nosni_chain_cap", *noSNICap, "nosni_idle_after", *noSNIIdle)
	if err := g.Serve(lis); err != nil {
		fatal(log, "serve", err)
	}
}

// refusedNames are the names the minter refuses on the SNI path: never mintable, or outside the intermediate's constraints.
type refusedNames struct{ signable func(string) bool }

func (r refusedNames) Refuses(name string) bool { return !ads.Mintable(name) || !r.signable(name) }

func routeVars(s *ads.Server) map[string]any {
	current, acked, rejected, reason := s.RouteVersion()
	return map[string]any{"version": current, "acked": acked, "rejected": rejected, "reject_reason": reason, "pushes": s.Stats.RoutePush.Load()}
}

// localAddrs returns the addresses of this network namespace's interfaces. The
// gateway pod is on the host network, so these are the node's own addresses.
func localAddrs() []netip.Addr {
	ifaddrs, err := net.InterfaceAddrs()
	if err != nil {
		return nil
	}
	var out []netip.Addr
	for _, a := range ifaddrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if addr, ok := netip.AddrFromSlice(ipn.IP); ok {
				out = append(out, addr.Unmap())
			}
		}
	}
	return out
}

// runStandIn signs the intermediate from a local root and renews it; test stacks only.
func runStandIn(ctx context.Context, log *slog.Logger, authority *ca.Authority, certPath, keyPath string, generate bool, ttl time.Duration) error {
	root, rootSigner, err := standInRoot(certPath, keyPath, generate)
	if err != nil {
		return err
	}
	issuer, err := ca.NewSelfSigned(authority, root, rootSigner, ttl)
	if err != nil {
		return err
	}
	if err := issuer.Issue(); err != nil {
		return err
	}
	log.Warn("intermediate issued by a stand-in root; test stacks only", "root_fingerprint", authority.State().RootFingerprint)
	go issuer.Run(ctx, func(err error) { log.Error("renew intermediate", "error", err) })
	return nil
}

// standInRoot loads the root the stand-in intermediate is signed by. With no
// path it returns nil, and the issuer makes a root in memory.
func standInRoot(certPath, keyPath string, generate bool) (*x509.Certificate, crypto.Signer, error) {
	if certPath == "" {
		return nil, nil, nil
	}
	if generate {
		if _, err := os.Stat(certPath); os.IsNotExist(err) {
			cert, key, err := ca.NewRootCA("Kubescape Sandbox Gateway stand-in root", 30*24*time.Hour)
			if err != nil {
				return nil, nil, err
			}
			if err := os.MkdirAll(filepath.Dir(certPath), 0o755); err != nil {
				return nil, nil, err
			}
			if err := ca.WriteCA(cert, key, certPath, keyPath); err != nil {
				return nil, nil, err
			}
		}
	}
	return ca.LoadCA(certPath, keyPath)
}

func fatal(log *slog.Logger, msg string, err error) {
	log.Error(msg, "error", err)
	os.Exit(1)
}
