package nodestatus

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/client-go/dynamic/fake"
	k8stesting "k8s.io/client-go/testing"

	"github.com/kubescape/sandbox-gateway/internal/ads"
	"github.com/kubescape/sandbox-gateway/internal/ca"
	"github.com/kubescape/sandbox-gateway/internal/envoyadmin"
)

type world struct {
	envoy     envoyadmin.Info
	envoyErr  error
	overload  map[string]int64
	statsErr  error
	processor Processor
	counts    ads.Counts
	ctrlUp    bool
	certs     ca.State
	now       time.Time
	failures  []v1alpha1.GatewayFailure
	dropped   int64
	reads     int
}

func newWorld() *world {
	return &world{
		envoy:     envoyadmin.Info{Version: "1.40.2", Live: true},
		overload:  map[string]int64{"overload.envoy.overload_actions.shrink_heap.active": 0},
		processor: Processor{Up: true, Evaluator: "available", DegradedDecisions: 3},
		counts:    ads.Counts{Cached: 12, Minted: 40, Cap: 5000, RateLimited: 4, RefusedRate: 1, RefusedOverCap: 2},
		ctrlUp:    true,
		certs:     ca.State{CanDecrypt: true, ValidUntil: time.Date(2026, 11, 24, 15, 30, 0, 0, time.UTC)},
		now:       time.Date(2026, 11, 24, 15, 0, 0, 0, time.UTC),
	}
}

func node(name string) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Node", "metadata": map[string]any{"name": name},
	}}
	u.SetUID(types.UID("node-uid-1"))
	return u
}

func writer(wd *world, objs ...runtime.Object) (*Writer, *fake.FakeDynamicClient) {
	client := fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		Statuses: "SandboxGatewayNodeStatusList", Nodes: "NodeList",
	}, objs...)
	return &Writer{
		Client: client, Node: "node-a", Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return wd.now },
		Sources: Sources{
			Envoy:          func(context.Context) (envoyadmin.Info, error) { return wd.envoy, wd.envoyErr },
			Stats:          func(context.Context, string) (map[string]int64, error) { return wd.overload, wd.statsErr },
			Processor:      func(context.Context) Processor { return wd.processor },
			Names:          func() ads.Counts { return wd.counts },
			NodeController: func() bool { return wd.ctrlUp },
			Certs:          func() ca.State { return wd.certs },
			Failures: func() ([]v1alpha1.GatewayFailure, int64) {
				wd.reads++
				return wd.failures, wd.dropped
			},
		},
	}, client
}

func read(t *testing.T, client *fake.FakeDynamicClient) (*unstructured.Unstructured, v1alpha1.GatewayNodeStatus) {
	t.Helper()
	obj, err := client.Resource(Statuses).Get(context.Background(), "node-a", metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	var typed v1alpha1.SandboxGatewayNodeStatus
	if err := runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, &typed); err != nil {
		t.Fatal(err)
	}
	if typed.Status == nil {
		t.Fatal("the object has no status")
	}
	return obj, *typed.Status
}

func TestCreatesTheObjectOwnedByTheNodeAndWritesEveryField(t *testing.T) {
	wd := newWorld()
	w, client := writer(wd, node("node-a"))
	if wrote, err := w.Tick(context.Background()); err != nil || !wrote {
		t.Fatalf("Tick: %v %v", wrote, err)
	}
	obj, st := read(t, client)
	if obj.GetNamespace() != "" || obj.GetName() != "node-a" {
		t.Fatalf("the object is cluster-scoped and named after the node, got %s/%s", obj.GetNamespace(), obj.GetName())
	}
	owners := obj.GetOwnerReferences()
	if len(owners) != 1 || owners[0].Kind != "Node" || owners[0].Name != "node-a" || owners[0].UID != "node-uid-1" {
		t.Fatalf("owner references = %+v", owners)
	}
	if owners[0].BlockOwnerDeletion != nil || owners[0].Controller != nil {
		t.Fatal("the reference must not block the Node's deletion or claim to control")
	}
	until := metav1.NewTime(wd.certs.ValidUntil)
	want := v1alpha1.GatewayNodeStatus{
		Envoy:             v1alpha1.GatewayEnvoyStatus{Up: true, Version: "1.40.2"},
		Processor:         v1alpha1.GatewayProcessorStatus{Up: true, Evaluator: v1alpha1.GatewayEvaluatorAvailable},
		NodeController:    v1alpha1.GatewayComponentStatus{Up: true},
		Overloaded:        false,
		Names:             v1alpha1.GatewayNameCounts{Cached: 12, Minted: 40, Cap: 5000},
		MintRateLimited:   4,
		RefusedOverCap:    2,
		DegradedDecisions: 3,
		DecryptValidUntil: &until,
		ObservedAt:        metav1.NewTime(wd.now),
	}
	// Times come back in the local zone; compare them as instants.
	if st.DecryptValidUntil == nil || !st.DecryptValidUntil.Time.Equal(wd.certs.ValidUntil) || !st.ObservedAt.Time.Equal(wd.now) {
		t.Fatalf("decryptValidUntil = %v, observedAt = %v", st.DecryptValidUntil, st.ObservedAt)
	}
	st.DecryptValidUntil, want.DecryptValidUntil = nil, nil
	if !same(st, want) {
		t.Fatalf("status = %+v\nwant     %+v", st, want)
	}
	if raw, _, _ := unstructured.NestedString(obj.Object, "status", "observedAt"); raw != "2026-11-24T15:00:00Z" {
		t.Fatalf("observedAt is stored as %q, want UTC RFC 3339", raw)
	}
	// False and zero are facts about the node: they are written, not left out.
	status, _, _ := unstructured.NestedMap(obj.Object, "status")
	for _, key := range []string{"envoy", "processor", "nodeController", "overloaded", "names", "mintRateLimited", "refusedOverCap", "degradedDecisions", "observedAt", "failuresDropped"} {
		if _, ok := status[key]; !ok {
			t.Errorf("status.%s is missing", key)
		}
	}
}

func TestUpdateUsesTheResourceVersionItRead(t *testing.T) {
	wd := newWorld()
	existing := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1alpha1", "kind": "SandboxGatewayNodeStatus",
		"metadata": map[string]any{"name": "node-a", "resourceVersion": "41"},
	}}
	w, client := writer(wd, existing)
	var updateRV, subresource string
	creates := 0
	client.PrependReactor("*", "sandboxgatewaynodestatuses", func(a k8stesting.Action) (bool, runtime.Object, error) {
		// Create and update actions have the same Go shape; the verb tells them apart.
		switch a.GetVerb() {
		case "update":
			act := a.(k8stesting.UpdateAction)
			subresource = act.GetSubresource()
			updateRV = act.GetObject().(*unstructured.Unstructured).GetResourceVersion()
		case "create":
			creates++
		}
		return false, nil, nil
	})
	if _, err := w.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	if creates != 0 {
		t.Fatal("an existing object must not be created again")
	}
	if subresource != "status" || updateRV != "41" {
		t.Fatalf("update went to subresource %q with resourceVersion %q", subresource, updateRV)
	}
}

func TestStatusIsWrittenWithoutAnOwnerWhenTheNodeCannotBeRead(t *testing.T) {
	wd := newWorld()
	w, client := writer(wd) // no Node object
	if _, err := w.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	obj, _ := read(t, client)
	if len(obj.GetOwnerReferences()) != 0 {
		t.Fatal("no Node, no owner")
	}
}

func TestDownProcessesAreReportedDown(t *testing.T) {
	wd := newWorld()
	w, client := writer(wd, node("node-a"))
	_, _ = w.Tick(context.Background())

	wd.now = wd.now.Add(10 * time.Second)
	wd.envoyErr = errors.New("admin socket gone")
	wd.processor = Processor{}
	wd.overload = map[string]int64{"overload.envoy.overload_actions.stop_accepting_requests.active": 1}
	wd.certs = ca.State{}
	if wrote, err := w.Tick(context.Background()); err != nil || !wrote {
		t.Fatalf("a change is written: %v %v", wrote, err)
	}
	_, st := read(t, client)
	if st.Envoy.Up || st.Envoy.Version != "" {
		t.Fatalf("envoy = %+v", st.Envoy)
	}
	if st.Processor.Up || st.Processor.Evaluator != v1alpha1.GatewayEvaluatorUnavailable {
		t.Fatalf("processor = %+v", st.Processor)
	}
	if !st.Overloaded {
		t.Fatal("an active overload action must show")
	}
	if st.DegradedDecisions != 3 {
		t.Fatalf("the last count the processor reported stays while it is down, got %d", st.DegradedDecisions)
	}
	if st.DecryptValidUntil != nil {
		t.Fatal("no intermediate, no decryptValidUntil")
	}
}

// shrink_heap alone sheds nothing; a shed request keeps the node overloaded for
// OverloadedFor, so a burst between two reads still shows.
func TestEnvoyOverload(t *testing.T) {
	wd := newWorld()
	w, _ := writer(wd)
	const closes = "http.egress_tls.downstream_rq_overload_close"
	wd.overload = map[string]int64{"overload.envoy.overload_actions.shrink_heap.active": 1, closes: 7}
	if w.Build(context.Background()).Overloaded {
		t.Fatal("shrink_heap alone, and a count from before the first read, are not overloaded")
	}
	wd.overload[closes] = 9
	wd.now = wd.now.Add(5 * time.Second)
	if !w.Build(context.Background()).Overloaded {
		t.Fatal("a rise in shed requests is overloaded")
	}
	wd.now = wd.now.Add(OverloadedFor - time.Second)
	if !w.Build(context.Background()).Overloaded {
		t.Fatal("still within the window")
	}
	wd.now = wd.now.Add(2 * time.Second)
	if w.Build(context.Background()).Overloaded {
		t.Fatal("past the window with no new shed")
	}
	wd.overload["overload.envoy.overload_actions.stop_accepting_requests.active"] = 1
	if !w.Build(context.Background()).Overloaded {
		t.Fatal("an active stop_accepting_requests is overloaded")
	}
	delete(wd.overload, "overload.envoy.overload_actions.stop_accepting_requests.active")

	// Envoy restarts and sheds before the next read: its count is lower but above zero.
	wd.now = wd.now.Add(time.Minute)
	wd.overload[closes] = 2
	if !w.Build(context.Background()).Overloaded {
		t.Fatal("sheds after an Envoy restart are overloaded")
	}
	// A restart with no shed since is not.
	wd.now = wd.now.Add(time.Minute)
	wd.overload[closes] = 0
	if w.Build(context.Background()).Overloaded {
		t.Fatal("a restart with nothing shed is not overloaded")
	}
}

// A failed stats read keeps a shed seen within the window.
func TestEnvoyOverloadSurvivesAFailedRead(t *testing.T) {
	wd := newWorld()
	w, _ := writer(wd)
	const closes = "http.egress_tls.downstream_rq_overload_close"
	wd.overload = map[string]int64{closes: 1}
	w.Build(context.Background())
	wd.overload[closes] = 2
	if !w.Build(context.Background()).Overloaded {
		t.Fatal("a rise is overloaded")
	}
	wd.statsErr = errors.New("admin socket timeout")
	wd.now = wd.now.Add(10 * time.Second)
	if !w.Build(context.Background()).Overloaded {
		t.Fatal("a failed read within the window must stay overloaded")
	}
	wd.now = wd.now.Add(OverloadedFor)
	if w.Build(context.Background()).Overloaded {
		t.Fatal("past the window a failed read is not overloaded")
	}
}

// A processor that sheds requests makes the node overloaded, with no Envoy action active.
func TestProcessorSheddingIsOverloaded(t *testing.T) {
	wd := newWorld()
	w, _ := writer(wd)
	if w.Build(context.Background()).Overloaded {
		t.Fatal("overloaded with nothing shed and no action active")
	}
	wd.processor.Overloaded = true
	if st := w.Build(context.Background()); !st.Overloaded || !st.Processor.Up {
		t.Fatalf("status = %+v", st)
	}
}

func TestEvaluatorIsUnavailableUnlessTheProcessorSaysAvailable(t *testing.T) {
	wd := newWorld()
	wd.processor = Processor{Up: true, Evaluator: "unavailable"}
	w, _ := writer(wd)
	if st := w.Build(context.Background()); !st.Processor.Up || st.Processor.Evaluator != v1alpha1.GatewayEvaluatorUnavailable {
		t.Fatalf("processor = %+v", st.Processor)
	}
	wd.processor = Processor{Up: true, Evaluator: "something-else"}
	if st := w.Build(context.Background()); st.Processor.Evaluator != v1alpha1.GatewayEvaluatorUnavailable {
		t.Fatalf("an unknown value is not available: %+v", st.Processor)
	}
}

func TestNoIntermediateLeavesDecryptValidUntilOut(t *testing.T) {
	wd := newWorld()
	wd.certs = ca.State{}
	wd.ctrlUp = false
	w, _ := writer(wd)
	st := w.Build(context.Background())
	if st.DecryptValidUntil != nil || st.NodeController.Up {
		t.Fatalf("decryptValidUntil = %v, nodeController = %+v", st.DecryptValidUntil, st.NodeController)
	}
}

func TestWriteCadence(t *testing.T) {
	wd := newWorld()
	w, _ := writer(wd, node("node-a"))
	tick := func() bool {
		t.Helper()
		wrote, err := w.Tick(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return wrote
	}
	if !tick() {
		t.Fatal("the first tick writes")
	}
	wd.now = wd.now.Add(10 * time.Second)
	if tick() {
		t.Fatal("nothing changed and 30s have not passed")
	}
	wd.now = wd.now.Add(21 * time.Second)
	if !tick() {
		t.Fatal("after 30s the status is written again, so observedAt stays fresh")
	}
	// A change is written at once, but not within 5s of the last write.
	wd.counts.Cached++
	wd.now = wd.now.Add(2 * time.Second)
	if tick() {
		t.Fatal("under 5s since the last write")
	}
	wd.now = wd.now.Add(4 * time.Second)
	if !tick() {
		t.Fatal("a change is written once 5s have passed")
	}
}

func TestProbeProcessor(t *testing.T) {
	dir, err := os.MkdirTemp("", "ph")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.RemoveAll(dir) }()
	sock := filepath.Join(dir, "p.sock")
	probe := ProbeProcessor(sock)
	if p := probe(context.Background()); p.Up {
		t.Fatal("no socket: down")
	}
	lis, err := net.Listen("unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	status := http.StatusServiceUnavailable
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz/processor", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write([]byte(`{"evaluator":"available","degradedDecisions":5,"stuckEvaluatorCalls":0,"overloaded":true,"nodeLimitSheds":2,"podLimitSheds":0,"bodies":"per-route"}`))
	})
	srv := &http.Server{Handler: mux}
	go func() { _ = srv.Serve(lis) }()
	defer func() { _ = srv.Close() }()
	if p := probe(context.Background()); p.Up {
		t.Fatal("503 before the first sync: down")
	}
	status = http.StatusOK
	if p := probe(context.Background()); !p.Up || p.Evaluator != "available" || p.DegradedDecisions != 5 || !p.Overloaded || p.Bodies != "per-route" {
		t.Fatalf("probe = %+v", p)
	}
}

func failure(host string, n int64, at time.Time) v1alpha1.GatewayFailure {
	return v1alpha1.GatewayFailure{Namespace: "it", Pod: "it-pod", Host: host, Kind: v1alpha1.GatewayFailureHandshake, Count: n,
		FirstSeen: metav1.NewTime(at), LastSeen: metav1.NewTime(at)}
}

// Failure counts change with traffic, so they are read, and so written, at most once a FailuresEvery.
func TestFailuresAreWrittenAtMostOnceAnInterval(t *testing.T) {
	wd := newWorld()
	w, client := writer(wd, node("node-a"))
	w.FailuresEvery = time.Minute
	wd.failures, wd.dropped = []v1alpha1.GatewayFailure{failure("a.example.com", 1, wd.now)}, 2
	tick := func() bool {
		t.Helper()
		wrote, err := w.Tick(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		return wrote
	}
	if !tick() {
		t.Fatal("the first tick writes")
	}
	if _, st := read(t, client); len(st.Failures) != 1 || st.Failures[0].Host != "a.example.com" || st.FailuresDropped != 2 {
		t.Fatalf("failures = %+v, dropped %d", st.Failures, st.FailuresDropped)
	}
	// Every 5s for a minute the count grows: no write before the interval, the heartbeat aside.
	writes := 0
	for i := 1; i < 12; i++ {
		wd.now = wd.now.Add(5 * time.Second)
		wd.failures = []v1alpha1.GatewayFailure{failure("a.example.com", int64(1+i), wd.now)}
		if tick() {
			writes++
		}
	}
	if _, st := read(t, client); st.Failures[0].Count != 1 || writes != 1 || wd.reads != 1 {
		t.Fatalf("within the interval: count %d written, %d writes, %d reads", st.Failures[0].Count, writes, wd.reads)
	}
	wd.now = wd.now.Add(5 * time.Second)
	if !tick() {
		t.Fatal("after the interval the new counts are written")
	}
	if _, st := read(t, client); st.Failures[0].Count != 12 || wd.reads != 2 {
		t.Fatalf("after the interval: %+v, %d reads", st.Failures, wd.reads)
	}
}

// The debug page builds with the report as it is now; the written status keeps the interval.
func TestBuildShowsTheCurrentFailures(t *testing.T) {
	wd := newWorld()
	w, client := writer(wd, node("node-a"))
	wd.failures = []v1alpha1.GatewayFailure{failure("a.example.com", 1, wd.now)}
	if _, err := w.Tick(context.Background()); err != nil {
		t.Fatal(err)
	}
	wd.failures = []v1alpha1.GatewayFailure{failure("a.example.com", 7, wd.now)}
	if st := w.Build(context.Background()); len(st.Failures) != 1 || st.Failures[0].Count != 7 {
		t.Fatalf("built %+v", st.Failures)
	}
	wd.now = wd.now.Add(10 * time.Second)
	_, _ = w.Tick(context.Background())
	if _, st := read(t, client); st.Failures[0].Count != 1 {
		t.Fatalf("written %+v within the interval", st.Failures)
	}
}
