package nodeview

import (
	"context"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"time"

	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/runtime/schema"
	"k8s.io/client-go/dynamic/fake"
)

func pod(ns, name, node, ip string, labels map[string]any) *unstructured.Unstructured {
	u := &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"namespace": ns, "name": name, "labels": labels},
		"spec":     map[string]any{"nodeName": node},
		"status":   map[string]any{"phase": "Running"},
	}}
	if ip != "" {
		_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{"ip": ip}}, "status", "podIPs")
	}
	return u
}

func namespace(name string, labels map[string]any) *unstructured.Unstructured {
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "v1", "kind": "Namespace",
		"metadata": map[string]any{"name": name, "labels": labels},
	}}
}

// httpSection is an http section with only the required default.
func httpSection() map[string]any {
	return map[string]any{"default": map[string]any{"llm": "allow", "mcp": "allow", "other": "allow"}}
}

func nsPolicy(ns, name string, match map[string]any, mode string, withHTTP bool) *unstructured.Unstructured {
	spec := map[string]any{
		"selector": map[string]any{"podSelector": map[string]any{"matchLabels": match}},
		"mode":     mode, "containers": []any{"*"},
	}
	if withHTTP {
		spec["http"] = httpSection()
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1alpha1", "kind": "SandboxPolicy",
		"metadata": map[string]any{"namespace": ns, "name": name}, "spec": spec,
	}}
}

func clusterPolicy(name string, podMatch, nsMatch map[string]any) *unstructured.Unstructured {
	sel := map[string]any{"podSelector": map[string]any{"matchLabels": podMatch}}
	if nsMatch != nil {
		sel["namespaceSelector"] = map[string]any{"matchLabels": nsMatch}
	}
	return &unstructured.Unstructured{Object: map[string]any{
		"apiVersion": "kubescape.io/v1alpha1", "kind": "ClusterSandboxPolicy",
		"metadata": map[string]any{"name": name},
		"spec":     map[string]any{"selector": sel, "mode": "enforce", "containers": []any{"*"}, "http": httpSection()},
	}}
}

func us(objs ...*unstructured.Unstructured) []*unstructured.Unstructured { return objs }

func addrs(s ...string) []netip.Addr {
	var out []netip.Addr
	for _, a := range s {
		out = append(out, netip.MustParseAddr(a))
	}
	return out
}

func TestOnlySelectedPodsAreListed(t *testing.T) {
	snap := build("node-a",
		us(pod("team", "a", "node-a", "10.0.0.1", map[string]any{"app": "a"}),
			pod("team", "b", "node-a", "10.0.0.2", map[string]any{"app": "b", "tier": "x"}),
			pod("team", "plain", "node-a", "10.0.0.3", map[string]any{"app": "none"})),
		us(namespace("team", map[string]any{"env": "prod"})),
		us(nsPolicy("team", "pa", map[string]any{"app": "a"}, "enforce", true),
			nsPolicy("team", "pa2", map[string]any{"app": "a"}, "audit", true),
			clusterPolicy("pb", map[string]any{"tier": "x"}, map[string]any{"env": "prod"})))
	want := []Pod{
		{Namespace: "team", Name: "a", Addrs: addrs("10.0.0.1"), Enforce: true},
		{Namespace: "team", Name: "b", Addrs: addrs("10.0.0.2"), Enforce: true},
	}
	if !reflect.DeepEqual(snap.Pods, want) {
		t.Fatalf("pods = %+v\nwant   %+v", snap.Pods, want)
	}
	// Every pod on the node is an on-node source, selected or not.
	if !reflect.DeepEqual(snap.OnNode, addrs("10.0.0.1", "10.0.0.2", "10.0.0.3")) {
		t.Fatalf("on node = %v", snap.OnNode)
	}
}

// A pod is enforced when any policy that brings it to the listener is in enforce mode.
func TestAPodIsEnforcedByAnyEnforcePolicy(t *testing.T) {
	snap := build("node-a",
		us(pod("team", "audited", "node-a", "10.0.0.1", map[string]any{"app": "audited"}),
			pod("team", "mixed", "node-a", "10.0.0.2", map[string]any{"app": "mixed"}),
			pod("team", "quiet", "node-a", "10.0.0.3", map[string]any{"app": "quiet"})),
		us(namespace("team", nil)),
		us(nsPolicy("team", "a1", map[string]any{"app": "audited"}, "audit", true),
			nsPolicy("team", "m1", map[string]any{"app": "mixed"}, "audit", true),
			nsPolicy("team", "m2", map[string]any{"app": "mixed"}, "enforce", true),
			nsPolicy("team", "q1", map[string]any{"app": "quiet"}, "audit", true),
			// Negative controls: enforce with no http section audits, and enforce turned off applies to nothing.
			nsPolicy("team", "q2", map[string]any{"app": "quiet"}, "enforce", false),
			nsPolicy("team", "a2", map[string]any{"app": "audited"}, "off", true)))
	got := map[string]bool{}
	for _, p := range snap.Pods {
		got[p.Name] = p.Enforce
	}
	if want := map[string]bool{"audited": false, "mixed": true, "quiet": false}; !reflect.DeepEqual(got, want) {
		t.Fatalf("enforce = %v, want %v", got, want)
	}
}

// A deny rule's own enforce mode overrides an audit policy, as the evaluator does.
func TestAnEnforceDenyRuleEnforcesThePod(t *testing.T) {
	withRule := func(u *unstructured.Unstructured, action, mode string) *unstructured.Unstructured {
		_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{"name": "r", "action": action, "mode": mode,
			"target": map[string]any{"llm": map[string]any{"model": []any{"x"}}}}}, "spec", "http", "rules")
		return u
	}
	snap := build("node-a",
		us(pod("team", "ruled", "node-a", "10.0.0.1", map[string]any{"app": "ruled"}),
			pod("team", "plain", "node-a", "10.0.0.2", map[string]any{"app": "plain"}),
			pod("team", "offed", "node-a", "10.0.0.3", map[string]any{"app": "offed"}),
			pod("team", "allowed", "node-a", "10.0.0.4", map[string]any{"app": "allowed"})),
		us(namespace("team", nil)),
		us(withRule(nsPolicy("team", "r1", map[string]any{"app": "ruled"}, "audit", true), "deny", "enforce"),
			// Negative controls: an audit deny rule, an enforce rule in a policy that is off, and an
			// enforce allow rule, which never blocks anything.
			withRule(nsPolicy("team", "p1", map[string]any{"app": "plain"}, "audit", true), "deny", "audit"),
			nsPolicy("team", "o0", map[string]any{"app": "offed"}, "audit", true),
			withRule(nsPolicy("team", "o1", map[string]any{"app": "offed"}, "off", true), "deny", "enforce"),
			withRule(nsPolicy("team", "a1", map[string]any{"app": "allowed"}, "audit", true), "allow", "enforce")))
	got := map[string]bool{}
	for _, p := range snap.Pods {
		got[p.Name] = p.Enforce
	}
	if want := map[string]bool{"ruled": true, "plain": false, "offed": false, "allowed": false}; !reflect.DeepEqual(got, want) {
		t.Fatalf("enforce = %v, want %v", got, want)
	}
}

// A deny default with its own enforce mode enforces the pod under an audit policy.
func TestAnEnforceDenyDefaultEnforcesThePod(t *testing.T) {
	withDefault := func(u *unstructured.Unstructured, other, mode string) *unstructured.Unstructured {
		_ = unstructured.SetNestedField(u.Object, other, "spec", "http", "default", "other")
		_ = unstructured.SetNestedField(u.Object, mode, "spec", "http", "defaultMode", "other")
		return u
	}
	snap := build("node-a",
		us(pod("team", "confined", "node-a", "10.0.0.1", map[string]any{"app": "confined"}),
			pod("team", "recorded", "node-a", "10.0.0.2", map[string]any{"app": "recorded"}),
			pod("team", "open", "node-a", "10.0.0.3", map[string]any{"app": "open"})),
		us(namespace("team", nil)),
		us(withDefault(nsPolicy("team", "c1", map[string]any{"app": "confined"}, "audit", true), "deny", "enforce"),
			// Negative controls: a deny default in audit, and an allow default in enforce, which blocks nothing.
			withDefault(nsPolicy("team", "r1", map[string]any{"app": "recorded"}, "audit", true), "deny", "audit"),
			withDefault(nsPolicy("team", "o1", map[string]any{"app": "open"}, "audit", true), "allow", "enforce")))
	got := map[string]bool{}
	for _, p := range snap.Pods {
		got[p.Name] = p.Enforce
	}
	if want := map[string]bool{"confined": true, "recorded": false, "open": false}; !reflect.DeepEqual(got, want) {
		t.Fatalf("enforce = %v, want %v", got, want)
	}
}

// Only the http sections of policies selecting a pod on this node are kept.
func TestHTTPSectionsOfPoliciesOnTheNode(t *testing.T) {
	withRule := func(u *unstructured.Unstructured, rule string) *unstructured.Unstructured {
		_ = unstructured.SetNestedSlice(u.Object, []any{map[string]any{"name": rule, "action": "deny",
			"target": map[string]any{"llm": map[string]any{"model": []any{"x"}}}}}, "spec", "http", "rules")
		return u
	}
	snap := build("node-a",
		us(pod("team", "a", "node-a", "10.0.0.1", map[string]any{"app": "a"}),
			pod("team", "far", "node-b", "10.0.0.9", map[string]any{"app": "far"})),
		us(namespace("team", nil)),
		us(withRule(nsPolicy("team", "zz", map[string]any{"app": "a"}, "enforce", true), "second"),
			withRule(nsPolicy("team", "aa", map[string]any{"app": "a"}, "enforce", true), "first"),
			// Negative controls: a policy for a pod on another node, and one in mode off.
			withRule(nsPolicy("team", "elsewhere", map[string]any{"app": "far"}, "enforce", true), "elsewhere"),
			withRule(nsPolicy("team", "off", map[string]any{"app": "a"}, "off", true), "off")))
	var rules []string
	for _, s := range snap.HTTP {
		for _, r := range s.Rules {
			rules = append(rules, r.Name)
		}
	}
	if !reflect.DeepEqual(rules, []string{"first", "second"}) {
		t.Fatalf("rules = %v, want the two policies on the node, in name order", rules)
	}
}

// A policy with no http section brings its pods to the listener, in audit mode and with no http section to route by,
// so node-agent can redirect them for observation. A pod on the host network still never reaches the listener.
func TestAPolicyWithoutHTTPBringsThePodInAudit(t *testing.T) {
	on := map[string]any{"app": "a"}
	host := pod("team", "host", "node-a", "10.0.0.9", on)
	host.Object["spec"].(map[string]any)["hostNetwork"] = true
	snap := build("node-a", us(pod("team", "a", "node-a", "10.0.0.1", on), host), us(namespace("team", nil)),
		us(nsPolicy("team", "kernel-only", on, "enforce", false)))
	want := []Pod{{Namespace: "team", Name: "a", Addrs: []netip.Addr{netip.MustParseAddr("10.0.0.1")}}}
	if !reflect.DeepEqual(snap.Pods, want) {
		t.Fatalf("pods = %+v, want %+v", snap.Pods, want)
	}
	if len(snap.HTTP) != 0 {
		t.Fatalf("http sections = %+v, want none", snap.HTTP)
	}
}

func TestWhatAppliesToNothing(t *testing.T) {
	on := map[string]any{"app": "a"}
	cases := []struct {
		name     string
		pods     []*unstructured.Unstructured
		spaces   []*unstructured.Unstructured
		policies []*unstructured.Unstructured
	}{
		{"mode off", us(pod("team", "a", "node-a", "10.0.0.1", on)), us(namespace("team", nil)),
			us(nsPolicy("team", "p", on, "off", true))},
		{"policy in another namespace", us(pod("team", "a", "node-a", "10.0.0.1", on)), us(namespace("team", nil)),
			us(nsPolicy("other", "p", on, "enforce", true))},
		{"labels do not match", us(pod("team", "a", "node-a", "10.0.0.1", map[string]any{"app": "z"})), us(namespace("team", nil)),
			us(nsPolicy("team", "p", on, "enforce", true))},
		{"cluster policy, namespace labels do not match", us(pod("team", "a", "node-a", "10.0.0.1", on)), us(namespace("team", map[string]any{"env": "dev"})),
			us(clusterPolicy("p", on, map[string]any{"env": "prod"}))},
		{"cluster policy without a namespace selector", us(pod("team", "a", "node-a", "10.0.0.1", on)), us(namespace("team", nil)),
			us(clusterPolicy("p", on, nil))},
		{"cluster policy, namespace not seen yet", us(pod("team", "a", "node-a", "10.0.0.1", on)), nil,
			us(clusterPolicy("p", on, map[string]any{}))},
	}
	for _, c := range cases {
		if snap := build("node-a", c.pods, c.spaces, c.policies); len(snap.Pods) != 0 {
			t.Errorf("%s: pods = %+v, want none", c.name, snap.Pods)
		}
	}
	// The empty namespace selector matches every namespace that is known.
	snap := build("node-a", us(pod("team", "a", "node-a", "10.0.0.1", on)), us(namespace("team", nil)),
		us(clusterPolicy("p", on, map[string]any{})))
	if len(snap.Pods) != 1 {
		t.Fatalf("an empty namespace selector should match: %+v", snap)
	}
}

func TestPodsLeftOut(t *testing.T) {
	on := map[string]any{"app": "a"}
	hostNet := pod("team", "hostnet", "node-a", "192.168.1.10", on)
	_ = unstructured.SetNestedField(hostNet.Object, true, "spec", "hostNetwork")
	done := pod("team", "done", "node-a", "10.0.0.9", on)
	_ = unstructured.SetNestedField(done.Object, "Succeeded", "status", "phase")
	snap := build("node-a",
		us(pod("team", "elsewhere", "node-b", "10.0.1.1", on), pod("team", "pending", "node-a", "", on), hostNet, done,
			pod("team", "ok", "node-a", "10.0.0.1", on)),
		us(namespace("team", nil)),
		us(nsPolicy("team", "p", on, "enforce", true)))
	if len(snap.Pods) != 1 || snap.Pods[0].Name != "ok" {
		t.Fatalf("pods = %+v, want only ok", snap.Pods)
	}
	if !reflect.DeepEqual(snap.OnNode, addrs("10.0.0.1")) {
		t.Fatalf("on node = %v: another node's pod, a finished pod and a host-network pod are not on-node sources", snap.OnNode)
	}
}

func TestDualStackPodKeepsBothAddresses(t *testing.T) {
	p := pod("team", "a", "node-a", "", map[string]any{"app": "a"})
	_ = unstructured.SetNestedSlice(p.Object, []any{map[string]any{"ip": "fd00::5"}, map[string]any{"ip": "10.0.0.5"}}, "status", "podIPs")
	snap := build("node-a", us(p), us(namespace("team", nil)),
		us(nsPolicy("team", "p", map[string]any{"app": "a"}, "enforce", true)))
	if len(snap.Pods) != 1 || !reflect.DeepEqual(snap.Pods[0].Addrs, addrs("10.0.0.5", "fd00::5")) {
		t.Fatalf("pods = %+v", snap.Pods)
	}
}

func fakeClient(objs ...runtime.Object) *fake.FakeDynamicClient {
	return fake.NewSimpleDynamicClientWithCustomListKinds(runtime.NewScheme(), map[schema.GroupVersionResource]string{
		Pods: "PodList", Namespaces: "NamespaceList",
		SandboxPolicies: "SandboxPolicyList", ClusterSandboxPolicies: "ClusterSandboxPolicyList",
	}, objs...)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

func TestInformersFollowTheCluster(t *testing.T) {
	on := map[string]any{"app": "a"}
	client := fakeClient(
		pod("team", "a", "node-a", "10.0.0.1", on),
		pod("team", "elsewhere", "node-b", "10.0.1.1", on), // the fake ignores the field selector
		namespace("team", nil),
	)
	src := NewInformers(client, "node-a")
	if src.Synced() {
		t.Fatal("not synced before Run")
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go src.Run(ctx)
	waitFor(t, "sync", src.Synced)
	if snap := src.Snapshot(); len(snap.Pods) != 0 || !reflect.DeepEqual(snap.OnNode, addrs("10.0.0.1")) {
		t.Fatalf("before any policy: %+v", snap)
	}
	// Drain the notifications of the initial list.
	select {
	case <-src.Changed():
	default:
	}

	p := nsPolicy("team", "p", on, "enforce", true)
	if _, err := client.Resource(SandboxPolicies).Namespace("team").Create(ctx, p, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	select {
	case <-src.Changed():
	case <-time.After(5 * time.Second):
		t.Fatal("no change signalled after a policy was created")
	}
	waitFor(t, "the policy to apply", func() bool { return len(src.Snapshot().Pods) == 1 })
	if got := src.Snapshot().Pods[0]; got.Name != "a" {
		t.Fatalf("pod = %+v", got)
	}

	if err := client.Resource(Pods).Namespace("team").Delete(ctx, "a", metav1.DeleteOptions{}); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the pod to go", func() bool { s := src.Snapshot(); return len(s.Pods) == 0 && len(s.OnNode) == 0 })
}

func TestStaticReadsAFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "node.yaml")
	doc := `
apiVersion: v1
kind: Namespace
metadata: {name: it}
---
apiVersion: v1
kind: Pod
metadata: {namespace: it, name: it-pod, labels: {app: agent}}
spec: {nodeName: n1}
status: {phase: Running, podIPs: [{ip: 172.30.0.21}]}
---
apiVersion: kubescape.io/v1alpha1
kind: SandboxPolicy
metadata: {namespace: it, name: it}
spec:
  selector: {podSelector: {}}
  containers: ["*"]
  mode: enforce
  http:
    default: {llm: allow, mcp: allow, other: allow}
`
	if err := os.WriteFile(path, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadStatic(path, "")
	if err != nil {
		t.Fatal(err)
	}
	if !s.Synced() {
		t.Fatal("a static source is synced")
	}
	snap := s.Snapshot()
	if len(snap.Pods) != 1 || snap.Pods[0].Name != "it-pod" {
		t.Fatalf("snapshot = %+v", snap)
	}
	if err := os.WriteFile(path, []byte("apiVersion: v1\nkind: Secret\nmetadata: {name: x}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadStatic(path, ""); err == nil {
		t.Fatal("a kind the view does not read is an error")
	}
}
