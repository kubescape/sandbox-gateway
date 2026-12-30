// Package nodeview is the node controller's view of the cluster: the pods
// scheduled on this node, and which of them an active policy object selects,
// with or without an http section. Only those reach the redirect listener. The
// http sections of those objects decide which routes stream bodies to the
// processor.
package nodeview

import (
	"context"
	"net/netip"
	"slices"
	"sort"

	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/labels"
	"k8s.io/apimachinery/pkg/runtime"
)

// Pod is one pod on the node that at least one active policy object selects.
type Pod struct {
	Namespace, Name string
	// Addrs are the pod's own addresses. Envoy sees them as the source of the
	// pod's redirected connections.
	Addrs []netip.Addr
	// Enforce is true when a policy selecting the pod is in enforce mode, or has an enforce-mode deny rule.
	Enforce bool
}

// Snapshot is the node at one moment. Slices are sorted, so two snapshots of
// the same state are equal.
type Snapshot struct {
	// Pods are the pods a policy object applies to.
	Pods []Pod
	// OnNode holds the address of every pod on the node, selected or not.
	// Pods on the host network are left out: they use the node's address.
	OnNode []netip.Addr
	// HTTP holds the http sections of policies selecting one of Pods, by namespace and name.
	HTTP []v1alpha1.HTTPSection
}

// Source gives the current snapshot. Implementations are safe for
// concurrent use.
type Source interface {
	// Snapshot builds the view from what the source holds now.
	Snapshot() Snapshot
	// Synced reports whether the source has seen the cluster once. Before
	// that a snapshot is incomplete and must not replace a listener.
	Synced() bool
	// Changed receives a value after the source's objects change. Several
	// changes may arrive as one.
	Changed() <-chan struct{}
	// Run feeds the source until ctx ends.
	Run(ctx context.Context)
}

// podInfo is the part of a Pod object the view reads.
type podInfo struct {
	namespace, name string
	labels          map[string]string
	node            string
	hostNetwork     bool
	finished        bool
	addrs           []netip.Addr
}

// policy is the part of a policy object the view reads.
type policy struct {
	namespace string // empty for a cluster policy
	name      string
	cluster   bool
	enforce   bool
	hasHTTP   bool
	http      v1alpha1.HTTPSection
	pods      labels.Selector
	spaces    labels.Selector // cluster policies only
}

func readPod(u *unstructured.Unstructured) podInfo {
	p := podInfo{namespace: u.GetNamespace(), name: u.GetName(), labels: u.GetLabels()}
	p.node, _, _ = unstructured.NestedString(u.Object, "spec", "nodeName")
	p.hostNetwork, _, _ = unstructured.NestedBool(u.Object, "spec", "hostNetwork")
	phase, _, _ := unstructured.NestedString(u.Object, "status", "phase")
	// A finished pod's address can already belong to another pod.
	p.finished = phase == "Succeeded" || phase == "Failed"
	ips, _, _ := unstructured.NestedSlice(u.Object, "status", "podIPs")
	for _, e := range ips {
		m, ok := e.(map[string]any)
		if !ok {
			continue
		}
		s, _ := m["ip"].(string)
		if a, err := netip.ParseAddr(s); err == nil {
			p.addrs = append(p.addrs, a.Unmap())
		}
	}
	if len(p.addrs) == 0 {
		if s, _, _ := unstructured.NestedString(u.Object, "status", "podIP"); s != "" {
			if a, err := netip.ParseAddr(s); err == nil {
				p.addrs = append(p.addrs, a.Unmap())
			}
		}
	}
	return p
}

// readPolicy returns the object's selectors. ok is false
// for an object that applies to nothing: mode "off", or a selector that does
// not parse. An object with no http section brings its pods to the listener in
// audit mode: node-agent redirects them for observation.
func readPolicy(u *unstructured.Unstructured) (policy, bool) {
	var spec v1alpha1.PolicySpec
	var podSel metav1.LabelSelector
	var nsSel *metav1.LabelSelector
	p := policy{namespace: u.GetNamespace(), name: u.GetName()}
	switch u.GetKind() {
	case "SandboxPolicy":
		var obj v1alpha1.SandboxPolicy
		if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &obj) != nil {
			return policy{}, false
		}
		spec, podSel = obj.Spec.PolicySpec, obj.Spec.Selector.PodSelector
	case "ClusterSandboxPolicy":
		var obj v1alpha1.ClusterSandboxPolicy
		if runtime.DefaultUnstructuredConverter.FromUnstructured(u.Object, &obj) != nil {
			return policy{}, false
		}
		spec, podSel, nsSel = obj.Spec.PolicySpec, obj.Spec.Selector.PodSelector, obj.Spec.Selector.NamespaceSelector
		p.cluster, p.namespace = true, ""
		if nsSel == nil {
			// The field is required. Without it the object selects nothing.
			return policy{}, false
		}
	default:
		return policy{}, false
	}
	if spec.Mode == "off" {
		return policy{}, false
	}
	if spec.HTTP != nil {
		p.http, p.hasHTTP = *spec.HTTP, true
		p.enforce = spec.Mode == v1alpha1.ModeEnforce || defaultEnforces(p.http) || slices.ContainsFunc(p.http.Rules, func(r v1alpha1.HTTPRule) bool {
			return r.Mode == v1alpha1.RuleEnforce && r.Action == v1alpha1.ActionDeny
		})
	}
	var err error
	if p.pods, err = metav1.LabelSelectorAsSelector(&podSel); err != nil {
		return policy{}, false
	}
	if nsSel != nil {
		if p.spaces, err = metav1.LabelSelectorAsSelector(nsSel); err != nil {
			return policy{}, false
		}
	}
	return p, true
}

// defaultEnforces reports a deny default whose own mode is enforce.
func defaultEnforces(s v1alpha1.HTTPSection) bool {
	m, d := s.DefaultMode, s.Default
	return m != nil && ((d.LLM == v1alpha1.HTTPDefaultDeny && m.LLM == v1alpha1.RuleEnforce) ||
		(d.MCP == v1alpha1.HTTPDefaultDeny && m.MCP == v1alpha1.RuleEnforce) ||
		(d.Other == v1alpha1.HTTPDefaultDeny && m.Other == v1alpha1.RuleEnforce))
}

func (p policy) selects(pod podInfo, namespaceLabels map[string]map[string]string) bool {
	if p.cluster {
		nl, known := namespaceLabels[pod.namespace]
		if !known || !p.spaces.Matches(labels.Set(nl)) {
			return false
		}
	} else if p.namespace != pod.namespace {
		return false
	}
	return p.pods.Matches(labels.Set(pod.labels))
}

// build makes the snapshot for node from the objects given. A pod is left
// out when it is on another node, has finished or has no address yet. A pod
// on the host network never reaches the listener: its connections carry the
// node's address, which every other host process shares.
func build(node string, pods, namespaces, policies []*unstructured.Unstructured) Snapshot {
	nsLabels := map[string]map[string]string{}
	for _, n := range namespaces {
		l := n.GetLabels()
		if l == nil {
			l = map[string]string{}
		}
		nsLabels[n.GetName()] = l
	}
	var applying []policy
	for _, u := range policies {
		if p, ok := readPolicy(u); ok {
			applying = append(applying, p)
		}
	}
	sort.Slice(applying, func(i, j int) bool {
		a, b := applying[i], applying[j]
		if a.namespace != b.namespace {
			return a.namespace < b.namespace
		}
		return a.name < b.name
	})
	used := make([]bool, len(applying))
	var snap Snapshot
	onNode := map[netip.Addr]bool{}
	for _, u := range pods {
		pod := readPod(u)
		if (node != "" && pod.node != node) || pod.finished || pod.hostNetwork || len(pod.addrs) == 0 {
			continue
		}
		for _, a := range pod.addrs {
			onNode[a] = true
		}
		selected, enforce := false, false
		for i, p := range applying {
			if p.selects(pod, nsLabels) {
				selected, used[i] = true, true
				enforce = enforce || p.enforce
			}
		}
		if !selected {
			continue
		}
		out := Pod{Namespace: pod.namespace, Name: pod.name, Addrs: pod.addrs, Enforce: enforce}
		sort.Slice(out.Addrs, func(i, j int) bool { return out.Addrs[i].Less(out.Addrs[j]) })
		snap.Pods = append(snap.Pods, out)
	}
	sort.Slice(snap.Pods, func(i, j int) bool {
		a, b := snap.Pods[i], snap.Pods[j]
		if a.Namespace != b.Namespace {
			return a.Namespace < b.Namespace
		}
		return a.Name < b.Name
	})
	for a := range onNode {
		snap.OnNode = append(snap.OnNode, a)
	}
	for i, p := range applying {
		if used[i] && p.hasHTTP {
			snap.HTTP = append(snap.HTTP, p.http)
		}
	}
	sort.Slice(snap.OnNode, func(i, j int) bool { return snap.OnNode[i].Less(snap.OnNode[j]) })
	return snap
}
