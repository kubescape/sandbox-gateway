//go:build apiserver

package nodestatus

import (
	"context"
	"io"
	"log/slog"
	"os"
	"os/exec"
	"strings"
	"testing"
	"time"

	"github.com/kubescape/storage/pkg/apis/sandbox/v1alpha1"
	authv1 "k8s.io/api/authentication/v1"
	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/client-go/dynamic"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"

	"github.com/kubescape/sandbox-gateway/internal/ads"
	"github.com/kubescape/sandbox-gateway/internal/ca"
	"github.com/kubescape/sandbox-gateway/internal/envoyadmin"
)

// The default namespace always exists and is never terminating between tests.
const rbacNamespace = "default"

// cluster is a real API server with the CRD installed and the RBAC the chart
// grants: write on the status object for the node controller's account only.
type cluster struct {
	admin dynamic.Interface
	node  string
	// as returns a dynamic client that acts as the named service account.
	as func(name string) dynamic.Interface
}

func newCluster(t *testing.T) *cluster {
	t.Helper()
	path := os.Getenv("NODESTATUS_KUBECONFIG")
	if path == "" {
		t.Skip("NODESTATUS_KUBECONFIG is not set; test/nodestatus/run.sh starts a cluster and sets it")
	}
	ctx := t.Context()
	cfg, err := clientcmd.BuildConfigFromFlags("", path)
	if err != nil {
		t.Fatal(err)
	}
	kube := kubernetes.NewForConfigOrDie(cfg)
	admin := dynamic.NewForConfigOrDie(cfg)

	nodes, err := kube.CoreV1().Nodes().List(ctx, metav1.ListOptions{})
	if err != nil || len(nodes.Items) == 0 {
		t.Fatalf("list nodes: %v", err)
	}

	crdDir, err := exec.Command("go", "list", "-m", "-f", "{{.Dir}}", "github.com/kubescape/storage").Output()
	if err != nil {
		t.Fatalf("locate kubescape/storage: %v", err)
	}
	apply(t, path, strings.TrimSpace(string(crdDir))+"/artifacts/sandboxpolicy/sandboxgatewaynodestatus.crd.yaml")
	waitEstablished(t, path)

	for _, sa := range []string{"node-controller", "other"} {
		_, err := kube.CoreV1().ServiceAccounts(rbacNamespace).Create(ctx,
			&corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: sa}}, metav1.CreateOptions{})
		if err != nil && !apierrors.IsAlreadyExists(err) {
			t.Fatal(err)
		}
	}
	role := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "nodestatus-it-writer"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"kubescape.io"}, Resources: []string{"sandboxgatewaynodestatuses"}, Verbs: []string{"get", "create"}},
			{APIGroups: []string{"kubescape.io"}, Resources: []string{"sandboxgatewaynodestatuses/status"}, Verbs: []string{"update"}},
			{APIGroups: []string{""}, Resources: []string{"nodes"}, Verbs: []string{"get"}},
		},
	}
	bind := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "nodestatus-it-writer"},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: role.Name},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "node-controller", Namespace: rbacNamespace}},
	}
	// "other" may read the object, so the writer's Get gets through and its Create is the call refused.
	reader := &rbacv1.ClusterRole{
		ObjectMeta: metav1.ObjectMeta{Name: "nodestatus-it-reader"},
		Rules: []rbacv1.PolicyRule{
			{APIGroups: []string{"kubescape.io"}, Resources: []string{"sandboxgatewaynodestatuses"}, Verbs: []string{"get"}},
		},
	}
	readerBind := &rbacv1.ClusterRoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: "nodestatus-it-reader"},
		RoleRef:    rbacv1.RoleRef{APIGroup: "rbac.authorization.k8s.io", Kind: "ClusterRole", Name: reader.Name},
		Subjects:   []rbacv1.Subject{{Kind: "ServiceAccount", Name: "other", Namespace: rbacNamespace}},
	}
	t.Cleanup(func() {
		bg := context.Background()
		_ = kube.RbacV1().ClusterRoleBindings().Delete(bg, readerBind.Name, metav1.DeleteOptions{})
		_ = kube.RbacV1().ClusterRoles().Delete(bg, reader.Name, metav1.DeleteOptions{})
		_ = kube.RbacV1().ClusterRoleBindings().Delete(bg, bind.Name, metav1.DeleteOptions{})
		_ = kube.RbacV1().ClusterRoles().Delete(bg, role.Name, metav1.DeleteOptions{})
		for _, sa := range []string{"node-controller", "other"} {
			_ = kube.CoreV1().ServiceAccounts(rbacNamespace).Delete(bg, sa, metav1.DeleteOptions{})
		}
		_ = admin.Resource(Statuses).Delete(bg, nodes.Items[0].Name, metav1.DeleteOptions{})
	})
	_ = kube.RbacV1().ClusterRoleBindings().Delete(ctx, bind.Name, metav1.DeleteOptions{})
	_ = kube.RbacV1().ClusterRoles().Delete(ctx, role.Name, metav1.DeleteOptions{})
	if _, err := kube.RbacV1().ClusterRoles().Create(ctx, role, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.RbacV1().ClusterRoleBindings().Create(ctx, bind, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	_ = kube.RbacV1().ClusterRoleBindings().Delete(ctx, readerBind.Name, metav1.DeleteOptions{})
	_ = kube.RbacV1().ClusterRoles().Delete(ctx, reader.Name, metav1.DeleteOptions{})
	if _, err := kube.RbacV1().ClusterRoles().Create(ctx, reader, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	if _, err := kube.RbacV1().ClusterRoleBindings().Create(ctx, readerBind, metav1.CreateOptions{}); err != nil {
		t.Fatal(err)
	}
	_ = admin.Resource(Statuses).Delete(ctx, nodes.Items[0].Name, metav1.DeleteOptions{})

	return &cluster{
		admin: admin,
		node:  nodes.Items[0].Name,
		as: func(name string) dynamic.Interface {
			tok, err := kube.CoreV1().ServiceAccounts(rbacNamespace).CreateToken(ctx, name,
				&authv1.TokenRequest{}, metav1.CreateOptions{})
			if err != nil {
				t.Fatalf("token for %s: %v", name, err)
			}
			c := rest.AnonymousClientConfig(cfg)
			c.BearerToken = tok.Status.Token
			return dynamic.NewForConfigOrDie(c)
		},
	}
}

func apply(t *testing.T, kubeconfig, file string) {
	t.Helper()
	if out, err := exec.Command("kubectl", "--kubeconfig", kubeconfig, "apply", "-f", file).CombinedOutput(); err != nil {
		t.Fatalf("kubectl apply %s: %v\n%s", file, err, out)
	}
}

func waitEstablished(t *testing.T, kubeconfig string) {
	t.Helper()
	out, err := exec.Command("kubectl", "--kubeconfig", kubeconfig, "wait", "--for", "condition=established",
		"--timeout", "60s", "crd/sandboxgatewaynodestatuses.kubescape.io").CombinedOutput()
	if err != nil {
		t.Fatalf("CRD not established: %v\n%s", err, out)
	}
}

func liveWriter(client dynamic.Interface, node string, now *time.Time, counts *ads.Counts) *Writer {
	return &Writer{
		Client: client, Node: node, Log: slog.New(slog.NewTextHandler(io.Discard, nil)),
		Now: func() time.Time { return *now },
		Sources: Sources{
			Envoy: func(context.Context) (envoyadmin.Info, error) {
				return envoyadmin.Info{Version: "1.40.2", Live: true}, nil
			},
			Stats:          func(context.Context, string) (map[string]int64, error) { return nil, nil },
			Processor:      func(context.Context) Processor { return Processor{Up: true, Evaluator: "available"} },
			Names:          func() ads.Counts { return *counts },
			NodeController: func() bool { return true },
			Certs:          func() ca.State { return ca.State{ValidUntil: now.Add(time.Hour)} },
		},
	}
}

func readStatus(t *testing.T, c *cluster) (*unstructured.Unstructured, int64) {
	t.Helper()
	obj, err := c.admin.Resource(Statuses).Get(t.Context(), c.node, metav1.GetOptions{})
	if err != nil {
		t.Fatal(err)
	}
	cached, found, err := unstructured.NestedInt64(obj.Object, "status", "names", "cached")
	if err != nil || !found {
		t.Fatalf("status.names.cached: found=%v err=%v", found, err)
	}
	return obj, cached
}

func TestNodeControllerAccountCreatesAndUpdatesTheStatus(t *testing.T) {
	c := newCluster(t)
	ctx := t.Context()
	now := time.Now()
	counts := ads.Counts{Cached: 5, Cap: 5000}
	w := liveWriter(c.as("node-controller"), c.node, &now, &counts)

	// A fresh binding can take a moment to reach the authorizer.
	deadline := time.Now().Add(30 * time.Second)
	for {
		wrote, err := w.Tick(ctx)
		if err == nil && wrote {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("the node controller's account could not write: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}

	obj, exact := readStatus(t, c)
	if exact != 5 {
		t.Fatalf("names.cached = %d, want 5", exact)
	}
	owners := obj.GetOwnerReferences()
	if len(owners) != 1 || owners[0].Kind != "Node" || owners[0].Name != c.node || owners[0].UID == "" {
		t.Fatalf("owner references = %+v", owners)
	}
	first := obj.GetResourceVersion()

	now = now.Add(10 * time.Second)
	counts.Cached = 9
	if wrote, err := w.Tick(ctx); err != nil || !wrote {
		t.Fatalf("update: wrote=%v err=%v", wrote, err)
	}
	obj, exact = readStatus(t, c)
	if exact != 9 || obj.GetResourceVersion() == first {
		t.Fatalf("after the update names.cached = %d, resourceVersion %s -> %s", exact, first, obj.GetResourceVersion())
	}
	var typed v1alpha1.SandboxGatewayNodeStatus
	if err := runtimeFromUnstructured(obj, &typed); err != nil || typed.Status == nil || !typed.Status.Envoy.Up {
		t.Fatalf("the stored status does not decode: %v %+v", err, typed.Status)
	}
}

func TestOtherAccountsCannotWriteTheStatus(t *testing.T) {
	c := newCluster(t)
	ctx := t.Context()
	now := time.Now()
	counts := ads.Counts{Cached: 5, Cap: 5000}

	// Before the object exists: the writer's create is refused.
	other := liveWriter(c.as("other"), c.node, &now, &counts)
	_, err := other.Tick(ctx)
	if !apierrors.IsForbidden(err) || !strings.Contains(err.Error(), "cannot create") {
		t.Fatalf("a write by another account: got %v, want Forbidden on create", err)
	}
	if _, err := c.admin.Resource(Statuses).Get(ctx, c.node, metav1.GetOptions{}); !apierrors.IsNotFound(err) {
		t.Fatalf("the refused write left an object behind: %v", err)
	}

	// With the object there, its status and its body are both refused.
	owner := liveWriter(c.as("node-controller"), c.node, &now, &counts)
	deadline := time.Now().Add(30 * time.Second)
	for {
		if _, err := owner.Tick(ctx); err == nil {
			break
		} else if time.Now().After(deadline) {
			t.Fatalf("node controller write: %v", err)
		}
		time.Sleep(500 * time.Millisecond)
	}
	obj, _ := readStatus(t, c)
	res := c.as("other").Resource(Statuses)
	if err := unstructured.SetNestedField(obj.Object, int64(99), "status", "hosts", "exact"); err != nil {
		t.Fatal(err)
	}
	if _, err := res.UpdateStatus(ctx, obj, metav1.UpdateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("UpdateStatus by another account: got %v, want Forbidden", err)
	}
	if _, err := res.Update(ctx, obj, metav1.UpdateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("Update by another account: got %v, want Forbidden", err)
	}
	if _, exact := readStatus(t, c); exact != 5 {
		t.Fatalf("hosts.exact = %d after refused writes, want 5", exact)
	}

	// The writing account has no more than it needs: it cannot change the object's body.
	if _, err := c.as("node-controller").Resource(Statuses).Update(ctx, obj, metav1.UpdateOptions{}); !apierrors.IsForbidden(err) {
		t.Fatalf("Update by the node controller's account: got %v, want Forbidden", err)
	}
}

func runtimeFromUnstructured(obj *unstructured.Unstructured, into any) error {
	return runtime.DefaultUnstructuredConverter.FromUnstructured(obj.Object, into)
}
