package kind

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"sort"
	"strings"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	rbacv1 "k8s.io/api/rbac/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/wait"
	"k8s.io/client-go/kubernetes"
	"k8s.io/client-go/rest"
	"k8s.io/client-go/tools/clientcmd"
	"k8s.io/client-go/tools/portforward"
	"k8s.io/client-go/transport/spdy"

	"github.com/allodium-co/dataplane/internal/k8sclient"
)

// checkLabel marks every namespace the check creates, so one a killed run
// left behind can be found and deleted by hand.
const (
	checkLabelKey   = "allodium.dev/check"
	checkLabelValue = "spark-connect-auth"
)

// cluster is the kind cluster the check runs against: its client config,
// the production client the executor talks through, and a clientset for the
// check's own fixtures and waits.
type cluster struct {
	config *rest.Config
	agent  *k8sclient.Client
	kube   *kubernetes.Clientset
}

// connect loads the kubeconfig as kubectl does, with KUBE_CONTEXT naming a
// context other than the current one, and refuses any context that is not
// a kind cluster: the check creates and deletes a namespace and pods.
func connect(t *testing.T) cluster {
	t.Helper()
	overrides := &clientcmd.ConfigOverrides{CurrentContext: os.Getenv("KUBE_CONTEXT")}
	loader := clientcmd.NewNonInteractiveDeferredLoadingClientConfig(clientcmd.NewDefaultClientConfigLoadingRules(), overrides)
	raw, err := loader.RawConfig()
	if err != nil {
		t.Fatalf("load kubeconfig: %v", err)
	}
	name := overrides.CurrentContext
	if name == "" {
		name = raw.CurrentContext
	}
	if !strings.HasPrefix(name, "kind-") {
		t.Fatalf("kubeconfig context %q is not a kind cluster (kind-*); refusing to run. Set KUBE_CONTEXT to the kind context.", name)
	}
	config, err := loader.ClientConfig()
	if err != nil {
		t.Fatalf("client config for context %s: %v", name, err)
	}
	kube, err := kubernetes.NewForConfig(config)
	if err != nil {
		t.Fatalf("clientset for context %s: %v", name, err)
	}
	t.Logf("kubeconfig context %s", name)
	return cluster{config: config, agent: agentClient(t, config), kube: kube}
}

// agentClient is the production client the agent's executor uses, built on
// config as internal/k8stest builds it for envtest: the kubeconfig's
// credentials ride on the HTTP client, so the bearer token is left empty.
func agentClient(t *testing.T, config *rest.Config) *k8sclient.Client {
	t.Helper()
	httpClient, err := rest.HTTPClientFor(config)
	if err != nil {
		t.Fatalf("HTTP client for the kind API server: %v", err)
	}
	// The same per-request bound k8sclient.New gives a client in a pod.
	httpClient.Timeout = 15 * time.Second
	base, _, err := rest.DefaultServerUrlFor(config)
	if err != nil {
		t.Fatalf("kind API server URL: %v", err)
	}
	return k8sclient.NewWithBaseURL(strings.TrimSuffix(base.String(), "/"), "", httpClient)
}

// randomHex is n random bytes, hex-encoded.
func randomHex(t *testing.T, n int) string {
	t.Helper()
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		t.Fatalf("random bytes: %v", err)
	}
	return hex.EncodeToString(b)
}

// cleanupContext is a fresh context for a cleanup: the test's own context is
// already cancelled when cleanups run.
func cleanupContext(d time.Duration) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), d)
}

// createNamespace creates the check's namespace, SPARK_AUTH_NAMESPACE or a
// generated name. before runs in the cleanup ahead of the namespace delete,
// whether or not the test passed, so the executor removes what it created
// itself before the namespace takes the rest.
func createNamespace(t *testing.T, c cluster, before func(ctx context.Context) error) string {
	t.Helper()
	name := os.Getenv("SPARK_AUTH_NAMESPACE")
	if name == "" {
		name = "spark-auth-check-" + randomHex(t, 4)
	}
	ns := &corev1.Namespace{ObjectMeta: metav1.ObjectMeta{
		Name:   name,
		Labels: map[string]string{checkLabelKey: checkLabelValue},
	}}
	if _, err := c.kube.CoreV1().Namespaces().Create(t.Context(), ns, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create namespace %s: %v", name, err)
	}
	t.Cleanup(func() {
		ctx, cancel := cleanupContext(2 * time.Minute)
		defer cancel()
		if err := before(ctx); err != nil {
			t.Errorf("before deleting namespace %s: %v", name, err)
		}
		if err := c.kube.CoreV1().Namespaces().Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
			t.Errorf("delete namespace %s: %v", name, err)
		}
	})
	t.Logf("namespace %s", name)
	return name
}

// Fixture names in the check's namespace. The Secrets hold random values:
// the driver's env references them, but nothing in the check reaches the
// catalog or the object store.
const (
	driverServiceAccount   = "spark"
	executorServiceAccount = "spark-executor"
	s3SecretName           = "spark-auth-check-s3"      //nolint:gosec // a Secret's name, not a credential
	catalogSecretName      = "spark-auth-check-catalog" //nolint:gosec // a Secret's name, not a credential
	driverRoleName         = "spark-auth-check-driver"
)

// createFixtures creates what the driver needs to start: its ServiceAccount,
// read access to pods, and the Secrets its secretKeyRef env resolves from.
//
// Spark in client mode reads its own driver pod and watches and lists pods
// as it starts its scheduler, and fails to start when it cannot, so the
// driver may get, list and watch pods. It may not create them: every
// executor the driver asks for is refused, so the check never runs one.
// Executor pods would carry the executor ServiceAccount, which is
// therefore not created either.
func createFixtures(t *testing.T, c cluster, ns string) {
	t.Helper()
	ctx := t.Context()
	core := c.kube.CoreV1()
	sa := &corev1.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: driverServiceAccount}}
	if _, err := core.ServiceAccounts(ns).Create(ctx, sa, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create ServiceAccount %s: %v", driverServiceAccount, err)
	}
	role := &rbacv1.Role{
		ObjectMeta: metav1.ObjectMeta{Name: driverRoleName},
		Rules: []rbacv1.PolicyRule{{
			APIGroups: []string{""},
			Resources: []string{"pods"},
			Verbs:     []string{"get", "list", "watch"},
		}},
	}
	if _, err := c.kube.RbacV1().Roles(ns).Create(ctx, role, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create Role %s: %v", driverRoleName, err)
	}
	binding := &rbacv1.RoleBinding{
		ObjectMeta: metav1.ObjectMeta{Name: driverRoleName},
		RoleRef:    rbacv1.RoleRef{APIGroup: rbacv1.GroupName, Kind: "Role", Name: driverRoleName},
		Subjects:   []rbacv1.Subject{{Kind: rbacv1.ServiceAccountKind, Name: driverServiceAccount, Namespace: ns}},
	}
	if _, err := c.kube.RbacV1().RoleBindings(ns).Create(ctx, binding, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create RoleBinding %s: %v", driverRoleName, err)
	}
	// The data keys are the executor's defaults for an S3CredentialsSecret
	// and a CatalogCredentialsSecret that name none.
	createSecret(t, c, ns, s3SecretName, "", map[string]string{
		"access-key": randomHex(t, 8),
		"secret-key": randomHex(t, 16),
	})
	createSecret(t, c, ns, catalogSecretName, "", map[string]string{
		"spark-credential": randomHex(t, 8) + ":" + randomHex(t, 16),
		"trino-credential": randomHex(t, 8) + ":" + randomHex(t, 16),
	})
}

func createSecret(t *testing.T, c cluster, ns, name string, typ corev1.SecretType, data map[string]string) {
	t.Helper()
	s := &corev1.Secret{ObjectMeta: metav1.ObjectMeta{Name: name}, Type: typ, StringData: data}
	if _, err := c.kube.CoreV1().Secrets(ns).Create(t.Context(), s, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create Secret %s: %v", name, err)
	}
}

// waitPodReady waits for a pod matching selector to be Ready and returns its
// name. On timeout it logs the pods' status, the namespace's events and the
// containers' last log lines, then fails the test.
func waitPodReady(t *testing.T, c cluster, ns, selector string, timeout time.Duration) string {
	t.Helper()
	var name string
	var lastErr error
	err := wait.PollUntilContextTimeout(t.Context(), 2*time.Second, timeout, true, func(ctx context.Context) (bool, error) {
		pods, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: selector})
		if err != nil {
			lastErr = err
			return false, nil
		}
		for i := range pods.Items {
			if p := &pods.Items[i]; p.DeletionTimestamp == nil && podReady(p) {
				name = p.Name
				return true, nil
			}
		}
		return false, nil
	})
	if err != nil {
		dumpPods(t, c, ns, selector)
		t.Fatalf("no Ready pod for %s in %s within %s: %v (last list error: %v)", selector, ns, timeout, err, lastErr)
	}
	return name
}

func podReady(p *corev1.Pod) bool {
	for _, cond := range p.Status.Conditions {
		if cond.Type == corev1.PodReady {
			return cond.Status == corev1.ConditionTrue
		}
	}
	return false
}

// waitPodsGone waits for every pod matching selector to be deleted, so the
// next driver does not start beside a terminating one. It only logs on
// timeout: the namespace delete takes what is left.
func waitPodsGone(ctx context.Context, t *testing.T, c cluster, ns, selector string) {
	t.Helper()
	err := wait.PollUntilContextTimeout(ctx, 2*time.Second, 90*time.Second, true, func(ctx context.Context) (bool, error) {
		pods, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: selector})
		return err == nil && len(pods.Items) == 0, nil
	})
	if err != nil {
		t.Logf("pods for %s still present after the stop: %v", selector, err)
	}
}

// logTailLines is how much of each container's log a failure shows.
const logTailLines = 40

// dumpPods logs what a person needs to see why pods matching selector are
// not Ready: each pod's container states, the namespace's recent events,
// and the last lines every container logged, the previous run's too for a
// container that restarted.
func dumpPods(t *testing.T, c cluster, ns, selector string) {
	t.Helper()
	ctx, cancel := cleanupContext(30 * time.Second)
	defer cancel()
	pods, err := c.kube.CoreV1().Pods(ns).List(ctx, metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		t.Logf("list pods %s: %v", selector, err)
		return
	}
	if len(pods.Items) == 0 {
		t.Logf("no pods match %s", selector)
	}
	for i := range pods.Items {
		p := &pods.Items[i]
		t.Logf("pod %s: phase %s, reason %q, message %q", p.Name, p.Status.Phase, p.Status.Reason, p.Status.Message)
		statuses := append(append([]corev1.ContainerStatus{}, p.Status.InitContainerStatuses...), p.Status.ContainerStatuses...)
		for _, s := range statuses {
			t.Logf("  container %s: ready %t, restarts %d, %s", s.Name, s.Ready, s.RestartCount, describeState(s.State))
			logContainer(ctx, t, c, ns, p.Name, s.Name, false)
			if s.RestartCount > 0 {
				logContainer(ctx, t, c, ns, p.Name, s.Name, true)
			}
		}
	}
	dumpEvents(ctx, t, c, ns)
}

func describeState(s corev1.ContainerState) string {
	switch {
	case s.Waiting != nil:
		return fmt.Sprintf("waiting: %s %s", s.Waiting.Reason, s.Waiting.Message)
	case s.Terminated != nil:
		return fmt.Sprintf("terminated: %s, exit code %d %s", s.Terminated.Reason, s.Terminated.ExitCode, s.Terminated.Message)
	case s.Running != nil:
		return "running since " + s.Running.StartedAt.UTC().Format(time.RFC3339)
	default:
		return "no state"
	}
}

func logContainer(ctx context.Context, t *testing.T, c cluster, ns, pod, container string, previous bool) {
	t.Helper()
	tail := int64(logTailLines)
	opts := &corev1.PodLogOptions{Container: container, TailLines: &tail, Previous: previous}
	out, err := c.kube.CoreV1().Pods(ns).GetLogs(pod, opts).DoRaw(ctx)
	which := "log"
	if previous {
		which = "previous log"
	}
	if err != nil {
		t.Logf("  %s %s/%s: %v", which, pod, container, err)
		return
	}
	t.Logf("  %s %s/%s (last %d lines):\n%s", which, pod, container, logTailLines, out)
}

// eventTailCount is how many of the namespace's latest events a failure
// shows. The namespace is the check's own, so all of them are about it.
const eventTailCount = 40

func dumpEvents(ctx context.Context, t *testing.T, c cluster, ns string) {
	t.Helper()
	events, err := c.kube.CoreV1().Events(ns).List(ctx, metav1.ListOptions{})
	if err != nil {
		t.Logf("list events: %v", err)
		return
	}
	items := events.Items
	sort.Slice(items, func(i, j int) bool { return eventTime(items[i]).Before(eventTime(items[j])) })
	if len(items) > eventTailCount {
		items = items[len(items)-eventTailCount:]
	}
	t.Logf("events in %s (last %d):", ns, len(items))
	for _, e := range items {
		t.Logf("  %s %s %s/%s: %s", eventTime(e).UTC().Format(time.RFC3339), e.Type, e.InvolvedObject.Kind, e.InvolvedObject.Name, e.Reason+": "+e.Message)
	}
}

func eventTime(e corev1.Event) time.Time {
	switch {
	case !e.LastTimestamp.IsZero():
		return e.LastTimestamp.Time
	case !e.EventTime.IsZero():
		return e.EventTime.Time
	default:
		return e.CreationTimestamp.Time
	}
}

// forwarder is a port-forward from a random local port to one port of a pod,
// restarted on the next use if the API server or kubelet closed it.
type forwarder struct {
	c         cluster
	ns, pod   string
	podPort   int
	stop      chan struct{}
	done      chan error
	localAddr string
}

func newForwarder(t *testing.T, c cluster, ns, pod string, podPort int) *forwarder {
	t.Helper()
	f := &forwarder{c: c, ns: ns, pod: pod, podPort: podPort}
	t.Cleanup(f.close)
	return f
}

// addr is the local address forwarding to the pod, starting the forward
// first if none is running.
func (f *forwarder) addr() (string, error) {
	if f.done != nil {
		select {
		case <-f.done:
			f.done = nil
		default:
			return f.localAddr, nil
		}
	}
	return f.localAddr, f.start()
}

func (f *forwarder) start() error {
	transport, upgrader, err := spdy.RoundTripperFor(f.c.config)
	if err != nil {
		return fmt.Errorf("port-forward transport: %w", err)
	}
	url := f.c.kube.CoreV1().RESTClient().Post().
		Resource("pods").Namespace(f.ns).Name(f.pod).SubResource("portforward").URL()
	dialer := spdy.NewDialer(upgrader, &http.Client{Transport: transport}, http.MethodPost, url)
	stop, ready, done := make(chan struct{}), make(chan struct{}), make(chan error, 1)
	pf, err := portforward.NewOnAddresses(dialer, []string{"127.0.0.1"}, []string{fmt.Sprintf("0:%d", f.podPort)}, stop, ready, io.Discard, io.Discard)
	if err != nil {
		return fmt.Errorf("port-forward to %s: %w", f.pod, err)
	}
	go func() { done <- pf.ForwardPorts() }()
	select {
	case <-ready:
	case err := <-done:
		return fmt.Errorf("port-forward to %s:%d ended before it was ready: %w", f.pod, f.podPort, err)
	case <-time.After(30 * time.Second):
		close(stop)
		return fmt.Errorf("port-forward to %s:%d not ready within 30s", f.pod, f.podPort)
	}
	ports, err := pf.GetPorts()
	if err != nil || len(ports) == 0 {
		close(stop)
		return errors.Join(fmt.Errorf("port-forward to %s:%d has no local port", f.pod, f.podPort), err)
	}
	f.stop, f.done = stop, done
	f.localAddr = fmt.Sprintf("127.0.0.1:%d", ports[0].Local)
	return nil
}

// close stops the running forward, if any, and waits briefly for it to end.
func (f *forwarder) close() {
	if f.done == nil {
		return
	}
	close(f.stop)
	select {
	case <-f.done:
	case <-time.After(5 * time.Second):
	}
	f.done = nil
}
