package kind

import (
	"bytes"
	"context"
	"fmt"
	"strings"
	"testing"

	corev1 "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/scheme"
	"k8s.io/client-go/tools/remotecommand"
)

// envoyHotRestartSocket names the abstract unix sockets Envoy's hot restart
// binds. Abstract sockets belong to the network namespace, which every
// container in a pod shares, and have no permission check, so through them
// code on the driver could tell the auth-proxy to terminate, or ask for its
// listen socket, and take over the port callers' tokens arrive on.
const envoyHotRestartSocket = "@envoy_domain_socket"

// checkNoHotRestartSockets is the check that code on the driver finds no
// Envoy hot-restart socket: it reads /proc/net/unix from the Spark
// container, the view the users' code running there has. The listing's
// header line is the control, proving the read worked.
func (h *harness) checkNoHotRestartSockets(t *testing.T, pod string) {
	container := sparkContainer(t, h.c, h.ns, pod)
	out, err := execIn(t.Context(), h.c, h.ns, pod, container, "cat", "/proc/net/unix")
	if err != nil {
		t.Fatalf("read /proc/net/unix in %s/%s: %v", pod, container, err)
	}
	if !strings.HasPrefix(out, "Num") {
		t.Fatalf("/proc/net/unix in %s/%s is not a socket listing: %q", pod, container, out)
	}
	var found []string
	for line := range strings.SplitSeq(out, "\n") {
		if fields := strings.Fields(line); len(fields) > 0 && strings.HasPrefix(fields[len(fields)-1], envoyHotRestartSocket) {
			found = append(found, strings.TrimRight(fields[len(fields)-1], "@"))
		}
	}
	if len(found) > 0 {
		t.Fatalf("the driver's Spark container sees the auth-proxy's hot-restart sockets %v: its code can stop the auth-proxy or take its listen socket", found)
	}
	t.Logf("no %s* socket is visible from %s/%s", envoyHotRestartSocket, pod, container)
}

// sparkContainer is the driver pod's container that is not the auth-proxy.
func sparkContainer(t *testing.T, c cluster, ns, pod string) string {
	t.Helper()
	p, err := c.kube.CoreV1().Pods(ns).Get(t.Context(), pod, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get pod %s: %v", pod, err)
	}
	for _, ct := range p.Spec.Containers {
		if ct.Name != authProxyContainer {
			return ct.Name
		}
	}
	t.Fatalf("pod %s has no container besides %s", pod, authProxyContainer)
	return ""
}

// execIn runs command in a container and returns its stdout.
func execIn(ctx context.Context, c cluster, ns, pod, container string, command ...string) (string, error) {
	req := c.kube.CoreV1().RESTClient().Post().
		Resource("pods").Namespace(ns).Name(pod).SubResource("exec").
		VersionedParams(&corev1.PodExecOptions{
			Container: container,
			Command:   command,
			Stdout:    true,
			Stderr:    true,
		}, scheme.ParameterCodec)
	ex, err := remotecommand.NewSPDYExecutor(c.config, "POST", req.URL())
	if err != nil {
		return "", fmt.Errorf("exec transport: %w", err)
	}
	var stdout, stderr bytes.Buffer
	if err := ex.StreamWithContext(ctx, remotecommand.StreamOptions{Stdout: &stdout, Stderr: &stderr}); err != nil {
		return "", fmt.Errorf("%w (stderr %q)", err, stderr.String())
	}
	return stdout.String(), nil
}
