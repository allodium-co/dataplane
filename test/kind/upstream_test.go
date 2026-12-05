package kind

import (
	"encoding/json"
	"strconv"
	"strings"
	"testing"
	"time"

	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// Spark Connect does not reveal the headers it receives, so whether a
// caller's token reaches the driver is checked against a stand-in: a pod
// running the driver's auth-proxy container exactly as the executor rendered
// it, with its bootstrap, its mounts and, for a live JWKS fetch, the init
// container that builds its trust file, and in place of Spark Connect a
// recorder on the upstream port that answers every request with what it saw.
const (
	authProxyContainer = "auth-proxy"
	recorderContainer  = "recorder"
	recorderAppLabel   = "spark-auth-check-recorder"
	recorderForLabel   = "recorder-for"
	recorderVolume     = "recorder-conf"
	recorderConfigDir  = "/etc/recorder"
	recorderConfigKey  = "recorder.yaml"
	// recorderSaw opens the grpc-message every recorder answer carries; the
	// value the upstream received for authorization follows, up to "]".
	recorderSaw = "upstream saw authorization=["
)

// recorderConfig is an Envoy bootstrap listening on 127.0.0.1:port over
// HTTP/2 that answers every request itself, as a gRPC trailers-only
// Unimplemented whose message holds the request's authorization header. It
// has no admin interface, and runs with its own --base-id, since the pod's
// containers share one IPC namespace with the auth-proxy's Envoy.
func recorderConfig(port int) string {
	return `static_resources:
  listeners:
  - name: recorder
    address: {socket_address: {address: 127.0.0.1, port_value: ` + strconv.Itoa(port) + `}}
    filter_chains:
    - filters:
      - name: envoy.filters.network.http_connection_manager
        typed_config:
          "@type": type.googleapis.com/envoy.extensions.filters.network.http_connection_manager.v3.HttpConnectionManager
          stat_prefix: recorder
          codec_type: HTTP2
          route_config:
            virtual_hosts:
            - name: all
              domains: ["*"]
              routes:
              - match: {prefix: "/"}
                direct_response: {status: 200}
                response_headers_to_add:
                - header: {key: content-type, value: application/grpc}
                - header: {key: grpc-status, value: "12"}
                - header: {key: grpc-message, value: "` + recorderSaw + `%REQ(authorization)%]"}
          http_filters:
          - name: envoy.filters.http.router
            typed_config: {"@type": type.googleapis.com/envoy.extensions.filters.http.router.v3.Router}
`
}

// checkTokenNotForwarded is the check that code on a shared driver cannot
// read the tokens of the cluster's other users: a request carrying a valid
// tenant token must reach the upstream without it. The recorder answering
// at all is the control, proving the request got through the auth-proxy;
// a request with no token must still be refused by the auth-proxy, proving
// the copy authenticates as the driver's does.
func (h *harness) checkTokenNotForwarded(t *testing.T, clusterID string) {
	driver := driverPodSpec(t, h.c, h.ns, clusterID)
	proxy := findContainer(t, driver, authProxyContainer)
	upstream := upstreamPort(t, h.c, h.ns, driver, proxy)
	t.Logf("auth-proxy upstream is 127.0.0.1:%d", upstream)

	selector := recorderForLabel + "=" + clusterID
	pod := startRecorder(t, h.c, h.ns, clusterID, driver, proxy, upstream)
	waitPodReady(t, h.c, h.ns, selector, driverReadyTimeout)
	fw := newForwarder(t, h.c, h.ns, pod, sparkConnectPort)

	ctx := t.Context()
	valid := h.tenant.sign(t, validClaims)
	last, err := awaitAnswer(ctx, fw, valid, recorded)
	if err != nil {
		dumpPods(t, h.c, h.ns, selector)
		t.Fatalf("a valid tenant token never reached the recorder behind the auth-proxy copy: %v; last answer %s: %q", err, last.Code(), last.Message())
	}
	saw := recordedAuthorization(last)
	if saw != "" && saw != "-" {
		t.Errorf("the upstream behind the auth-proxy received authorization=[%s]: every caller's token reaches the driver, where code on a shared cluster can read it", shorten(saw))
	} else {
		t.Logf("valid token: %s %q (reached the upstream without its token)", last.Code(), last.Message())
	}

	if st := probe(ctx, fw, ""); st.Code() != codes.Unauthenticated {
		t.Errorf("no token through the auth-proxy copy: got %s %q, want Unauthenticated from the auth-proxy", st.Code(), st.Message())
	}
}

// recorded reports whether st is the recorder's answer, which only a request
// the auth-proxy let through can get.
func recorded(st *status.Status) bool {
	m := st.Message()
	return st.Code() == codes.Unimplemented && strings.HasPrefix(m, recorderSaw) && strings.HasSuffix(m, "]")
}

// recordedAuthorization is the authorization value the recorder saw. Envoy
// renders an absent header as empty or as "-", depending on the formatter.
func recordedAuthorization(st *status.Status) string {
	return strings.TrimSuffix(strings.TrimPrefix(st.Message(), recorderSaw), "]")
}

// shorten keeps a leaked token recognisable in the failure without logging
// all of it.
func shorten(s string) string {
	const keep = 24
	if len(s) <= keep {
		return s
	}
	return s[:keep] + "..."
}

// driverPodSpec is the pod template of the driver Deployment the executor
// created for clusterID.
func driverPodSpec(t *testing.T, c cluster, ns, clusterID string) *corev1.PodSpec {
	t.Helper()
	selector := "app=spark-cluster,cluster-id=" + clusterID
	list, err := c.kube.AppsV1().Deployments(ns).List(t.Context(), metav1.ListOptions{LabelSelector: selector})
	if err != nil {
		t.Fatalf("list driver Deployments %s: %v", selector, err)
	}
	if len(list.Items) != 1 {
		t.Fatalf("want one driver Deployment for %s, found %d", selector, len(list.Items))
	}
	return &list.Items[0].Spec.Template.Spec
}

func findContainer(t *testing.T, spec *corev1.PodSpec, name string) corev1.Container {
	t.Helper()
	for _, c := range spec.Containers {
		if c.Name == name {
			return c
		}
	}
	t.Fatalf("driver pod has no %s container", name)
	return corev1.Container{}
}

// upstreamPort is the loopback port the auth-proxy forwards to, read from
// the bootstrap it runs: the ConfigMap item mounted where its -c names.
func upstreamPort(t *testing.T, c cluster, ns string, driver *corev1.PodSpec, proxy corev1.Container) int {
	t.Helper()
	cmName, key := bootstrapSource(t, driver, proxy)
	cm, err := c.kube.CoreV1().ConfigMaps(ns).Get(t.Context(), cmName, metav1.GetOptions{})
	if err != nil {
		t.Fatalf("get the auth-proxy's ConfigMap %s: %v", cmName, err)
	}
	var boot envoyClusters
	if err := json.Unmarshal([]byte(cm.Data[key]), &boot); err != nil {
		t.Fatalf("the auth-proxy's bootstrap %s/%s is not JSON: %v", cmName, key, err)
	}
	ports := boot.loopbackPorts()
	if len(ports) != 1 {
		t.Fatalf("want one loopback upstream in the auth-proxy's bootstrap, found ports %v", ports)
	}
	return ports[0]
}

// bootstrapSource is the ConfigMap and key the auth-proxy's -c path is
// mounted from.
func bootstrapSource(t *testing.T, driver *corev1.PodSpec, proxy corev1.Container) (string, string) {
	t.Helper()
	path := configPath(proxy.Args)
	for _, m := range proxy.VolumeMounts {
		if m.MountPath != path {
			continue
		}
		if src := configMapItem(driver.Volumes, m); src.name != "" {
			return src.name, src.key
		}
	}
	t.Fatalf("no ConfigMap item is mounted at the auth-proxy's config path %q", path)
	return "", ""
}

// configPath is the value of -c in args.
func configPath(args []string) string {
	for i := 0; i+1 < len(args); i++ {
		if args[i] == "-c" {
			return args[i+1]
		}
	}
	return ""
}

type configMapKey struct{ name, key string }

// configMapItem is the ConfigMap and key behind mount, a subPath of a
// ConfigMap volume, or zero when it is not one.
func configMapItem(volumes []corev1.Volume, mount corev1.VolumeMount) configMapKey {
	for _, v := range volumes {
		if v.Name != mount.Name || v.ConfigMap == nil {
			continue
		}
		for _, item := range v.ConfigMap.Items {
			if item.Path == mount.SubPath {
				return configMapKey{name: v.ConfigMap.Name, key: item.Key}
			}
		}
	}
	return configMapKey{}
}

// envoyClusters is the part of an Envoy bootstrap that names its upstreams.
type envoyClusters struct {
	StaticResources struct {
		Clusters []struct {
			LoadAssignment struct {
				Endpoints []struct {
					LBEndpoints []struct {
						Endpoint struct {
							Address struct {
								SocketAddress struct {
									Address   string `json:"address"`
									PortValue int    `json:"port_value"`
								} `json:"socket_address"`
							} `json:"address"`
						} `json:"endpoint"`
					} `json:"lb_endpoints"`
				} `json:"endpoints"`
			} `json:"load_assignment"`
		} `json:"clusters"`
	} `json:"static_resources"`
}

// loopbackPorts are the ports of every upstream endpoint on 127.0.0.1.
func (b envoyClusters) loopbackPorts() []int {
	var ports []int
	for _, cl := range b.StaticResources.Clusters {
		for _, ep := range cl.LoadAssignment.Endpoints {
			for _, lb := range ep.LBEndpoints {
				if sa := lb.Endpoint.Address.SocketAddress; sa.Address == "127.0.0.1" {
					ports = append(ports, sa.PortValue)
				}
			}
		}
	}
	return ports
}

// startRecorder creates the recorder's ConfigMap and pod, both deleted when
// the case ends, and returns the pod's name.
func startRecorder(t *testing.T, c cluster, ns, clusterID string, driver *corev1.PodSpec, proxy corev1.Container, upstream int) string {
	t.Helper()
	ctx := t.Context()
	name := "recorder-" + clusterID[:8]
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: name},
		Data:       map[string]string{recorderConfigKey: recorderConfig(upstream)},
	}
	if _, err := c.kube.CoreV1().ConfigMaps(ns).Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create ConfigMap %s: %v", name, err)
	}
	t.Cleanup(func() {
		ctx, cancel := cleanupContext(2 * time.Minute)
		defer cancel()
		if err := c.kube.CoreV1().Pods(ns).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
			t.Logf("delete pod %s: %v", name, err)
		}
		if err := c.kube.CoreV1().ConfigMaps(ns).Delete(ctx, name, metav1.DeleteOptions{}); err != nil {
			t.Logf("delete ConfigMap %s: %v", name, err)
		}
		waitPodsGone(ctx, t, c, ns, recorderForLabel+"="+clusterID)
	})
	pod := recorderPod(name, clusterID, driver, proxy)
	if _, err := c.kube.CoreV1().Pods(ns).Create(ctx, pod, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create pod %s: %v", name, err)
	}
	return name
}

// recorderPod is the driver's auth-proxy container, verbatim, with the
// volumes it mounts and the init containers that fill them, beside the
// recorder. It takes the driver's pod security context and pull secrets, and
// none of its labels, so the executor never mistakes it for a driver.
func recorderPod(name, clusterID string, driver *corev1.PodSpec, proxy corev1.Container) *corev1.Pod {
	inits, volumes := authProxyDependencies(driver, proxy)
	volumes = append(volumes, corev1.Volume{
		Name: recorderVolume,
		VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
			LocalObjectReference: corev1.LocalObjectReference{Name: name},
		}},
	})
	noToken := false
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{
			Name:   name,
			Labels: map[string]string{"app": recorderAppLabel, recorderForLabel: clusterID},
		},
		Spec: corev1.PodSpec{
			AutomountServiceAccountToken: &noToken,
			SecurityContext:              driver.SecurityContext,
			ImagePullSecrets:             driver.ImagePullSecrets,
			InitContainers:               inits,
			Containers:                   []corev1.Container{proxy, recorder(proxy)},
			Volumes:                      volumes,
		},
	}
}

// recorder runs the auth-proxy's own image, which is already on the node,
// on an unprivileged port with no privilege to escalate to.
func recorder(proxy corev1.Container) corev1.Container {
	noEscalation := false
	return corev1.Container{
		Name:            recorderContainer,
		Image:           proxy.Image,
		ImagePullPolicy: proxy.ImagePullPolicy,
		Command:         []string{"envoy"},
		Args:            []string{"-c", recorderConfigDir + "/" + recorderConfigKey, "--base-id", "1"},
		Resources: corev1.ResourceRequirements{
			Requests: corev1.ResourceList{
				corev1.ResourceCPU:    resource.MustParse("10m"),
				corev1.ResourceMemory: resource.MustParse("32Mi"),
			},
			Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")},
		},
		SecurityContext: &corev1.SecurityContext{
			AllowPrivilegeEscalation: &noEscalation,
			Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
		},
		VolumeMounts: []corev1.VolumeMount{{Name: recorderVolume, MountPath: recorderConfigDir, ReadOnly: true}},
	}
}

// authProxyDependencies are the driver's init containers that write to a
// volume the auth-proxy mounts (the CA merge, for a live JWKS fetch), and
// every driver volume either mounts, in the driver's order.
func authProxyDependencies(driver *corev1.PodSpec, proxy corev1.Container) ([]corev1.Container, []corev1.Volume) {
	proxyVolumes := mountedVolumes(proxy.VolumeMounts)
	need := mountedVolumes(proxy.VolumeMounts)
	var inits []corev1.Container
	for _, ic := range driver.InitContainers {
		if sharesVolume(ic.VolumeMounts, proxyVolumes) {
			inits = append(inits, ic)
			for v := range mountedVolumes(ic.VolumeMounts) {
				need[v] = true
			}
		}
	}
	var volumes []corev1.Volume
	for _, v := range driver.Volumes {
		if need[v.Name] {
			volumes = append(volumes, v)
		}
	}
	return inits, volumes
}

func mountedVolumes(mounts []corev1.VolumeMount) map[string]bool {
	names := make(map[string]bool, len(mounts))
	for _, m := range mounts {
		names[m.Name] = true
	}
	return names
}

func sharesVolume(mounts []corev1.VolumeMount, volumes map[string]bool) bool {
	for _, m := range mounts {
		if volumes[m.Name] {
			return true
		}
	}
	return false
}
