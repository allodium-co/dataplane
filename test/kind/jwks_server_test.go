package kind

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"strconv"
	"testing"
	"time"

	corev1 "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/util/intstr"
)

// The JWKS endpoint the remote-jwks case points the executor at: a Service
// and a pod named jwks in the check's namespace, serving HTTPS on jwksPort
// with a certificate from a CA only the check knows. The CA certificate is
// in jwksCASecretName under jwksCAKey, the Secret the executor's CA-merge
// init container reads.
const (
	jwksName         = "jwks"
	jwksPort         = 8443
	jwksPath         = "/jwks.json"
	jwksAppLabel     = "spark-auth-check-jwks"
	jwksCASecretName = "jwks-ca"
	jwksCAKey        = "ca.crt"
	jwksTLSSecret    = "jwks-tls" //nolint:gosec // a Secret's name, not a credential
	jwksDocConfigMap = "jwks-document"
	jwksDocDir       = "/srv/jwks"
	jwksTLSDir       = "/srv/tls"
)

// jwksServerScript serves the mounted JWKS document at jwksPath over TLS on
// jwksPort. The handshake runs in each request's own thread rather than in
// accept, so a client that connects and stays silent stalls nobody, and the
// kubelet's TCP probe, which hangs up before any handshake, logs nothing.
var jwksServerScript = `
import http.server, ssl, sys

class Server(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        if isinstance(sys.exc_info()[1], (ssl.SSLError, ConnectionError)):
            return
        super().handle_error(request, client_address)

class Handler(http.server.BaseHTTPRequestHandler):
    def setup(self):
        self.request.do_handshake()
        super().setup()

    def do_GET(self):
        if self.path != "` + jwksPath + `":
            self.send_error(404)
            return
        with open("` + jwksDocDir + `/jwks.json", "rb") as f:
            body = f.read()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain("` + jwksTLSDir + `/tls.crt", "` + jwksTLSDir + `/tls.key")
server = Server(("0.0.0.0", ` + strconv.Itoa(jwksPort) + `), Handler)
server.socket = ctx.wrap_socket(server.socket, server_side=True, do_handshake_on_connect=False)
server.serve_forever()
`

// jwksURI is the endpoint's in-cluster URL, by the Service's fully
// qualified name, which the leaf certificate names.
func jwksURI(ns string) string {
	return "https://" + jwksName + "." + ns + ".svc.cluster.local:" + strconv.Itoa(jwksPort) + jwksPath
}

// testPKI is a CA and a leaf it issued, PEM-encoded.
type testPKI struct {
	caCert, leafCert, leafKey []byte
}

// newTestPKI makes a CA and a serving certificate for the JWKS Service,
// valid for the Service's fully qualified and namespace-qualified names.
func newTestPKI(t *testing.T, ns string) testPKI {
	t.Helper()
	caKey := newECKey(t)
	now := time.Now()
	caTmpl := &x509.Certificate{
		SerialNumber:          serial(t),
		Subject:               pkix.Name{CommonName: "spark-auth-check CA"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create CA certificate: %v", err)
	}
	ca, err := x509.ParseCertificate(caDER)
	if err != nil {
		t.Fatalf("parse CA certificate: %v", err)
	}
	host := jwksName + "." + ns + ".svc.cluster.local"
	leafKey := newECKey(t)
	leafTmpl := &x509.Certificate{
		SerialNumber: serial(t),
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host, jwksName + "." + ns + ".svc"},
		NotBefore:    now.Add(-time.Hour),
		NotAfter:     now.Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, ca, &leafKey.PublicKey, caKey)
	if err != nil {
		t.Fatalf("create JWKS serving certificate: %v", err)
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(leafKey)
	if err != nil {
		t.Fatalf("marshal JWKS serving key: %v", err)
	}
	return testPKI{
		caCert:   pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}),
		leafCert: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER}),
		leafKey:  pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER}),
	}
}

func newECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate EC key: %v", err)
	}
	return k
}

func serial(t *testing.T) *big.Int {
	t.Helper()
	n, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	if err != nil {
		t.Fatalf("certificate serial: %v", err)
	}
	return n
}

// startJWKSServer creates the JWKS endpoint serving jwks and the CA Secret
// the executor is pointed at, and waits for the endpoint to be Ready. It runs
// the Spark image, which has python3 and is already on the node, as that
// image's own non-root user.
func startJWKSServer(t *testing.T, c cluster, ns string, img images, jwks string) {
	t.Helper()
	ctx := t.Context()
	pki := newTestPKI(t, ns)
	createSecret(t, c, ns, jwksCASecretName, "", map[string]string{jwksCAKey: string(pki.caCert)})
	createSecret(t, c, ns, jwksTLSSecret, corev1.SecretTypeTLS, map[string]string{
		corev1.TLSCertKey:       string(pki.leafCert),
		corev1.TLSPrivateKeyKey: string(pki.leafKey),
	})
	cm := &corev1.ConfigMap{
		ObjectMeta: metav1.ObjectMeta{Name: jwksDocConfigMap},
		Data:       map[string]string{"jwks.json": jwks},
	}
	if _, err := c.kube.CoreV1().ConfigMaps(ns).Create(ctx, cm, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create ConfigMap %s: %v", jwksDocConfigMap, err)
	}
	labels := map[string]string{"app": jwksAppLabel}
	if _, err := c.kube.CoreV1().Pods(ns).Create(ctx, jwksPod(img, labels), metav1.CreateOptions{}); err != nil {
		t.Fatalf("create pod %s: %v", jwksName, err)
	}
	svc := &corev1.Service{
		ObjectMeta: metav1.ObjectMeta{Name: jwksName},
		Spec: corev1.ServiceSpec{
			Selector: labels,
			Ports: []corev1.ServicePort{{
				Name: "https", Port: jwksPort, TargetPort: intstr.FromString("https"), Protocol: corev1.ProtocolTCP,
			}},
		},
	}
	if _, err := c.kube.CoreV1().Services(ns).Create(ctx, svc, metav1.CreateOptions{}); err != nil {
		t.Fatalf("create Service %s: %v", jwksName, err)
	}
	waitPodReady(t, c, ns, "app="+jwksAppLabel, 2*time.Minute)
}

func jwksPod(img images, labels map[string]string) *corev1.Pod {
	noToken, noEscalation, readOnly := false, false, true
	return &corev1.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: jwksName, Labels: labels},
		Spec: corev1.PodSpec{
			AutomountServiceAccountToken: &noToken,
			Containers: []corev1.Container{{
				Name:            jwksName,
				Image:           img.spark,
				ImagePullPolicy: corev1.PullPolicy(img.sparkPullPolicy),
				Command:         []string{"python3", "-u", "-c", jwksServerScript},
				Ports:           []corev1.ContainerPort{{Name: "https", ContainerPort: jwksPort, Protocol: corev1.ProtocolTCP}},
				ReadinessProbe: &corev1.Probe{
					ProbeHandler:  corev1.ProbeHandler{TCPSocket: &corev1.TCPSocketAction{Port: intstr.FromString("https")}},
					PeriodSeconds: 2,
				},
				Resources: corev1.ResourceRequirements{
					Requests: corev1.ResourceList{
						corev1.ResourceCPU:    resource.MustParse("10m"),
						corev1.ResourceMemory: resource.MustParse("32Mi"),
					},
					Limits: corev1.ResourceList{corev1.ResourceMemory: resource.MustParse("128Mi")},
				},
				SecurityContext: &corev1.SecurityContext{
					AllowPrivilegeEscalation: &noEscalation,
					ReadOnlyRootFilesystem:   &readOnly,
					Capabilities:             &corev1.Capabilities{Drop: []corev1.Capability{"ALL"}},
				},
				VolumeMounts: []corev1.VolumeMount{
					{Name: "document", MountPath: jwksDocDir, ReadOnly: true},
					{Name: "tls", MountPath: jwksTLSDir, ReadOnly: true},
				},
			}},
			Volumes: []corev1.Volume{
				{Name: "document", VolumeSource: corev1.VolumeSource{ConfigMap: &corev1.ConfigMapVolumeSource{
					LocalObjectReference: corev1.LocalObjectReference{Name: jwksDocConfigMap},
				}}},
				{Name: "tls", VolumeSource: corev1.VolumeSource{Secret: &corev1.SecretVolumeSource{SecretName: jwksTLSSecret}}},
			},
		},
	}
}
