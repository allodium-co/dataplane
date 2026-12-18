package symptom

import (
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/dataplane/internal/k8stest"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const (
	enforcedByDefault      = "Deny"
	sparkDriverAccount     = "allodium-spark-driver"
	sparkExecutorAccount   = "allodium-spark-executor"
	gatewayAccount         = "allodium-gateway"
	keyRotatorAccount      = "allodium-issuer-key-rotator"
	privilegedAccountRule  = "privileged platform ServiceAccount"
	missingAllowListAnswer = "parameterNotFoundAction"
)

var (
	customerSparkDigest = "sha256:" + strings.Repeat("c", 64)
	operatorExtraDigest = "sha256:" + strings.Repeat("e", 64)
)

type admissionBindingMode struct {
	ValidationActions       []string `json:"validationActions"`
	ParameterNotFoundAction string   `json:"parameterNotFoundAction"`
}

func moduleAdmissionBinding(t *testing.T, enforcement string) admissionBindingMode {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "files", "updater-admission-enforcement.json"))
	if err != nil {
		t.Fatal(err)
	}
	var modes map[string]admissionBindingMode
	if err := json.Unmarshal(raw, &modes); err != nil {
		t.Fatal(err)
	}
	mode, ok := modes[enforcement]
	if !ok {
		t.Fatalf("updater-admission-enforcement.json has no %q", enforcement)
	}
	return mode
}

func moduleImageDigestsPolicy(t *testing.T, name, computeNS string, sparkDigests []string) map[string]any {
	t.Helper()
	policy := renderModuleTemplate(t, "updater-image-digests-policy.yaml.tftpl", map[string]string{
		"compute_namespace":          computeNS,
		"spark_service_accounts_cel": celJSON(t, []string{sparkDriverAccount, sparkExecutorAccount}),
		"spark_allowed_digests_cel":  celJSON(t, append([]string{}, sparkDigests...)),
	})
	policy["metadata"] = map[string]any{"name": name}
	return policy
}

type podFenceInputs struct {
	sparkDigests     []string
	issuerRepository string
	issuerNamespace  func(computeNS string) string
}

func issuerBesideCompute(computeNS string) string { return computeNS + "-issuer" }

func issuerInCompute(computeNS string) string { return computeNS }

func modulePodFencePolicy(t *testing.T, name, computeNS string, in podFenceInputs) map[string]any {
	t.Helper()
	issuerNS := in.issuerNamespace(computeNS)
	policy := renderModuleTemplate(t, "updater-pod-fence-policy.yaml.tftpl", map[string]string{"policy_name": name})
	library := renderModuleTemplate(t, "pod-spec-fence-cel.yaml.tftpl", map[string]string{
		"issuer_namespace":        issuerNS,
		"signing_key_secrets_cel": celJSON(t, []string{"issuer-signing-keys", "issuer-signing-key"}),
		"privileged_sa_cel_map": celJSON(t, map[string]string{
			computeNS + "/" + gatewayAccount:     releaseverifier.AllowListKey(computeNS, "gateway"),
			computeNS + "/" + sparkDriverAccount: releaseverifier.AllowListKey(computeNS, "driver"),
			issuerNS + "/" + keyRotatorAccount:   releaseverifier.AllowListKey(issuerNS, "signing-key-rotate"),
		}),
		"allowed_token_audiences_cel":      celJSON(t, []string{"allodium-issuer-machine", "allodium-rule-bundle"}),
		"spark_driver_service_account_key": computeNS + "/" + sparkDriverAccount,
		"spark_allowed_digests_cel":        celJSON(t, append([]string{}, in.sparkDigests...)),
		"issuer_repository":                in.issuerRepository,
	})
	appendSpec(t, policy, library, "variables")
	appendSpec(t, policy, library, "validations")
	return policy
}

type platformAdmission struct {
	enforcedImageList
	paramNS string
}

func enforcePlatformAdmission(t *testing.T, sparkDigests []string) platformAdmission {
	t.Helper()
	return enforceModuleAdmission(t, podFenceInputs{
		sparkDigests:     sparkDigests,
		issuerRepository: issuerRepositoryFor(t, ""),
		issuerNamespace:  issuerBesideCompute,
	})
}

func enforceIssuerAdmission(t *testing.T, issuerRepository string) platformAdmission {
	t.Helper()
	return enforceModuleAdmission(t, podFenceInputs{issuerRepository: issuerRepository, issuerNamespace: issuerInCompute})
}

func enforceModuleAdmission(t *testing.T, in podFenceInputs) platformAdmission {
	t.Helper()
	paramNS := k8stest.Namespace(t)
	waitImageAllowListCRDReady(t, paramNS)
	a := platformAdmission{
		enforcedImageList: enforcedImageList{cluster: cluster{t: t, admin: k8stest.Client(t)}, ns: k8stest.Namespace(t)},
		paramNS:           paramNS,
	}
	for _, account := range []string{sparkDriverAccount, sparkExecutorAccount, gatewayAccount, keyRotatorAccount, "default"} {
		a.create(serviceAccountsOf(a.ns), map[string]any{"apiVersion": "v1", "kind": "ServiceAccount", "metadata": map[string]any{"name": account}})
	}
	mode := moduleAdmissionBinding(t, enforcedByDefault)
	for name, policy := range map[string]map[string]any{
		"allodium-updater-image-digests." + a.ns: moduleImageDigestsPolicy(t, "allodium-updater-image-digests."+a.ns, a.ns, in.sparkDigests),
		"allodium-updater-pod-fence." + a.ns:     modulePodFencePolicy(t, "allodium-updater-pod-fence."+a.ns, a.ns, in),
	} {
		binding := map[string]any{
			"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding",
			"metadata": map[string]any{"name": name},
			"spec": map[string]any{
				"policyName":        name,
				"validationActions": mode.ValidationActions,
				"paramRef": map[string]any{
					"name": releaseverifier.AllowListObjectName, "namespace": paramNS, "parameterNotFoundAction": mode.ParameterNotFoundAction,
				},
				"matchResources": map[string]any{"namespaceSelector": map[string]any{"matchLabels": map[string]string{"kubernetes.io/metadata.name": a.ns}}},
			},
		}
		for collection, object := range map[string]map[string]any{"validatingadmissionpolicies": policy, "validatingadmissionpolicybindings": binding} {
			a.create(admissionPath+collection, object)
			t.Cleanup(func() { a.removeLate(admissionPath + collection + "/" + name) })
		}
	}
	return a
}

func serviceAccountsOf(ns string) string {
	return "/api/v1/namespaces/" + ns + "/serviceaccounts"
}

func podUnder(name, account string, labels map[string]string, digest string) map[string]any {
	spec := map[string]any{"containers": []any{map[string]string{"name": "main", "image": "example.com/image@" + digest}}}
	if account != "" {
		spec["serviceAccountName"] = account
	}
	return map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "labels": labels},
		"spec":     spec,
	}
}

func (a platformAdmission) answer(pod map[string]any) (string, int) {
	a.t.Helper()
	return a.tryDryRunCreate(timeout(a.t, 15*time.Second), pod)
}

func (a platformAdmission) wantRefusedWithAny(what string, pod map[string]any, messages ...string) {
	a.t.Helper()
	answer, status := a.answer(pod)
	if status < http.StatusBadRequest || !slices.ContainsFunc(messages, func(m string) bool { return strings.Contains(answer, m) }) {
		a.t.Errorf("%s: HTTP %d, want it refused with one of %q: %s", what, status, messages, answer)
	}
}

func TestAPlatformPodIsRefusedWhileTheImageAllowListIsMissing(t *testing.T) {
	a := enforcePlatformAdmission(t, nil)
	pod := podUnder("web", "", map[string]string{"app.kubernetes.io/component": "web"}, listedDigest)

	eventually(t, "a pod refused while no image allow-list exists", func(ctx context.Context) bool {
		answer, status := a.tryDryRunCreate(ctx, pod)
		return status >= http.StatusBadRequest && strings.Contains(answer, missingAllowListAnswer)
	})
}

func TestCustomerSparkDigestsCountOnlyForTheSparkServiceAccounts(t *testing.T) {
	a := enforcePlatformAdmission(t, []string{customerSparkDigest})
	createEnvtestImageAllowList(t, a.paramNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{
		Verified: map[string][]string{releaseverifier.AllowListKey(a.ns, "gateway"): {listedDigest}},
		Extra:    []string{operatorExtraDigest},
	})
	eventually(t, "both policies reading the image allow-list", func(ctx context.Context) bool {
		image, imageStatus := a.tryDryRunCreate(ctx, podUnder("probe-image", "", map[string]string{"app.kubernetes.io/component": "web"}, delistedDigest))
		fence, fenceStatus := a.tryDryRunCreate(ctx, podUnder("probe-fence", gatewayAccount, map[string]string{"app.kubernetes.io/component": "web"}, operatorExtraDigest))
		return refusedByTheList(image, imageStatus) && fenceStatus >= http.StatusBadRequest && strings.Contains(fence, privilegedAccountRule)
	})

	driver := map[string]string{"spark-role": "driver"}
	answer, status := a.answer(podUnder("driver", sparkDriverAccount, driver, customerSparkDigest))
	a.wantAdmitted("a Spark driver running the customer's Spark image", answer, status)
	answer, status = a.answer(podUnder("executor", sparkExecutorAccount, map[string]string{"spark-role": "executor"}, customerSparkDigest))
	a.wantAdmitted("a Spark executor running the customer's Spark image", answer, status)

	a.wantRefusedWithAny("the customer's Spark image under the default ServiceAccount, labelled as a Spark driver",
		podUnder("labelled-driver", "default", driver, customerSparkDigest), notOnTheAllowList)
	a.wantRefusedWithAny("the customer's Spark image under the gateway's ServiceAccount",
		podUnder("gateway", gatewayAccount, map[string]string{"app.kubernetes.io/component": "gateway"}, customerSparkDigest),
		notOnTheAllowList, privilegedAccountRule)
	a.wantRefusedWithAny("an operator's extra digest under the Spark driver's ServiceAccount",
		podUnder("extra-driver", sparkDriverAccount, driver, operatorExtraDigest), privilegedAccountRule)
}

func issuerPod(name, account, component string, images ...string) map[string]any {
	var containers []any
	for i, image := range images {
		containers = append(containers, map[string]string{"name": "c" + strconv.Itoa(i), "image": image})
	}
	spec := map[string]any{"enableServiceLinks": false, "containers": containers[:1]}
	if len(containers) > 1 {
		spec["initContainers"] = containers[1:]
	}
	if account != "" {
		spec["serviceAccountName"] = account
	} else {
		spec["volumes"] = []any{map[string]any{"name": "key", "secret": map[string]string{"secretName": signingKeySecret}}}
	}
	return map[string]any{
		"apiVersion": "v1", "kind": "Pod",
		"metadata": map[string]any{"name": name, "labels": map[string]string{"app.kubernetes.io/component": component}},
		"spec":     spec,
	}
}

func TestAListedIssuerDigestFromAnotherRepositoryIsRefusedTheIssuersPod(t *testing.T) {
	published := issuerRepositoryFor(t, "")
	mirror := issuerRepositoryFor(t, "mirror.example.com:5000/allodium")
	for _, tc := range []struct {
		name       string
		repository string
		elsewhere  []string
	}{
		{"the published registry", published, []string{"evil.example.com/" + issuerImageName, published + "-evil", published + "/evil", mirror}},
		{"a mirror", mirror, []string{published, mirror + "-evil"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a := enforceIssuerAdmission(t, tc.repository)
			createEnvtestImageAllowList(t, a.paramNS, releaseverifier.AllowListObjectName, releaseverifier.ImageAllowListSpec{
				Verified: map[string][]string{
					releaseverifier.AllowListKey(a.ns, "issuer"):             {listedDigest},
					releaseverifier.AllowListKey(a.ns, "signing-key-rotate"): {listedDigest},
				},
			})
			listed := tc.repository + "@" + listedDigest
			eventually(t, "the pod fence reading the image allow-list", func(ctx context.Context) bool {
				probe := issuerPod("probe", "", "issuer", listed)
				child[map[string]any](t, probe, "spec")["containers"] = []any{map[string]any{"name": "c0", "image": listed, "command": []string{"sh"}}}
				answer, status := a.tryDryRunCreate(ctx, probe)
				return status >= http.StatusBadRequest && strings.Contains(answer, "may not override command")
			})

			answer, status := a.answer(issuerPod("issuer", "", "issuer", listed))
			a.wantAdmitted("the listed issuer digest from the issuer repository, taking the signing key", answer, status)
			answer, status = a.answer(issuerPod("rotator", keyRotatorAccount, "signing-key-rotate", listed))
			a.wantAdmitted("the listed issuer digest from the issuer repository, under the key rotator", answer, status)

			for _, repository := range tc.elsewhere {
				foreign := repository + "@" + listedDigest
				a.wantRefusedWithAny("the listed issuer digest from "+repository+", taking the signing key",
					issuerPod("issuer", "", "issuer", foreign), issuerRepositoryRule)
				a.wantRefusedWithAny("the listed issuer digest from "+repository+", under the key rotator",
					issuerPod("rotator", keyRotatorAccount, "signing-key-rotate", foreign), issuerRepositoryRule)
				a.wantRefusedWithAny("an init container from "+repository+" beside the issuer, taking the signing key",
					issuerPod("issuer", "", "issuer", listed, foreign), issuerRepositoryRule)
			}
		})
	}
}
