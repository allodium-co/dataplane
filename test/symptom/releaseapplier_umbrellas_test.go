package symptom

import (
	"cmp"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releasesteps"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
	"sigs.k8s.io/yaml"
)

const (
	admissionPath        = "/apis/admissionregistration.k8s.io/v1/"
	issuerImageName      = "issuer"
	issuerRepositoryRule = "must run only images from the issuer repository"
)

var jobVersionSuffix = regexp.MustCompile(`-[0-9]+-[0-9]+-[0-9]+.*$`)

func renderModuleTemplate(t *testing.T, file string, values map[string]string) map[string]any {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join("..", "..", "terraform", "modules", "data-plane", "files", file))
	if err != nil {
		t.Fatal(err)
	}
	var pairs []string
	for name, value := range values {
		pairs = append(pairs, "${"+name+"}", value)
	}
	rendered := strings.NewReplacer(pairs...).Replace(string(raw))
	if i := strings.Index(rendered, "${"); i >= 0 {
		t.Fatalf("%s has a variable without a value: %.60s", file, rendered[i:])
	}
	var doc map[string]any
	if err := yaml.Unmarshal([]byte(rendered), &doc); err != nil {
		t.Fatalf("parse %s: %v", file, err)
	}
	return doc
}

func celJSON(t *testing.T, value any) string {
	t.Helper()
	raw, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

func issuerRepositoryFor(t *testing.T, registry string) string {
	t.Helper()
	images := releaseverifier.BuildManifestImages(release.Manifest{Components: []release.Component{{
		Images: []release.Image{{Name: issuerImageName, Origin: release.OriginFirstParty}},
	}}}, registry)
	issuer, _ := images[issuerImageName].(map[string]any)
	repository, ok := issuer["repository"].(string)
	if !ok {
		t.Fatalf("the release render names no repository for the issuer image: %v", images)
	}
	return repository
}

func (h *applierHarness) issuerRepository() string {
	h.t.Helper()
	return issuerRepositoryFor(h.t, h.cfg.Render.ImageRegistry)
}

func (h *applierHarness) privilegedServiceAccounts() map[string]string {
	accounts := h.facts.ServiceAccounts
	components := map[string]map[string]string{
		h.issuerNS: {
			accounts.Issuer:                    "issuer",
			accounts.IssuerJWKSTLSInit:         "jwks-tls-init",
			accounts.IssuerServiceAccountsInit: "service-accounts-init",
			accounts.IssuerValkeyInit:          "valkey-init",
			accounts.IssuerKeyRotator:          "signing-key-rotate",
			accounts.IssuerKeyInit:             "signing-key-init",
		},
		h.storageNS: {
			accounts.PostgresRoleSecrets: "role-secrets",
		},
		h.computeNS: {
			accounts.Agent:               "allodium-agent",
			accounts.Gateway:             "gateway",
			accounts.TrinoWarehouse:      "trino-coordinator",
			accounts.SparkDriver:         "driver",
			accounts.PolarisBootstrap:    "bootstrap",
			accounts.PolarisCredsInit:    "polaris-catalog-credentials-init",
			accounts.TrinoInternalInit:   "trino-internal-secret-init",
			accounts.GatewayMaskSaltInit: "gateway-mask-salt-init",
			accounts.GatewayValkeyInit:   "gateway-valkey-init",
		},
	}
	out := make(map[string]string)
	for ns, byAccount := range components {
		for account, component := range byAccount {
			out[ns+"/"+account] = ns + "__" + component
		}
	}
	return out
}

func appendSpec(t *testing.T, policy, library map[string]any, field string) {
	t.Helper()
	spec, ok := policy["spec"].(map[string]any)
	if !ok {
		t.Fatalf("policy spec is %T", policy["spec"])
	}
	base, baseOK := spec[field].([]any)
	added, addedOK := library[field].([]any)
	if !baseOK || !addedOK {
		t.Fatalf("%s is %T in the policy and %T in the library", field, spec[field], library[field])
	}
	spec[field] = slices.Concat(base, added)
}

func (h *applierHarness) installFence(policy map[string]any, name string, binding map[string]any) {
	h.t.Helper()
	h.installFenceIn(h.platformNamespaces(), policy, name, binding)
}

func (h *applierHarness) installFenceIn(namespaces []string, policy map[string]any, name string, binding map[string]any) {
	h.t.Helper()
	binding["policyName"] = name
	binding["validationActions"] = []string{"Deny"}
	binding["matchResources"] = map[string]any{"namespaceSelector": map[string]any{"matchExpressions": []any{map[string]any{
		"key": "kubernetes.io/metadata.name", "operator": "In", "values": namespaces,
	}}}}
	for collection, object := range map[string]map[string]any{
		"validatingadmissionpolicies":       policy,
		"validatingadmissionpolicybindings": {"apiVersion": "admissionregistration.k8s.io/v1", "kind": "ValidatingAdmissionPolicyBinding", "metadata": map[string]any{"name": name}, "spec": binding},
	} {
		h.create(admissionPath+collection, object)
		h.t.Cleanup(func() {
			ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
			defer cancel()
			_ = h.admin.Delete(ctx, admissionPath+collection+"/"+name)
		})
	}
}

func (h *applierHarness) installFences() {
	h.t.Helper()
	username := "system:serviceaccount:" + h.updaterNS + ":" + applierServiceAccount
	applierFence := "allodium-updater-applier-fence." + h.updaterNS
	policy := renderModuleTemplate(h.t, "updater-applier-fence-policy.yaml.tftpl", map[string]string{
		"policy_name":          applierFence,
		"applier_username":     username,
		"issuer_namespace":     h.issuerNS,
		"storage_namespace":    h.storageNS,
		"compute_namespace":    h.computeNS,
		"issuer_release_name":  "allodium-dataplane-issuer",
		"storage_release_name": "allodium-dataplane-storage",
		"compute_release_name": "allodium-dataplane-compute",
	})
	library := renderModuleTemplate(h.t, "pod-spec-fence-cel.yaml.tftpl", map[string]string{
		"issuer_namespace":                 h.issuerNS,
		"signing_key_secrets_cel":          celJSON(h.t, []string{"issuer-signing-keys", "issuer-signing-key"}),
		"privileged_sa_cel_map":            celJSON(h.t, h.privilegedServiceAccounts()),
		"allowed_token_audiences_cel":      celJSON(h.t, []string{"allodium-issuer-machine", "allodium-rule-bundle"}),
		"spark_driver_service_account_key": h.computeNS + "/" + h.facts.ServiceAccounts.SparkDriver,
		"spark_allowed_digests_cel":        "[]",
		"issuer_repository":                h.issuerRepository(),
	})
	appendSpec(h.t, policy, library, "variables")
	appendSpec(h.t, policy, library, "validations")
	h.installFence(policy, applierFence, map[string]any{"paramRef": map[string]any{
		"name": releaseverifier.AllowListObjectName, "namespace": h.updaterNS, "parameterNotFoundAction": "Deny",
	}})

	networkFence := "allodium-updater-networkpolicy-fence." + h.updaterNS
	h.installFence(renderModuleTemplate(h.t, "updater-networkpolicy-fence-policy.yaml.tftpl", map[string]string{
		"policy_name":            networkFence,
		"applier_username":       username,
		"allowed_namespaces_cel": celJSON(h.t, h.platformNamespaces()),
	}), networkFence, map[string]any{})
}

func (h *applierHarness) wantFenced(resource kubeResource, object map[string]any, message string) {
	h.t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		h.t.Fatal(err)
	}
	deadline := time.Now().Add(15 * time.Second)
	for {
		body, st, err := h.applierClient.PostWithResponse(timeout(h.t, 5*time.Second), resource.collection(h.computeNS)+"?dryRun=All", raw)
		if err == nil && st >= http.StatusBadRequest && strings.Contains(string(body), message) {
			return
		}
		if time.Now().After(deadline) {
			h.t.Fatalf("%s %v was not refused with %q: HTTP %d, %v: %s", resource.kind, object["metadata"], message, st, err, body)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (h *applierHarness) wantFencesActive() {
	h.t.Helper()
	h.wantFenced(deploymentResource, map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment", "metadata": map[string]any{"name": "unlabelled"},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": map[string]string{"app": "probe"}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]string{"app": "probe"}},
				"spec":     map[string]any{"containers": []any{map[string]string{"name": "main", "image": appImage(appDigest)}}},
			},
		},
	}, "Objects written by the release applier must carry the label")
	h.wantFenced(netpolResource, map[string]any{
		"apiVersion": "networking.k8s.io/v1", "kind": "NetworkPolicy",
		"metadata": map[string]any{"name": "open-egress", "labels": map[string]string{releaseverifier.OwnerLabelKey: releaseverifier.OwnerLabelValue}},
		"spec": map[string]any{
			"podSelector": map[string]any{},
			"egress":      []any{map[string]any{"to": []any{map[string]any{"ipBlock": map[string]string{"cidr": "0.0.0.0/0"}}}}},
		},
	}, "NetworkPolicies managed by the release applier may not use ipBlock peers")
}

func (h *applierHarness) shippedSteps(m release.Manifest) ([]release.Step, []release.Migration) {
	h.t.Helper()
	var plans []releasesteps.ChartPlan
	for _, component := range m.Components {
		plan, err := releasesteps.LoadChartPlan(filepath.Join("..", "..", "deployments", "common", component.Chart.Name))
		if err != nil {
			h.t.Fatal(err)
		}
		plans = append(plans, plan)
	}
	steps, migrations, err := releasesteps.AssemblePlan(plans)
	if err != nil {
		h.t.Fatal(err)
	}
	rendered, err := releaseverifier.RenderManifest(timeout(h.t, 30*time.Second), m, h.charts(), releaseverifier.RenderOptions{
		InstallConfig: &h.facts,
		NamespaceMap:  h.namespaceMap(),
	})
	if err != nil {
		h.t.Fatal(err)
	}
	renderedName := make(map[string]string)
	for _, object := range rendered {
		if object.Kind == jobResource.kind {
			renderedName[object.Component+"/"+jobVersionSuffix.ReplaceAllString(object.Name, "")] = object.Name
		}
	}
	for i := range steps {
		if steps[i].Job != "" {
			base := jobVersionSuffix.ReplaceAllString(steps[i].Job, "")
			steps[i].Job = cmp.Or(renderedName[steps[i].Component+"/"+base], base+"-"+strings.ReplaceAll(m.Version, ".", "-"))
		}
	}
	for i := range migrations {
		migrations[i].Job = renderedName[migrations[i].Component+"/"+jobVersionSuffix.ReplaceAllString(migrations[i].Job, "")]
	}
	return steps, migrations
}

func (h *applierHarness) publishShippedUmbrellas(version string, sequence int64) release.Digest {
	h.t.Helper()
	m, charts := buildRealUmbrellaManifest(h.t, version, sequence, 1)
	compute := &m.Components[slices.IndexFunc(m.Components, func(c release.Component) bool { return c.Name == "compute" })]
	compute.Images = append(compute.Images, release.Image{
		Name:     "polaris-admin-tool",
		Digest:   release.Digest("sha256:" + strings.Repeat("e", 64)),
		Origin:   release.OriginThirdParty,
		Upstream: "apache/polaris-admin-tool:1.9.1",
	})
	h.feed.mu.Lock()
	for path, raw := range charts {
		h.repo.files[path] = raw
	}
	h.feed.mu.Unlock()
	m.Steps, m.Migrations = h.shippedSteps(m)
	if !slices.ContainsFunc(m.Migrations, func(migration release.Migration) bool { return migration.Class == release.MigrationIrreversible }) {
		h.t.Fatalf("migrations = %+v, want the irreversible one the umbrellas ship", m.Migrations)
	}
	h.feed.mu.Lock()
	defer h.feed.mu.Unlock()
	target := h.repo.publishRelease(m, h.repo.targetKeys[:2], true)
	return target.Digest()
}

func TestApplierInstallsTheShippedUmbrellasUnderTheAdmissionFences(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) {
		cfg.Policy = releaseverifier.UpdatePolicyApprove
		cfg.ReleaseVersion = "1.3.0"
	})
	digest := h.publishShippedUmbrellas("1.3.0", 20)
	h.installFences()
	h.wantFencesActive()
	h.verifierPoll()
	h.wantRefused(releaseapplier.ReasonApprovalMissing)
	h.wantEmptyPlatform()
	h.approve("1.3.0", digest, "")

	status := h.wantApplied("1.3.0")
	kinds := make(map[string]int)
	for _, entry := range status.Inventory {
		kinds[entry.Kind]++
	}
	live := h.platform()
	if len(live) != len(status.Inventory) {
		t.Errorf("%d objects exist, the inventory lists %d", len(live), len(status.Inventory))
	}
	for _, kind := range []string{"Deployment", "StatefulSet", "Job", "CronJob", "NetworkPolicy", "Service", "ConfigMap", "PersistentVolumeClaim"} {
		if kinds[kind] == 0 {
			t.Errorf("the umbrellas applied no %s, only %v", kind, kinds)
		}
	}
	if status = h.tick(); status.Drift == nil || status.Drift.Drifted {
		t.Errorf("drift after the install = %+v, want none", status.Drift)
	}
	h.wantPlatform(live)
}

func TestApplierInstallsTheShippedUmbrellasWithTheCustomersOwnSigningKey(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.ReleaseVersion = "1.3.0" })
	h.facts.Issuer.SigningKey.ExistingSecret = "customer-signing-key"
	upsertInstallConfigMap(t, h.updaterNS, h.facts, false)
	digest := h.publishShippedUmbrellas("1.3.0", 20)
	h.verifierPoll()
	h.approve("1.3.0", digest, "")
	h.wantApplied("1.3.0")
	for object := range h.platform() {
		if strings.Contains(object, "signing-key-init") {
			t.Errorf("%s exists although the customer brings the signing key", object)
		}
	}
}
