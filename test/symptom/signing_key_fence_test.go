package symptom

import (
	"encoding/json"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/allodium-co/contract/release"
	"github.com/allodium-co/dataplane/internal/releaseapplier"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

const signingKeySecret = "issuer-signing-keys"

func (h *applierHarness) issuerImage(digest string) string {
	h.t.Helper()
	return h.issuerRepository() + "@" + digest
}

func (h *applierHarness) signingKeyDeployment(name, image string) map[string]any {
	return map[string]any{
		"apiVersion": "apps/v1", "kind": "Deployment",
		"metadata": map[string]any{"name": name, "labels": map[string]string{releaseverifier.OwnerLabelKey: releaseverifier.OwnerLabelValue}},
		"spec": map[string]any{
			"selector": map[string]any{"matchLabels": map[string]string{"app": name}},
			"template": map[string]any{
				"metadata": map[string]any{"labels": map[string]string{"app": name, "app.kubernetes.io/component": "issuer"}},
				"spec": map[string]any{
					"enableServiceLinks": false,
					"containers":         []any{map[string]string{"name": "main", "image": image}},
					"volumes":            []any{map[string]any{"name": "key", "secret": map[string]string{"secretName": signingKeySecret}}},
				},
			},
		},
	}
}

func (h *applierHarness) askForSigningKey(image string) (bool, string) {
	h.t.Helper()
	raw, err := json.Marshal(h.signingKeyDeployment("takes-the-key", image))
	if err != nil {
		h.t.Fatal(err)
	}
	body, st, err := h.applierClient.PostWithResponse(timeout(h.t, 5*time.Second), deploymentResource.collection(h.issuerNS)+"?dryRun=All", raw)
	if err != nil {
		h.t.Fatal(err)
	}
	return st == http.StatusCreated, string(body)
}

func (h *applierHarness) wantSigningKey(image string, want bool) {
	h.t.Helper()
	var admitted bool
	var answer string
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		if admitted, answer = h.askForSigningKey(image); admitted == want {
			break
		}
	}
	if admitted != want {
		h.t.Errorf("signing key for image %s: admitted = %t, want %t: %s", image, admitted, want, answer)
	}
	if !admitted && !strings.Contains(answer, "allodium-updater-applier-fence") {
		h.t.Errorf("image %s was refused by something other than the applier fence: %s", image, answer)
	}
}

func TestPromotedReleaseOpensTheSigningKeyOnlyToTheIssuerImage(t *testing.T) {
	t.Parallel()
	issuer, valkey := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	for name, arrange := range map[string]func(h *applierHarness){
		"fresh install": func(*applierHarness) {},
		"Helm-installed release with a Valkey pod labelled as the issuer": func(h *applierHarness) {
			createEnvtestPod(h.t, h.issuerNS, "issuer-0", "issuer", "issuer", "example.com/issuer@sha256:"+strings.Repeat("f", 64))
			createEnvtestPod(h.t, h.issuerNS, "valkey-0", "issuer", "valkey", "example.com/valkey@"+valkey)
		},
		"list that already trusts Valkey as the issuer": func(h *applierHarness) {
			raw, err := json.Marshal(map[string]any{"spec": map[string]any{
				"verified": map[string][]string{releaseverifier.AllowListKey(h.issuerNS, "issuer"): {valkey}},
				"extra":    []string{valkey},
			}})
			if err != nil {
				h.t.Fatal(err)
			}
			h.patch(h.updaterPath(releaseverifier.ImageAllowListResource, releaseverifier.AllowListObjectName), string(raw))
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			h := newApplierHarness(t)
			arrange(h)
			h.publishShippedUmbrellas("1.3.0", 20)
			h.installFences()
			h.wantFencesActive()

			h.gate = releaseverifier.U1PolicyGate{}
			h.verifierPoll()
			h.wantSigningKey(h.issuerImage(issuer), false)
			h.wantSigningKey(h.issuerImage(valkey), false)

			h.gate = alwaysPromoteGate{}
			h.verifierPoll()
			if rel := getReleaseFromEnvtest(t, h.updaterNS, releaseverifier.ReleaseObjectName("1.3.0")); rel.Status.Gate == nil || !rel.Status.Gate.Promoted {
				t.Fatalf("1.3.0 = %+v, want promoted", rel.Status)
			}
			h.wantSigningKey(h.issuerImage(issuer), true)
			h.wantSigningKey(h.issuerImage(valkey), false)
		})
	}
}

func TestAListedIssuerDigestFromAnotherRepositoryDoesNotGetTheSigningKey(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.publishShippedUmbrellas("1.3.0", 20)
	h.installFences()
	h.wantFencesActive()
	h.verifierPoll()

	issuer := "sha256:" + strings.Repeat("1", 64)
	h.wantSigningKey(h.issuerImage(issuer), true)
	for _, repository := range []string{
		"evil.example.com/" + issuerImageName,
		h.issuerRepository() + "-evil",
		h.issuerRepository() + "/evil",
	} {
		h.wantSigningKey(repository+"@"+issuer, false)
	}
}

func TestAMirroredInstallGivesTheSigningKeyOnlyToTheIssuerFromTheMirror(t *testing.T) {
	t.Parallel()
	mirror := "mirror.example.com:5000/allodium"
	h := newApplierHarness(t, func(cfg *releaseapplier.Config) { cfg.Render.ImageRegistry = mirror })
	h.publishShippedUmbrellas("1.3.0", 20)
	h.installFences()
	h.wantFencesActive()
	h.verifierPoll()

	deployment := h.issuerDeploymentFromChart("1.3.0", 20)
	issuer, ok := child[[]any](t, deployment, "spec", "template", "spec", "containers")[0].(map[string]any)
	image, isString := issuer["image"].(string)
	repository, digest, _ := strings.Cut(image, "@")
	if !ok || !isString || repository != mirror+"/"+issuerImageName {
		t.Fatalf("the issuer chart renders %v, want the issuer from %s", issuer, mirror)
	}
	h.wantDeployment(t, deployment)

	issuer["image"] = issuerRepositoryFor(t, "") + "@" + digest
	h.wantDeployment(t, deployment, "allodium-updater-applier-fence", issuerRepositoryRule)
}

func (h *applierHarness) issuerDeploymentFromChart(version string, sequence int64) map[string]any {
	h.t.Helper()
	m, _ := buildRealUmbrellaManifest(h.t, version, sequence, 1)
	m.Components = slices.DeleteFunc(m.Components, func(c release.Component) bool { return c.Name != "issuer" })
	chart := m.Components[0].Chart
	h.feed.mu.Lock()
	chart.Digest = release.DigestBytes(h.repo.files["charts/"+chart.Name+"-"+chart.Version+".tgz"])
	h.feed.mu.Unlock()
	rendered, err := releaseverifier.RenderManifest(timeout(h.t, 30*time.Second), m, h.charts(), releaseverifier.RenderOptions{
		InstallConfig: &h.facts,
		NamespaceMap:  h.namespaceMap(),
		ImageRegistry: h.cfg.Render.ImageRegistry,
	})
	if err != nil {
		h.t.Fatal(err)
	}
	i := slices.IndexFunc(rendered, func(object releaseverifier.RenderedObject) bool {
		return object.Kind == deploymentResource.kind && object.Namespace == h.issuerNS && object.Name == "issuer"
	})
	if i < 0 {
		h.t.Fatal("the issuer chart renders no Deployment named issuer")
	}
	deployment := jsonCopy(h.t, rendered[i].Object)
	labels := child[map[string]any](h.t, deployment, "metadata", "labels")
	labels[releaseverifier.OwnerLabelKey] = releaseverifier.OwnerLabelValue
	return deployment
}

func jsonCopy(t *testing.T, object map[string]any) map[string]any {
	t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		t.Fatal(err)
	}
	return out
}

func child[T any](t *testing.T, object map[string]any, path ...string) T {
	t.Helper()
	var current any = object
	for _, field := range path {
		parent, ok := current.(map[string]any)
		if !ok {
			t.Fatalf("%v: the parent of %s is %T", path, field, current)
		}
		current = parent[field]
	}
	value, ok := current.(T)
	if !ok {
		t.Fatalf("%v is %T", path, current)
	}
	return value
}

func appendTo(t *testing.T, object map[string]any, field string, entry any) {
	t.Helper()
	object[field] = append(child[[]any](t, object, field), entry)
}

func (h *applierHarness) wantDeployment(t *testing.T, object map[string]any, refusals ...string) {
	t.Helper()
	raw, err := json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	wantStatus := http.StatusCreated
	if len(refusals) > 0 {
		wantStatus = http.StatusUnprocessableEntity
	}
	var status int
	var answer string
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
		body, st, err := h.applierClient.PostWithResponse(timeout(t, 5*time.Second), deploymentResource.collection(h.issuerNS)+"?dryRun=All", raw)
		if err != nil {
			t.Fatal(err)
		}
		status, answer = st, string(body)
		if status == wantStatus && mentionsAll(answer, refusals) {
			return
		}
	}
	t.Errorf("HTTP %d, want %d naming %q: %s", status, wantStatus, refusals, answer)
}

func mentionsAll(text string, phrases []string) bool {
	return !slices.ContainsFunc(phrases, func(phrase string) bool { return !strings.Contains(text, phrase) })
}

func TestApplierCannotPointTheIssuerAtAnotherAPIServerOrReplaceItsProgram(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.publishShippedUmbrellas("1.3.0", 20)
	h.installFences()
	h.wantFencesActive()
	h.verifierPoll()

	const fence = "allodium-updater-applier-fence"
	h.wantDeployment(t, h.issuerDeploymentFromChart("1.3.0", 20))

	for _, tc := range []struct {
		name    string
		change  func(t *testing.T, podSpec, issuer map[string]any)
		message string
	}{
		{
			name: "another API server in the environment",
			change: func(t *testing.T, _, issuer map[string]any) {
				appendTo(t, issuer, "env", map[string]any{"name": "KUBERNETES_SERVICE_HOST", "value": "203.0.113.10"})
			},
			message: "may set only ISSUER_ environment variables",
		},
		{
			name: "a volume over the program directory",
			change: func(t *testing.T, podSpec, issuer map[string]any) {
				appendTo(t, podSpec, "volumes", map[string]any{"name": "program", "configMap": map[string]any{"name": "program"}})
				appendTo(t, issuer, "volumeMounts", map[string]any{"name": "program", "mountPath": "/usr/local/bin"})
			},
			message: "may mount volumes only under /etc/issuer/",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			deployment := h.issuerDeploymentFromChart("1.3.0", 20)
			podSpec := child[map[string]any](t, deployment, "spec", "template", "spec")
			containers := child[[]any](t, podSpec, "containers")
			issuer, ok := containers[0].(map[string]any)
			if !ok || len(containers) != 1 || issuer["name"] != "issuer" {
				t.Fatalf("containers = %v, want only the issuer", containers)
			}
			tc.change(t, podSpec, issuer)
			h.wantDeployment(t, deployment, fence, tc.message)
		})
	}
}

func TestVerifiedImagesOutliveAFeedThatCannotBeRead(t *testing.T) {
	t.Parallel()
	h := newApplierHarness(t)
	h.offer("1.0.0", 1)
	h.wantApplied("1.0.0")
	verified := func() map[string][]string {
		return getEnvtestImageAllowListSpec(t, h.updaterNS, releaseverifier.AllowListObjectName).Verified
	}
	key := releaseverifier.AllowListKey(h.computeNS, "web")
	if !slices.Contains(verified()[key], appDigest) {
		t.Fatalf("verified = %v, want %s under %s", verified(), appDigest, key)
	}

	next := "sha256:" + strings.Repeat("4", 64)
	h.offer("1.1.0", 2, func(r *testRelease) {
		r.manifest.Components[0].Images[0].Digest = release.Digest(next)
		r.templates["web"] = deploymentYAML("web", appImage(next))
		r.templates["prepare"] = strings.ReplaceAll(r.templates["prepare"], appDigest, next)
		r.templates["migrate"] = strings.ReplaceAll(r.templates["migrate"], appDigest, next)
	})
	if got := verified()[key]; !slices.Contains(got, appDigest) || !slices.Contains(got, next) {
		t.Fatalf("verified = %v while 1.1.0 waits to be applied, want both releases", got)
	}

	h.feed.mu.Lock()
	timestamp := h.repo.files["metadata/timestamp.json"]
	delete(h.repo.files, "metadata/timestamp.json")
	h.feed.mu.Unlock()
	h.verifierPoll()
	if got := verified()[key]; !slices.Contains(got, appDigest) || !slices.Contains(got, next) {
		t.Errorf("verified = %v with the feed down, want it unchanged", got)
	}
	h.feed.mu.Lock()
	h.repo.files["metadata/timestamp.json"] = timestamp
	h.feed.mu.Unlock()

	h.wantApplied("1.1.0")
	h.verifierPoll()
	if got := verified()[key]; !slices.Equal(got, []string{next}) {
		t.Errorf("verified = %v after 1.1.0 was applied, want only its image", got)
	}
}
