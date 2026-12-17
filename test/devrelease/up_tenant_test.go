package devrelease

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"maps"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	terraformStub = `#!/usr/bin/env bash
root="${1#-chdir=}"
shift
state="$root/terraform.tfstate.d/acme/terraform.tfstate"
values="$*"
value_of() { sed -n "s/.* -var $1=\([^ ]*\).*/\1/p" <<<" $values "; }
case "$1" in
  apply | destroy) ;;
  *) exit 0 ;;
esac
policy="$(value_of update_policy)" version="$(value_of release_version)"
echo "terraform $1 policy=$policy version=$version spark=${TF_VAR_spark_enabled:-} sparkKey=${TF_VAR_spark_s3_access_key:-} admins=$(value_of catalog_admin_group) reset=$(value_of updater_reset_floor_for_root)" >>"$FAKE/log"
printf '%s\n' "$@" >"$FAKE/terraform-args"
env | grep '^TF_VAR_' >"$FAKE/terraform-env"
printf '%s' "$TF_VAR_updater_pinned_root" >"$FAKE/terraform-root"
if [ "$1" = apply ]; then
  mkdir -p "$(dirname "$state")"
  echo '{"resources":[{"type":"kubernetes_namespace"}]}' >"$state"
  if [ -f "$FAKE/terraform-fails-under-$policy" ]; then
    echo "Error: No release is installed" >&2
    exit 1
  fi
  echo "{\"status\":{\"applied\":{\"version\":\"$version\"}}}" \
    >"$FAKE/cluster/tenant-acme-updater/platformstates.lakehouse.allodium.dev/platform"
fi
`

	devReleaseStub = `#!/usr/bin/env bash
echo "dev-release $1${VERSION:+ $VERSION}" >>"$FAKE/log"
[ ! -f "$FAKE/dev-release-fails-to-$1" ] || { echo "dev-release: cannot $1" >&2; exit 1; }
case "$1" in
  publish) VERSION=0.0.0-dev.9 ;;
  serve) ;;
  *) exit 0 ;;
esac
mkdir -p "$FAKE/.local-charts"
cat >"$FAKE/.local-charts/dev-release.env" <<END
TENANT=acme
KUBE_CONTEXT=kind-test
VERSION=$VERSION
FEED_URL=http://feed.test:8080/kind-test/acme
FEED_CIDRS=10.0.0.9/32
PINNED_ROOT=$FAKE/root.json
END
`
	localImagesStub = `#!/usr/bin/env bash
case "$1" in
  resolve) echo "${2%:*}@sha256:$(printf 'a%.0s' {1..64})" ;;
esac
`
	succeedingStub = "#!/usr/bin/env bash\n"
)

func fingerprint(root string) string {
	sum := sha256.Sum256([]byte(root))
	return "sha256:" + hex.EncodeToString(sum[:])
}

func newTenant(t *testing.T) *checkout {
	t.Helper()
	c := newCheckout(t, "up-tenant.sh", "tenant-tf.sh")
	c.write("scripts/dev-release.sh", devReleaseStub)
	c.write("scripts/local-images.sh", localImagesStub)
	c.write("scripts/local-chart-registry.sh", succeedingStub)
	c.write("scripts/local-dataplane-cert.sh", succeedingStub)
	c.write("charts/allodium-agent/crds/one.yaml",
		"metadata:\n  name: things.example.com\n  annotations:\n    lakehouse.allodium.dev/schema-revision: \"1\"\n")
	c.write("terraform/harness/e2e-local/main.tf", "")
	c.write("cluster/"+updaterNS+"/platformstates.lakehouse.allodium.dev/.keep", "")
	c.write("controlplane/.tls/agent-gateway/tls.crt", "gateway certificate")
	c.write("ca/rootCA.pem", "mkcert root")
	c.write("root.json", stackRoot+"\n")
	c.write("issued.tfvars", "dataplane_domain = \"lakehouse.test\"\n")
	c.write("s3.env", strings.Join([]string{
		"S3_ENDPOINT=http://10.0.0.5:9000", "S3_BUCKET=b", "S3_ACCESS_KEY_ID=k", "S3_SECRET_ACCESS_KEY=s", "",
	}, "\n"))
	c.stub("terraform", terraformStub)
	c.stub("mkcert", "#!/usr/bin/env bash\necho \"$FAKE/ca\"\n")

	image := func(name string) string { return imageRegistry + "/" + name + ":" + headTag }
	c.env = append(c.env,
		"TFVARS_FILE="+filepath.Join(c.dir, "issued.tfvars"), "S3_ENV_FILE="+filepath.Join(c.dir, "s3.env"),
		"CONTROLPLANE_DIR="+filepath.Join(c.dir, "controlplane"), "CATALOG_ADMIN_GROUP="+callerAdmins,
		"AGENT_IMAGE="+image("allodium-agent"), "SPARK_IMAGE="+image("spark-connect"), "MARIMO_IMAGE=",
		"QUERY_LOG_IMAGE="+image("query-log"), "ISSUER_IMAGE="+image("issuer"),
		"RELEASE_VERIFIER_IMAGE="+image("release-verifier"), "SOURCE_TAG="+headTag, "RELEASE_FEED=dev",
		"SPARK_ENABLED=", "S3_SPARK_ACCESS_KEY_ID=", "TF_ROOT=", "API_SERVER_CIDRS=", "OBJECT_STORE_CIDRS=")
	return c
}

func (c *checkout) holdsTerraformResource(kind string) {
	c.t.Helper()
	c.write(terraformState, fmt.Sprintf(`{"resources":[{"type":"random_password"},{"type":%q}]}`, kind))
}

func (c *checkout) recordsRelease(version string) {
	c.t.Helper()
	c.inCluster(updaterNS, devRecord, object{"data": object{"version": version}})
}

func (c *checkout) runsHelmAgent(version string) {
	c.t.Helper()
	c.inCluster(computeNS, agentWorkload, agentObject(version, object{"meta.helm.sh/release-name": "allodium-dataplane-compute"}))
}

func (c *checkout) runsUpdaterAgent(version string) {
	c.t.Helper()
	c.inCluster(computeNS, agentWorkload, agentObject(version, nil))
}

func agentObject(version string, annotations object) object {
	return object{"metadata": object{"annotations": annotations, "labels": object{
		"app.kubernetes.io/managed-by": "Helm", "helm.sh/chart": "allodium-agent-" + version,
	}}}
}

func (c *checkout) hasInstallConfig(spark object) {
	c.t.Helper()
	config := fmt.Sprintf(`{"catalog":{"adminGroup":%q},"spark":{"enabled":%v,"retiredKeySecret":%q}}`,
		tenantAdmins, spark["enabled"], spark["retiredKeySecret"])
	c.inCluster(updaterNS, installConfig, object{"data": object{"install.json": config}})
}

func (c *checkout) pinsRoot(root string) {
	c.t.Helper()
	c.inCluster(updaterNS, pinnedRoot, object{"data": object{"root.json": root}})
}

func newHelmTenant(t *testing.T) *checkout {
	t.Helper()
	c := newTenant(t)
	c.holdsTerraformResource("helm_release")
	c.recordsRelease(installed)
	c.runsHelmAgent(installed)
	c.hasInstallConfig(object{"enabled": false, "retiredKeySecret": ""})
	c.pinsRoot(stackRoot)
	return c
}

func (c *checkout) steps() []string {
	return strings.Split(strings.TrimSpace(c.read("log")), "\n")
}

type applySettings struct {
	policy, version, spark, sparkKey, admins, reset string
}

func (a applySettings) String() string {
	return fmt.Sprintf("terraform apply policy=%s version=%s spark=%s sparkKey=%s admins=%s reset=%s",
		a.policy, a.version, a.spark, a.sparkKey, a.admins, a.reset)
}

func normalPath(reset string) []string {
	return []string{
		"dev-release publish", "dev-release approve",
		applySettings{policy: "auto", version: published, admins: callerAdmins, reset: reset}.String(),
		"dev-release await", "dev-release record",
	}
}

func takeOverPath() []string {
	return []string{
		"dev-release serve " + installed,
		applySettings{policy: "manual", version: installed, spark: "false", admins: tenantAdmins}.String(),
		"dev-release await",
	}
}

func TestUpTenantInstallsThroughTheUpdater(t *testing.T) {
	tests := []struct {
		name   string
		tenant func(t *testing.T) *checkout
		want   []string
	}{
		{"fresh install on a cluster without CRDs", func(t *testing.T) *checkout {
			t.Helper()
			c := newTenant(t)
			c.write("no-crds", "")
			return c
		}, normalPath("")},
		{"first install that failed, tried again", func(t *testing.T) *checkout {
			t.Helper()
			c := newTenant(t)
			c.holdsTerraformResource("kubernetes_namespace")
			c.inCluster(updaterNS, platformState, object{"status": object{"phase": "Failed"}})
			c.runsUpdaterAgent(installed)
			c.pinsRoot(stackRoot)
			return c
		}, normalPath("")},
		{"upgrade", func(t *testing.T) *checkout {
			t.Helper()
			c := newTenant(t)
			c.holdsTerraformResource("kubernetes_namespace")
			c.recordsRelease(installed)
			c.inCluster(updaterNS, platformState, object{"status": object{"applied": applied(installed, 7, fingerprint(stackRoot))}})
			c.pinsRoot(stackRoot)
			return c
		}, normalPath("")},
		{"upgrade after the stack's root was made anew", func(t *testing.T) *checkout {
			t.Helper()
			c := newTenant(t)
			c.recordsRelease(installed)
			c.inCluster(updaterNS, platformState, object{"status": object{"applied": applied(installed, 7, fingerprint(oldRoot))}})
			c.pinsRoot(oldRoot)
			return c
		}, normalPath(fingerprint(stackRoot))},
		{"upgrade after an apply that pinned the new root and then failed", func(t *testing.T) *checkout {
			t.Helper()
			c := newTenant(t)
			c.inCluster(updaterNS, platformState, object{"status": object{"applied": applied(installed, 7, fingerprint(oldRoot))}})
			c.pinsRoot(stackRoot)
			return c
		}, normalPath(fingerprint(stackRoot))},
		{"takeover", newHelmTenant, append(takeOverPath(), normalPath("")...)},
		{"takeover after older setup Jobs failed and a CronJob's run did", func(t *testing.T) *checkout {
			t.Helper()
			c := newHelmTenant(t)
			c.inCluster(issuerNS, "jobs", object{"items": []object{
				job("init-r2", "2026-01-01T00:00:00Z", "Failed", true),
				job("init-r3", "2026-01-02T00:00:00Z", "Complete", true),
				job("rotate-123", "2026-01-03T00:00:00Z", "Failed", false),
			}})
			return c
		}, append(takeOverPath(), normalPath("")...)},
		{"takeover resumed after Terraform gave up the Helm releases", func(t *testing.T) *checkout {
			t.Helper()
			c := newHelmTenant(t)
			c.holdsTerraformResource("kubernetes_namespace")
			c.inCluster(updaterNS, platformState, object{"status": object{"phase": "Blocked"}})
			return c
		}, append(takeOverPath(), normalPath("")...)},
		{"takeover resumed after the agent was already taken over", func(t *testing.T) *checkout {
			t.Helper()
			c := newHelmTenant(t)
			c.holdsTerraformResource("kubernetes_namespace")
			c.inCluster(updaterNS, platformState, object{"status": object{"phase": "Applying"}})
			c.runsUpdaterAgent(installed)
			return c
		}, append(takeOverPath(), normalPath("")...)},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := tt.tenant(t)
			out, err := c.run("up-tenant.sh")
			if err != nil {
				t.Fatalf("up-tenant.sh: %v\n%s", err, out)
			}
			if got := c.steps(); !slices.Equal(got, tt.want) {
				t.Errorf("steps:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tt.want, "\n"))
			}
		})
	}
}

func job(name, created, condition string, byHelm bool) object {
	annotations := object{}
	if byHelm {
		annotations["meta.helm.sh/release-name"] = "a-release"
	}
	return object{
		"metadata": object{"name": name, "namespace": issuerNS, "creationTimestamp": created, "annotations": annotations},
		"status":   object{"conditions": []object{{"type": condition, "status": "True"}}},
	}
}

func TestTakeoverUsesTheSettingsThatAreInstalled(t *testing.T) {
	tests := []struct {
		name      string
		spark     object
		callerEnv []string
		want      []string
	}{
		{
			"the caller turns Spark on", object{"enabled": false, "retiredKeySecret": ""},
			[]string{"SPARK_ENABLED=true", "S3_SPARK_ACCESS_KEY_ID=sparkkey", "S3_SPARK_SECRET_ACCESS_KEY=s"},
			[]string{"spark=false sparkKey= ", "spark=true sparkKey=sparkkey "},
		},
		{
			"the caller turns Spark off", object{"enabled": true, "retiredKeySecret": ""},
			[]string{"SPARK_ENABLED=false", "S3_SPARK_ACCESS_KEY_ID=sparkkey", "S3_SPARK_SECRET_ACCESS_KEY=s"},
			[]string{"spark=true sparkKey=sparkkey ", "spark=false sparkKey=sparkkey "},
		},
		{
			"a retired key stays", object{"enabled": false, "retiredKeySecret": "spark-object-store-credentials"},
			[]string{"S3_SPARK_ACCESS_KEY_ID=sparkkey", "S3_SPARK_SECRET_ACCESS_KEY=s"},
			[]string{"spark=false sparkKey=sparkkey ", "spark= sparkKey=sparkkey "},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newHelmTenant(t)
			c.hasInstallConfig(tt.spark)
			c.env = append(c.env, tt.callerEnv...)
			if out, err := c.run("up-tenant.sh"); err != nil {
				t.Fatalf("up-tenant.sh: %v\n%s", err, out)
			}
			applies := slices.DeleteFunc(c.steps(), func(step string) bool { return !strings.HasPrefix(step, "terraform apply") })
			if len(applies) != len(tt.want) {
				t.Fatalf("applies = %q, want %d", applies, len(tt.want))
			}
			for i, want := range tt.want {
				wantMentions(t, applies[i], want)
			}
		})
	}
}

func TestUpTenantRefusesBeforeItChangesAnything(t *testing.T) {
	tests := []struct {
		name   string
		change func(c *checkout)
		want   []string
	}{
		{
			"another feed", func(c *checkout) { c.env = append(c.env, "RELEASE_FEED=staging") },
			[]string{"RELEASE_FEED must be dev, got 'staging'"},
		},
		{
			"another cluster", func(c *checkout) { c.env = append(c.env, "KUBE_CONTEXT=production") },
			[]string{"KUBE_CONTEXT must be a kind cluster's"},
		},
		{
			"no updater image", func(c *checkout) { c.env = append(c.env, "RELEASE_VERIFIER_IMAGE=") },
			[]string{"RELEASE_VERIFIER_IMAGE is empty"},
		},
		{"an unreadable cluster", func(c *checkout) { c.write("kubectl-is-broken", "") }, []string{"no route to host"}},
		{"an unreadable Terraform state", func(c *checkout) { c.write(terraformState, "{") }, []string{"as Terraform state"}},
		{
			"no record of the release", func(c *checkout) { c.notInCluster(updaterNS, devRecord) },
			[]string{"there is no ConfigMap dev-release", "Nothing in the tenant was changed", "checkout of the commit that installed it"},
		},
		{"a record without a version", func(c *checkout) { c.recordsRelease("") }, []string{"names no version"}},
		{
			"a record of another release", func(c *checkout) { c.runsHelmAgent("0.0.0-dev.8") },
			[]string{"says 0.0.0-dev.7 is installed, but the agent is from chart allodium-agent-0.0.0-dev.8"},
		},
		{"no install config", func(c *checkout) { c.notInCluster(updaterNS, installConfig) }, []string{"install-config"}},
		{
			"a Spark key the caller does not have",
			func(c *checkout) { c.hasInstallConfig(object{"enabled": true, "retiredKeySecret": ""}) },
			[]string{"Set S3_SPARK_ACCESS_KEY_ID"},
		},
		{
			"a failed setup Job", func(c *checkout) {
				c.inCluster(issuerNS, "jobs", object{"items": []object{
					job("init-r2", "2026-01-01T00:00:00Z", "Complete", true),
					job("init-r3", "2026-01-02T00:00:00Z", "Failed", true),
				}})
			},
			[]string{"setup Jobs failed", issuerNS + "/init-r3"},
		},
		{
			"no record when Terraform already gave up the Helm releases", func(c *checkout) {
				c.holdsTerraformResource("kubernetes_namespace")
				c.notInCluster(updaterNS, devRecord)
			},
			[]string{"there is no ConfigMap dev-release", "make down-tenant"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := newHelmTenant(t)
			tt.change(c)
			out, err := c.run("up-tenant.sh")
			if err == nil {
				t.Fatalf("up-tenant.sh succeeded:\n%s", out)
			}
			wantMentions(t, out, tt.want...)
			if log := c.read("log"); log != "" {
				t.Errorf("it ran:\n%s", log)
			}
		})
	}
}

func TestTakeoverNeedsTheInstalledReleaseInTheFeed(t *testing.T) {
	c := newHelmTenant(t)
	c.write("dev-release-fails-to-serve", "")
	out, err := c.run("up-tenant.sh")
	if err == nil {
		t.Fatalf("up-tenant.sh succeeded:\n%s", out)
	}
	wantMentions(t, out, "cannot serve "+installed, "Nothing in the tenant was changed")
	if got := c.steps(); !slices.Equal(got, []string{"dev-release serve " + installed}) {
		t.Errorf("steps = %q", got)
	}
}

func TestStoppedTakeoverContinuesInTheNextRun(t *testing.T) {
	c := newHelmTenant(t)
	c.write("terraform-fails-under-manual", "")
	out, err := c.run("up-tenant.sh")
	if err == nil {
		t.Fatalf("up-tenant.sh succeeded:\n%s", out)
	}
	wantMentions(t, out, "has stopped half-way", "it continues from here")
	if got, want := c.steps(), takeOverPath()[:2]; !slices.Equal(got, want) {
		t.Fatalf("steps = %q, want %q", got, want)
	}

	c.remove("log")
	c.remove("terraform-fails-under-manual")
	if out, err := c.run("up-tenant.sh"); err != nil {
		t.Fatalf("the next up-tenant.sh: %v\n%s", err, out)
	}
	if got, want := c.steps(), append(takeOverPath(), normalPath("")...); !slices.Equal(got, want) {
		t.Errorf("steps of the next run:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

func TestFailedInstallIsNotRecorded(t *testing.T) {
	for name, failing := range map[string]string{"terraform": "terraform-fails-under-auto", "await": "dev-release-fails-to-await"} {
		t.Run(name, func(t *testing.T) {
			c := newTenant(t)
			c.write(failing, "")
			out, err := c.run("up-tenant.sh")
			if err == nil {
				t.Fatalf("up-tenant.sh succeeded:\n%s", out)
			}
			if slices.Contains(c.steps(), "dev-release record") {
				t.Errorf("the failed release was recorded as installed: %q", c.steps())
			}
			if strings.Contains(out, "half-way") {
				t.Errorf("a failed install is called a takeover:\n%s", out)
			}
		})
	}
}

func TestTerraformGetsTheRootWithoutItsLastNewline(t *testing.T) {
	c := newTenant(t)
	if out, err := c.run("up-tenant.sh"); err != nil {
		t.Fatalf("up-tenant.sh: %v\n%s", err, out)
	}
	if got := c.read("terraform-root"); got != stackRoot {
		t.Errorf("updater_pinned_root = %q, want %q", got, stackRoot)
	}
}

func harnessVariables(t *testing.T) map[string]bool {
	t.Helper()
	c := checkout{t: t, dir: filepath.Join("..", "..")}
	declared := map[string]bool{}
	for line := range strings.Lines(c.read("terraform/harness/e2e-local/variables.tf")) {
		if rest, ok := strings.CutPrefix(line, `variable "`); ok {
			name, _, _ := strings.Cut(rest, `"`)
			declared[name] = true
		}
	}
	if len(declared) == 0 {
		t.Fatal("no variables read from the harness")
	}
	return declared
}

func (c *checkout) terraformInputs() map[string]string {
	c.t.Helper()
	inputs := map[string]string{}
	lines := strings.Split(c.read("terraform-args"), "\n")
	for i, line := range lines {
		if line == "-var" && i+1 < len(lines) {
			name, value, _ := strings.Cut(lines[i+1], "=")
			inputs[name] = value
		}
	}
	for line := range strings.Lines(c.read("terraform-env")) {
		if rest, ok := strings.CutPrefix(line, "TF_VAR_"); ok {
			name, value, _ := strings.Cut(strings.TrimSpace(rest), "=")
			inputs[name] = value
		}
	}
	return inputs
}

func TestTenantTerraformPassesOnlyInputsTheHarnessHas(t *testing.T) {
	declared := harnessVariables(t)
	c := newTenant(t)
	if out, err := c.run("up-tenant.sh"); err != nil {
		t.Fatalf("up-tenant.sh: %v\n%s", err, out)
	}
	inputs := c.terraformInputs()
	for _, name := range slices.Sorted(maps.Keys(inputs)) {
		if !declared[name] {
			t.Errorf("%s is not a variable of the harness", name)
		}
	}
	for name, want := range map[string]string{
		"updater_image":          imageRegistry + "/release-verifier@" + digest("a"),
		"updater_image_registry": imageRegistry,
		"updater_feed_url":       "http://feed.test:8080/kind-test/acme",
		"updater_feed_cidrs":     `["10.0.0.9/32"]`,
		"updater_channel":        "dev", "updater_ring": "early",
		"updater_soak": "0s", "updater_minor_soak": "0s", "updater_watch_period": "30s",
	} {
		if inputs[name] != want {
			t.Errorf("%s = %q, want %q", name, inputs[name], want)
		}
	}
}

func TestDestroyNeedsNoFeedAndNoRelease(t *testing.T) {
	c := newTenant(t)
	c.write(".local-tenants/acme.auto.tfvars", "dataplane_domain = \"lakehouse.test\"\n")
	c.env = append(c.env, "TFVARS_FILE=", "RELEASE_VERSION=", "UPDATER_IMAGE=", "UPDATER_PINNED_ROOT=",
		"UPDATER_FEED_URL=", "UPDATER_FEED_CIDRS=", "S3_ENDPOINT=http://10.0.0.5:9000", "S3_BUCKET=b",
		"S3_ACCESS_KEY_ID=k", "S3_SECRET_ACCESS_KEY=s")
	out, err := c.run("tenant-tf.sh", "destroy")
	if err != nil {
		t.Fatalf("tenant-tf.sh destroy: %v\n%s", err, out)
	}
	if got := c.steps(); len(got) != 1 || !strings.HasPrefix(got[0], "terraform destroy ") {
		t.Errorf("steps = %q", got)
	}
	inputs := c.terraformInputs()
	for _, required := range []string{"release_version", "updater_pinned_root", "updater_feed_url", "updater_feed_cidrs", "updater_image"} {
		if inputs[required] == "" || inputs[required] == "[]" {
			t.Errorf("%s = %q, which Terraform refuses", required, inputs[required])
		}
	}
	if c.read(".local-tenants/acme.auto.tfvars") != "" {
		t.Error("the saved tfvars of a removed tenant are still there")
	}
}
