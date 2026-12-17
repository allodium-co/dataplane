package devrelease

import (
	"encoding/json"
	"reflect"
	"testing"
)

const approvalKubectlStub = `#!/usr/bin/env bash
case " $* " in
  *" get namespace ${FAKE_UPDATER_NS} "*) [ ! -f "$FAKE/has-updater" ] || echo "namespace/$FAKE_UPDATER_NS" ;;
  *" get crd releaseapprovals.lakehouse.allodium.dev "*) [ ! -f "$FAKE/has-crd" ] || echo crd ;;
  *" apply "*)
    echo "$*" >"$FAKE/apply"
    cat >"$FAKE/applied"
    [ ! -f "$FAKE/apply-is-refused" ] || { echo "ReleaseApproval spec is immutable once created" >&2; exit 1; } ;;
  *) echo "unexpected: kubectl $*" >&2; exit 1 ;;
esac
`

const devRoot = "state/allodium/dev-release/" + kubeContext + "/repo/metadata/1.root.json"

func approving(t *testing.T, present ...string) *checkout {
	t.Helper()
	c, _ := newPublishedCheckout(t, headTag, digest("a"))
	c.stub("kubectl", approvalKubectlStub)
	c.env = append(c.env, "FAKE_UPDATER_NS="+updaterNS)
	c.write(devRoot, stackRoot+"\n")
	for _, name := range present {
		c.write(name, "")
	}
	return c
}

func TestApproveApprovesExactlyTheReleaseThisStackSigned(t *testing.T) {
	c := approving(t, "has-updater", "has-crd")
	if out, err := c.run("dev-release.sh", "approve"); err != nil {
		t.Fatalf("dev-release.sh approve: %v\n%s", err, out)
	}
	want := object{
		"apiVersion": "lakehouse.allodium.dev/v1alpha1", "kind": "ReleaseApproval",
		"metadata": object{"name": "up-tenant-" + installed},
		"spec": object{
			"version": installed, "digest": digest("d"), "pinnedRootFingerprint": fingerprint(stackRoot), "reason": "make up-tenant",
		},
	}
	var got object
	if err := json.Unmarshal([]byte(c.read("applied")), &got); err != nil {
		t.Fatalf("decode the approval: %v", err)
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("it created %v, want %v", got, want)
	}
	if got, want := c.read("apply"), "--context "+kubeContext+" -n "+updaterNS+" apply -f -\n"; got != want {
		t.Errorf("it ran kubectl %s, want %s", got, want)
	}
}

func TestApproveSkipsATenantWithoutAnUpdater(t *testing.T) {
	for name, present := range map[string][]string{
		"no namespace": {"has-crd"}, "no CRD": {"has-updater"}, "neither": nil,
	} {
		t.Run(name, func(t *testing.T) {
			c := approving(t, present...)
			out, err := c.run("dev-release.sh", "approve")
			if err != nil {
				t.Fatalf("dev-release.sh approve: %v\n%s", err, out)
			}
			wantMentions(t, out, "has no updater yet")
			if got := c.read("applied"); got != "" {
				t.Errorf("it created %s", got)
			}
		})
	}
}

func TestApproveFailsWhenAnotherApprovalStandsInItsPlace(t *testing.T) {
	c := approving(t, "has-updater", "has-crd", "apply-is-refused")
	out, err := c.run("dev-release.sh", "approve")
	if err == nil {
		t.Fatalf("dev-release.sh approve succeeded:\n%s", out)
	}
	wantMentions(t, out, "immutable once created")
}

func TestApproveCreatesNothingWithoutTheStacksRoot(t *testing.T) {
	c := approving(t, "has-updater", "has-crd")
	c.remove(devRoot)
	if out, err := c.run("dev-release.sh", "approve"); err == nil {
		t.Fatalf("dev-release.sh approve succeeded:\n%s", out)
	}
	if got := c.read("applied"); got != "" {
		t.Errorf("it created %s", got)
	}
}
