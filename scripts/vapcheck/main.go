// Command vapcheck evaluates the CEL in a rendered ValidatingAdmissionPolicy
// against fixed admission requests, so a rule that admits or denies the wrong
// pod fails the gate instead of a cluster.
//
//	helm template t charts/allodium-agent -n tenant-a \
//	  --show-only templates/spark-admission.yaml > policy.yaml
//	go run ./scripts/vapcheck -policy policy.yaml -cases scripts/vapcheck/testdata/default
//
// For each case file it checks the request against the policy's
// resourceRules (pods and their subresources), evaluates matchConditions (a
// request that matches none is not covered, so admitted), then the variables
// in order, then every validation. It prints one line per case and exits 1 if
// any case's result differs from the one the case expects.
//
// What it mirrors from Kubernetes: object, oldObject and request are dynamic
// maps, so a field the case leaves out is absent rather than empty and has()
// answers as it does in the API server; request.subResource is absent on a
// request for the pod itself; request.userInfo.extra is absent unless the
// case sets it, as for a token not bound to a pod; object is null on DELETE
// and oldObject on CREATE; an expression that errors denies the request, as
// failurePolicy Fail does; and the environment uses the CEL options the API
// server's base environment sets.
//
// What it doesn't: Kubernetes compiles against the OpenAPI schema, so it
// rejects a misspelled field at install time, where this sees only a missing
// key; and the Kubernetes CEL libraries (strings, lists, regex, quantity,
// authorizer and so on) are not loaded, so a policy that starts using one
// fails to compile here. The Spark policy uses only standard CEL. The
// binding's namespaceSelector and a request's namespace aren't modelled
// either; helm unittest pins the binding.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
)

func main() {
	policyPath := flag.String("policy", "", "rendered multi-document YAML holding one ValidatingAdmissionPolicy")
	libPath := flag.String("lib", "", "optional YAML file holding shared variables and validations")
	casesDir := flag.String("cases", "", "directory of *.yaml case files")
	admitManifests := flag.String("admit-manifests", "", "rendered multi-document YAML stream whose matching resources must be admitted for CREATE, UPDATE, and DELETE")
	username := flag.String("username", "", "request username for -admit-manifests")
	params := flag.String("params", "", "YAML file holding the policy's parameter object for -admit-manifests")
	asPods := flag.Bool("as-pods", false, "with -admit-manifests, evaluate the Pod each workload's controller would create, for CREATE and UPDATE")
	namespace := flag.String("namespace", "", "release namespace for -as-pods workloads that name none")
	accounts := flag.String("require-accounts", "", "YAML or JSON map keyed <namespace>/<ServiceAccount>; every account in -namespace must run at least one -as-pods Pod")
	flag.Parse()
	if *admitManifests != "" {
		os.Exit(runAdmitManifests(admitOptions{
			policyPath:       *policyPath,
			libPath:          *libPath,
			manifestsPath:    *admitManifests,
			paramsPath:       *params,
			accountsPath:     *accounts,
			username:         *username,
			releaseNamespace: *namespace,
			asPods:           *asPods,
		}, os.Stdout))
	}
	os.Exit(run(*policyPath, *libPath, *casesDir, os.Stdout))
}

// run returns the process exit code: 0 when every case gets the expected
// result, 1 when one doesn't, 2 when the policy or a case can't be loaded.
func run(policyPath, libPath, casesDir string, out io.Writer) int {
	policy, err := loadPolicyWithLib(policyPath, libPath)
	if err != nil {
		fmt.Fprintf(out, "vapcheck: %v\n", err)
		return 2
	}
	cases, err := loadCases(casesDir)
	if err != nil {
		fmt.Fprintf(out, "vapcheck: %v\n", err)
		return 2
	}
	failed := 0
	for _, c := range cases {
		got := policy.evaluate(c)
		if mismatch := c.Expect.check(got); mismatch != "" {
			failed++
			fmt.Fprintf(out, "FAIL  %s: %s\n", c.file, mismatch)
			continue
		}
		fmt.Fprintf(out, "PASS  %s: %s\n", c.file, got)
	}
	fmt.Fprintf(out, "vapcheck %s: %d cases, %d passed, %d failed\n",
		policy.name, len(cases), len(cases)-failed, failed)
	if failed > 0 {
		return 1
	}
	return 0
}
