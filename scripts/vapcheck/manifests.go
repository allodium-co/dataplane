package main

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"go.yaml.in/yaml/v3"
)

type manifestMeta struct {
	apiGroup   string
	apiVersion string
	resource   string
	kind       string
	name       string
	namespace  string
}

type admitOptions struct {
	policyPath       string
	libPath          string
	manifestsPath    string
	paramsPath       string
	accountsPath     string
	username         string
	releaseNamespace string
	asPods           bool
}

type admitRun struct {
	policy           *policy
	docs             []map[string]any
	params           any
	requiredAccounts []string
	username         string
	operations       []string
}

func runAdmitManifests(o admitOptions, out io.Writer) int {
	r, err := loadAdmitRun(o)
	if err != nil {
		fmt.Fprintf(out, "vapcheck: %v\n", err)
		return 2
	}
	return r.evaluate(out)
}

func loadAdmitRun(o admitOptions) (*admitRun, error) {
	if o.username == "" {
		return nil, errors.New("-username is required with -admit-manifests")
	}
	r := &admitRun{username: o.username, operations: []string{"CREATE", "UPDATE", "DELETE"}}
	var err error
	if r.policy, err = loadPolicyWithLib(o.policyPath, o.libPath); err != nil {
		return nil, err
	}
	if r.params, err = loadParams(o.paramsPath); err != nil {
		return nil, err
	}
	if r.requiredAccounts, err = loadRequiredAccounts(o.accountsPath, o.releaseNamespace); err != nil {
		return nil, err
	}
	if r.docs, err = loadManifestDocs(o.manifestsPath); err != nil {
		return nil, err
	}
	if o.asPods {
		r.operations = []string{"CREATE", "UPDATE"}
		r.docs, err = podsFromWorkloads(r.docs, o.releaseNamespace)
	}
	return r, err
}

func loadParams(path string) (any, error) {
	if path == "" {
		return nil, nil
	}
	docs, err := loadManifestDocs(path)
	if err != nil {
		return nil, err
	}
	if len(docs) != 1 {
		return nil, fmt.Errorf("%s: want one parameter object, got %d", path, len(docs))
	}
	return docs[0], nil
}

func (r *admitRun) evaluate(out io.Writer) int {
	matched, failed := 0, 0
	for _, doc := range r.docs {
		ok, fails := r.evaluateDoc(doc, out)
		if !ok {
			continue
		}
		matched++
		failed += fails
	}
	if matched == 0 {
		fmt.Fprintf(out, "vapcheck %s: no matching manifests found\n", r.policy.name)
		return 1
	}
	unused := reportUnusedAccounts(r.requiredAccounts, r.docs, out)
	fmt.Fprintf(out, "vapcheck %s: %d manifests, %d operations failed\n", r.policy.name, matched, failed)
	if failed+unused > 0 {
		return 1
	}
	return 0
}

func (r *admitRun) evaluateDoc(doc map[string]any, out io.Writer) (bool, int) {
	meta := parseManifestMeta(doc)
	if !r.policy.coversRequest(r.request(meta, "CREATE", doc)) {
		return false, 0
	}
	failed := 0
	for _, op := range r.operations {
		got := r.policy.evaluate(r.request(meta, op, doc))
		verdict := "PASS"
		if !got.covered || len(got.denials) > 0 {
			failed++
			verdict = "FAIL"
		}
		fmt.Fprintf(out, "%s  %s/%s (%s): %s\n", verdict, meta.kind, meta.name, op, got)
	}
	return true, failed
}

func (r *admitRun) request(meta manifestMeta, op string, doc map[string]any) *testCase {
	c := &testCase{
		APIGroup:   meta.apiGroup,
		APIVersion: meta.apiVersion,
		Resource:   meta.resource,
		Kind:       meta.kind,
		Operation:  op,
		Namespace:  meta.namespace,
		Username:   r.username,
		Params:     r.params,
	}
	if op != "DELETE" {
		c.Object = doc
	}
	if op != "CREATE" {
		c.OldObject = doc
	}
	return c
}

func loadManifestDocs(path string) ([]map[string]any, error) {
	raw, err := os.ReadFile(filepath.Clean(path))
	if err != nil {
		return nil, err
	}
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	var docs []map[string]any
	for {
		var doc map[string]any
		err := dec.Decode(&doc)
		if errors.Is(err, io.EOF) {
			return docs, nil
		}
		if err != nil {
			return nil, fmt.Errorf("%s: %w", path, err)
		}
		if len(doc) > 0 {
			docs = append(docs, doc)
		}
	}
}

func parseManifestMeta(doc map[string]any) manifestMeta {
	apiVersion, _ := doc["apiVersion"].(string)
	kind, _ := doc["kind"].(string)
	group, version := splitAPIVersion(apiVersion)
	name, ns := docMetadataNames(doc)
	return manifestMeta{
		apiGroup:   group,
		apiVersion: version,
		resource:   kindToResource(kind),
		kind:       kind,
		name:       name,
		namespace:  ns,
	}
}

func splitAPIVersion(apiVersion string) (string, string) {
	if group, version, ok := strings.Cut(apiVersion, "/"); ok {
		return group, version
	}
	return "", apiVersion
}

func docMetadataNames(doc map[string]any) (string, string) {
	md, ok := doc["metadata"].(map[string]any)
	if !ok {
		return "", ""
	}
	name, _ := md["name"].(string)
	ns, _ := md["namespace"].(string)
	return name, ns
}

func kindToResource(kind string) string {
	lower := strings.ToLower(kind)
	if strings.HasSuffix(lower, "y") {
		return strings.TrimSuffix(lower, "y") + "ies"
	}
	return lower + "s"
}
