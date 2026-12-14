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

func runAdmitManifests(policyPath, libPath, manifestsPath, username string, out io.Writer) int {
	if username == "" {
		fmt.Fprintf(out, "vapcheck: -username is required with -admit-manifests\n")
		return 2
	}
	policy, err := loadPolicyWithLib(policyPath, libPath)
	if err != nil {
		fmt.Fprintf(out, "vapcheck: %v\n", err)
		return 2
	}
	docs, err := loadManifestDocs(manifestsPath)
	if err != nil {
		fmt.Fprintf(out, "vapcheck: %v\n", err)
		return 2
	}
	return evalManifestDocs(policy, docs, username, out)
}

func evalManifestDocs(p *policy, docs []map[string]any, username string, out io.Writer) int {
	matched, failed := 0, 0
	for _, doc := range docs {
		ok, fails := evalManifestDoc(p, doc, username, out)
		if !ok {
			continue
		}
		matched++
		failed += fails
	}
	if matched == 0 {
		fmt.Fprintf(out, "vapcheck %s: no matching manifests found\n", p.name)
		return 1
	}
	fmt.Fprintf(out, "vapcheck %s: %d manifests, %d operations failed\n", p.name, matched, failed)
	if failed > 0 {
		return 1
	}
	return 0
}

func evalManifestDoc(p *policy, doc map[string]any, username string, out io.Writer) (bool, int) {
	meta := parseManifestMeta(doc)
	probe := manifestCase(meta, "CREATE", username, doc, nil)
	if !p.coversRequest(probe) {
		return false, 0
	}
	ops := []*testCase{
		probe,
		manifestCase(meta, "UPDATE", username, doc, doc),
		manifestCase(meta, "DELETE", username, nil, doc),
	}
	failed := 0
	for _, c := range ops {
		got := p.evaluate(c)
		if !got.covered || len(got.denials) > 0 {
			failed++
			fmt.Fprintf(out, "FAIL  %s/%s (%s): %s\n", meta.kind, meta.name, c.Operation, got)
			continue
		}
		fmt.Fprintf(out, "PASS  %s/%s (%s): %s\n", meta.kind, meta.name, c.Operation, got)
	}
	return true, failed
}

func manifestCase(meta manifestMeta, op, username string, obj, oldObj any) *testCase {
	return &testCase{
		APIGroup:   meta.apiGroup,
		APIVersion: meta.apiVersion,
		Resource:   meta.resource,
		Kind:       meta.kind,
		Operation:  op,
		Namespace:  meta.namespace,
		Username:   username,
		Object:     obj,
		OldObject:  oldObj,
	}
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
