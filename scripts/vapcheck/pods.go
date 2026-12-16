package main

import (
	"fmt"
	"maps"
)

var podTemplatePaths = map[string][]string{
	"Pod":         {},
	"Deployment":  {"spec", "template"},
	"ReplicaSet":  {"spec", "template"},
	"StatefulSet": {"spec", "template"},
	"DaemonSet":   {"spec", "template"},
	"Job":         {"spec", "template"},
	"CronJob":     {"spec", "jobTemplate", "spec", "template"},
}

func podsFromWorkloads(docs []map[string]any, releaseNamespace string) ([]map[string]any, error) {
	var pods []map[string]any
	for _, doc := range docs {
		meta := parseManifestMeta(doc)
		path, createsPods := podTemplatePaths[meta.kind]
		if !createsPods {
			continue
		}
		if meta.namespace == "" {
			meta.namespace = releaseNamespace
		}
		pod, err := podFromTemplate(meta, nestedMap(doc, path...))
		if err != nil {
			return nil, err
		}
		pods = append(pods, pod)
	}
	return pods, nil
}

func podFromTemplate(workload manifestMeta, template map[string]any) (map[string]any, error) {
	if workload.namespace == "" {
		return nil, fmt.Errorf("%s/%s names no namespace: pass -namespace", workload.kind, workload.name)
	}
	spec := nestedMap(template, "spec")
	if len(spec) == 0 {
		return nil, fmt.Errorf("%s/%s has no pod spec", workload.kind, workload.name)
	}
	metadata := map[string]any{}
	maps.Copy(metadata, nestedMap(template, "metadata"))
	metadata["name"] = workload.name
	metadata["namespace"] = workload.namespace
	return map[string]any{
		"apiVersion": "v1",
		"kind":       "Pod",
		"metadata":   metadata,
		"spec":       spec,
	}, nil
}

func nestedMap(doc map[string]any, path ...string) map[string]any {
	for _, key := range path {
		doc, _ = doc[key].(map[string]any)
	}
	return doc
}
