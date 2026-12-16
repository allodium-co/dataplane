package main

import (
	"fmt"
	"io"
	"slices"
	"strings"
)

func loadRequiredAccounts(path, namespace string) ([]string, error) {
	if path == "" {
		return nil, nil
	}
	docs, err := loadManifestDocs(path)
	if err != nil {
		return nil, err
	}
	var accounts []string
	for _, doc := range docs {
		for account := range doc {
			if strings.HasPrefix(account, namespace+"/") {
				accounts = append(accounts, account)
			}
		}
	}
	if len(accounts) == 0 {
		return nil, fmt.Errorf("%s: no ServiceAccount in namespace %q", path, namespace)
	}
	slices.Sort(accounts)
	return accounts, nil
}

func reportUnusedAccounts(accounts []string, pods []map[string]any, out io.Writer) int {
	used := map[string]bool{}
	for _, pod := range pods {
		_, namespace := docMetadataNames(pod)
		name, _ := nestedMap(pod, "spec")["serviceAccountName"].(string)
		used[namespace+"/"+name] = true
	}
	unused := 0
	for _, account := range accounts {
		if !used[account] {
			unused++
			fmt.Fprintf(out, "FAIL  ServiceAccount %s: no rendered pod runs under it\n", account)
		}
	}
	return unused
}
