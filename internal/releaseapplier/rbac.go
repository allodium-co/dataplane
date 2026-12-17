package releaseapplier

import (
	"github.com/allodium-co/dataplane/internal/installconfig"
	"github.com/allodium-co/dataplane/internal/releaseverifier"
)

func UpdaterNamespaceRBACRules() []releaseverifier.PolicyRule {
	return []releaseverifier.PolicyRule{
		{
			APIGroups: []string{releaseverifier.APIGroup},
			Resources: []string{
				releaseverifier.ReleaseResource,
				releaseverifier.ImageAllowListResource,
				releaseverifier.ReleaseApprovalResource,
			},
			Verbs: []string{"get", "list", "watch"},
		},
		{
			APIGroups:     []string{""},
			Resources:     []string{"configmaps"},
			ResourceNames: []string{installconfig.ConfigMapName},
			Verbs:         []string{"get"},
		},
		{
			APIGroups: []string{releaseverifier.APIGroup},
			Resources: []string{PlatformStateResource},
			Verbs:     []string{"get", "list", "watch", "create"},
		},
		{
			APIGroups: []string{releaseverifier.APIGroup},
			Resources: []string{PlatformStateResource + "/status"},
			Verbs:     []string{"get", "update", "patch"},
		},
		{
			APIGroups: []string{""},
			Resources: []string{"events"},
			Verbs:     []string{"create"},
		},
	}
}

func PlatformNamespaceRBACRules() []releaseverifier.PolicyRule {
	manage := []string{"get", "list", "create", "patch", "delete"}
	return []releaseverifier.PolicyRule{
		{APIGroups: []string{"apps"}, Resources: []string{"deployments", "statefulsets"}, Verbs: manage},
		{APIGroups: []string{"batch"}, Resources: []string{"jobs", "cronjobs"}, Verbs: manage},
		{APIGroups: []string{""}, Resources: []string{"services", "configmaps"}, Verbs: manage},
		{APIGroups: []string{""}, Resources: []string{"persistentvolumeclaims"}, Verbs: []string{"get", "list", "create"}},
		{APIGroups: []string{"policy"}, Resources: []string{"poddisruptionbudgets"}, Verbs: manage},
		{APIGroups: []string{"networking.k8s.io"}, Resources: []string{"networkpolicies"}, Verbs: manage},
		{APIGroups: []string{""}, Resources: []string{"pods", "events"}, Verbs: []string{"list"}},
		{APIGroups: []string{"apps"}, Resources: []string{"replicasets"}, Verbs: []string{"list"}},
		{APIGroups: []string{releaseverifier.APIGroup}, Resources: []string{"clusterspecs"}, Verbs: []string{"list"}},
	}
}

func InstallWaitRBACRules() []releaseverifier.PolicyRule {
	return []releaseverifier.PolicyRule{{
		APIGroups:     []string{releaseverifier.APIGroup},
		Resources:     []string{PlatformStateResource},
		ResourceNames: []string{PlatformStateObjectName},
		Verbs:         []string{"get"},
	}}
}
