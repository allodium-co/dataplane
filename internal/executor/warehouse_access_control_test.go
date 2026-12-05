package executor

import (
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// TestWarehouse_AccessControlOnCoordinator checks, in every auth mode and
// worker mode, that the coordinator runs Trino's "default" system access
// control, which refuses impersonation and allows everything else, and that it
// mounts the file where Trino reads it (etc/access-control.properties). It
// also checks that every config mount on any node refers to a key the
// ConfigMap actually has, so a renamed key cannot leave a pod mounting an
// empty file.
func TestWarehouse_AccessControlOnCoordinator(t *testing.T) {
	cfgs := map[string]Config{
		"auth off":    {Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds},
		"auth static": authCfg(),
		"auth uri":    authURICfg(),
	}
	for name, cfg := range cfgs {
		for _, mode := range []string{"", "static", "keda"} {
			t.Run(name+"/"+orDef(mode, "none"), func(t *testing.T) {
				e := newTestExecutor(cfg)
				auth, err := e.resolveWarehouseAuth()
				if err != nil {
					t.Fatal(err)
				}
				w := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: mode, WorkerHeapSizeGb: 2, WorkerMaxReplicas: 2}
				pre := whShortName(w.ID)
				data := configMapData(t, e.buildWhConfigMap(w, pre, pre+"-config", auth))

				// Exactly this one line: "allow-all" would permit impersonation,
				// and any other policy would make Trino a second policy store.
				if got := data["access-control.properties"]; got != "access-control.name=default\n" {
					t.Errorf("access-control.properties = %q, want exactly %q", got, "access-control.name=default\n")
				}

				coord := coordVolumeMounts(t, e.buildWhCoordDeployment(w, pre, pre+"-config", auth))
				var mountedAt []string
				for _, m := range coord {
					if m["subPath"] == "access-control.properties" {
						mountedAt = append(mountedAt, m["mountPath"].(string))
					}
				}
				if len(mountedAt) != 1 || mountedAt[0] != "/etc/trino/access-control.properties" {
					t.Errorf("coordinator mounts access-control.properties at %v, want [/etc/trino/access-control.properties]", mountedAt)
				}

				assertConfigMountsExist(t, "coordinator", coord, data)
				if mode != "" {
					worker := coordVolumeMounts(t, e.buildWhWorkerDeployment(w, pre, pre+"-config", auth))
					assertConfigMountsExist(t, "worker", worker, data)
				}
			})
		}
	}
}

func assertConfigMountsExist(t *testing.T, node string, mounts []map[string]any, data map[string]string) {
	t.Helper()
	for _, m := range mounts {
		if m["name"] != "config" {
			continue
		}
		sub, _ := m["subPath"].(string)
		if _, ok := data[sub]; !ok {
			t.Errorf("%s mounts ConfigMap key %q at %v, but the ConfigMap has no such key", node, sub, m["mountPath"])
		}
	}
}

// TestWarehouse_CatalogRunsAsTheQueryingUser checks, in every auth mode, that
// the lakehouse catalog runs with session=USER: Polaris then authorizes each
// query as its user, through the token the gateway passes as the extra
// credential, not as the Trino principal. The Trino principal holds no grants,
// so a catalog without the user session could read nothing at all.
func TestWarehouse_CatalogRunsAsTheQueryingUser(t *testing.T) {
	cfgs := map[string]Config{
		"auth off":    {Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds},
		"auth static": authCfg(),
		"auth uri":    authURICfg(),
	}
	for name, cfg := range cfgs {
		t.Run(name, func(t *testing.T) {
			e := newTestExecutor(cfg)
			auth, err := e.resolveWarehouseAuth()
			if err != nil {
				t.Fatal(err)
			}
			w := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
			pre := whShortName(w.ID)
			lakehouse := configMapData(t, e.buildWhConfigMap(w, pre, pre+"-config", auth))["lakehouse.properties"]
			if n := strings.Count(lakehouse, "iceberg.rest-catalog.session="); n != 1 || !strings.Contains(lakehouse, "\niceberg.rest-catalog.session=USER\n") {
				t.Errorf("lakehouse.properties must set iceberg.rest-catalog.session=USER exactly once:\n%s", lakehouse)
			}
			// A refresh near the token's expiry would replace the user's
			// token with the Trino principal's for the rest of the query.
			if n := strings.Count(lakehouse, "iceberg.rest-catalog.oauth2.token-refresh-enabled="); n != 1 ||
				!strings.Contains(lakehouse, "\niceberg.rest-catalog.oauth2.token-refresh-enabled=false\n") {
				t.Errorf("lakehouse.properties must set iceberg.rest-catalog.oauth2.token-refresh-enabled=false exactly once:\n%s", lakehouse)
			}
			if strings.Contains(lakehouse, "iceberg.rest-catalog.oauth2.token-exchange-enabled=false") {
				t.Errorf("lakehouse.properties turns token exchange off, which sends any refresh straight to the Trino principal's credentials:\n%s", lakehouse)
			}
		})
	}
}
