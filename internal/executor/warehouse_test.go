package executor

import (
	"context"
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

// Golden JSON renderings of buildWhConfigMap, buildWhCoordDeployment,
// buildWhWorkerDeployment and buildWhScaledObject across representative specs:
// auth off, auth with a static JWKS and auth with a live JWKS URI; no workers,
// static workers and KEDA workers; catalog-only storage (the static key) and
// vended credentials. TestBuildWhResources_RenderUnchanged
// re-renders the same specs and asserts byte-identical JSON, so any change to a
// resource shipped to a customer cluster (path, name, label, body or field)
// shows up here and has to be made on purpose.
const (
	goldenNoauthNoworkersCm        = `{"apiVersion":"v1","data":{"access-control.properties":"access-control.name=opa\nopa.policy.uri=http://127.0.0.1:8181/v1/data/allodium/trino/allow\nopa.policy.batched-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batch\nopa.policy.row-filters-uri=http://127.0.0.1:8181/v1/data/allodium/trino/rowFilters\nopa.policy.batch-column-masking-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batchColumnMasks\nopa.identity.extra-credentials-keys=token\nopa.log-requests=false\nopa.log-responses=false\nopa.allow-permission-management-operations=true\n","config.properties":"coordinator=true\nnode-scheduler.include-coordinator=true\nhttp-server.http.port=8080\ndiscovery.uri=http://localhost:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\n","jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","lakehouse.properties":"connector.name=iceberg\niceberg.catalog.type=rest\niceberg.rest-catalog.uri=\niceberg.rest-catalog.warehouse=\niceberg.rest-catalog.security=OAUTH2\niceberg.rest-catalog.oauth2.credential=${ENV:TRINO_CATALOG_CREDENTIAL}\niceberg.rest-catalog.oauth2.scope=\niceberg.rest-catalog.session=USER\niceberg.rest-catalog.oauth2.token-refresh-enabled=false\niceberg.rest-catalog.oauth2.server-uri=/v1/oauth/tokens\nfs.native-s3.enabled=true\ns3.endpoint=\ns3.path-style-access=true\ns3.aws-access-key=${ENV:AWS_ACCESS_KEY_ID}\ns3.aws-secret-key=${ENV:AWS_SECRET_ACCESS_KEY}\ns3.region=us-east-1\niceberg.register-table-procedure.enabled=false\niceberg.add-files-procedure.enabled=false\n","log.properties":"io.trino=INFO\n","node.properties":"node.environment=production\nnode.id=trino-wh-abc12\n","opa-authz.rego":"\u003cembedded opa/system_authz.rego\u003e","opa-data.json":"{}","opa-policy.rego":"\u003cembedded opa/allodium.rego\u003e","tpch.properties":"connector.name=tpch\n"},"kind":"ConfigMap","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-config","namespace":"ns"}}`
	goldenNoauthNoworkersCoord     = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12","namespace":"ns"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"trino-warehouse","role":"coordinator","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"AWS_ACCESS_KEY_ID","valueFrom":{"secretKeyRef":{"key":"access-key","name":"object-store-credentials"}}},{"name":"AWS_SECRET_ACCESS_KEY","valueFrom":{"secretKeyRef":{"key":"secret-key","name":"object-store-credentials"}}},{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"},{"mountPath":"/etc/trino/access-control.properties","name":"config","subPath":"access-control.properties"}]},{"args":["run","--server","--addr=127.0.0.1:8181","--diagnostic-addr=0.0.0.0:8282","--log-level=error","--disable-telemetry","--authorization=basic","/etc/opa/policy/allodium.rego","/etc/opa/policy/system_authz.rego","/etc/opa/policy/data.json"],"image":"openpolicyagent/opa@sha256:12cecac5a174368f7d3f09d3a19d040ebe0c91d576e520335ae7a985a26e39d3","imagePullPolicy":"IfNotPresent","livenessProbe":{"failureThreshold":3,"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":10,"periodSeconds":20},"name":"opa","ports":[{"containerPort":8282,"name":"opa-diag","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":2,"periodSeconds":5},"resources":{"limits":{"cpu":"200m","memory":"256Mi"},"requests":{"cpu":"50m","memory":"128Mi"}},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsNonRoot":true},"volumeMounts":[{"mountPath":"/etc/opa/policy/allodium.rego","name":"config","subPath":"opa-policy.rego"},{"mountPath":"/etc/opa/policy/system_authz.rego","name":"config","subPath":"opa-authz.rego"},{"mountPath":"/etc/opa/policy/data.json","name":"config","subPath":"opa-data.json"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
	goldenNoauthStaticCm           = `{"apiVersion":"v1","data":{"access-control.properties":"access-control.name=opa\nopa.policy.uri=http://127.0.0.1:8181/v1/data/allodium/trino/allow\nopa.policy.batched-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batch\nopa.policy.row-filters-uri=http://127.0.0.1:8181/v1/data/allodium/trino/rowFilters\nopa.policy.batch-column-masking-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batchColumnMasks\nopa.identity.extra-credentials-keys=token\nopa.log-requests=false\nopa.log-responses=false\nopa.allow-permission-management-operations=true\n","config.properties":"coordinator=true\nnode-scheduler.include-coordinator=false\nhttp-server.http.port=8080\ndiscovery.uri=http://trino-wh-abc12:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\n","jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","lakehouse.properties":"connector.name=iceberg\niceberg.catalog.type=rest\niceberg.rest-catalog.uri=\niceberg.rest-catalog.warehouse=\niceberg.rest-catalog.security=OAUTH2\niceberg.rest-catalog.oauth2.credential=${ENV:TRINO_CATALOG_CREDENTIAL}\niceberg.rest-catalog.oauth2.scope=\niceberg.rest-catalog.session=USER\niceberg.rest-catalog.oauth2.token-refresh-enabled=false\niceberg.rest-catalog.oauth2.server-uri=/v1/oauth/tokens\nfs.native-s3.enabled=true\ns3.endpoint=\ns3.path-style-access=true\ns3.aws-access-key=${ENV:AWS_ACCESS_KEY_ID}\ns3.aws-secret-key=${ENV:AWS_SECRET_ACCESS_KEY}\ns3.region=us-east-1\niceberg.register-table-procedure.enabled=false\niceberg.add-files-procedure.enabled=false\n","log.properties":"io.trino=INFO\n","node.properties":"node.environment=production\nnode.id=trino-wh-abc12\n","opa-authz.rego":"\u003cembedded opa/system_authz.rego\u003e","opa-data.json":"{}","opa-policy.rego":"\u003cembedded opa/allodium.rego\u003e","tpch.properties":"connector.name=tpch\n","worker-config.properties":"coordinator=false\nhttp-server.http.port=8080\ndiscovery.uri=http://trino-wh-abc12:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\n","worker-jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","worker-node.properties":"node.environment=production\n"},"kind":"ConfigMap","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-config","namespace":"ns"}}`
	goldenNoauthStaticCoord        = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12","namespace":"ns"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"trino-warehouse","role":"coordinator","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"AWS_ACCESS_KEY_ID","valueFrom":{"secretKeyRef":{"key":"access-key","name":"object-store-credentials"}}},{"name":"AWS_SECRET_ACCESS_KEY","valueFrom":{"secretKeyRef":{"key":"secret-key","name":"object-store-credentials"}}},{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"},{"mountPath":"/etc/trino/access-control.properties","name":"config","subPath":"access-control.properties"}]},{"args":["run","--server","--addr=127.0.0.1:8181","--diagnostic-addr=0.0.0.0:8282","--log-level=error","--disable-telemetry","--authorization=basic","/etc/opa/policy/allodium.rego","/etc/opa/policy/system_authz.rego","/etc/opa/policy/data.json"],"image":"openpolicyagent/opa@sha256:12cecac5a174368f7d3f09d3a19d040ebe0c91d576e520335ae7a985a26e39d3","imagePullPolicy":"IfNotPresent","livenessProbe":{"failureThreshold":3,"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":10,"periodSeconds":20},"name":"opa","ports":[{"containerPort":8282,"name":"opa-diag","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":2,"periodSeconds":5},"resources":{"limits":{"cpu":"200m","memory":"256Mi"},"requests":{"cpu":"50m","memory":"128Mi"}},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsNonRoot":true},"volumeMounts":[{"mountPath":"/etc/opa/policy/allodium.rego","name":"config","subPath":"opa-policy.rego"},{"mountPath":"/etc/opa/policy/system_authz.rego","name":"config","subPath":"opa-authz.rego"},{"mountPath":"/etc/opa/policy/data.json","name":"config","subPath":"opa-data.json"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
	goldenNoauthStaticWorker       = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"worker","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-worker","namespace":"ns"},"spec":{"replicas":3,"selector":{"matchLabels":{"app":"trino-warehouse","role":"worker","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"worker","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"AWS_ACCESS_KEY_ID","valueFrom":{"secretKeyRef":{"key":"access-key","name":"object-store-credentials"}}},{"name":"AWS_SECRET_ACCESS_KEY","valueFrom":{"secretKeyRef":{"key":"secret-key","name":"object-store-credentials"}}},{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"worker-node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"worker-config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"worker-jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
	goldenNoauthKedaCm             = `{"apiVersion":"v1","data":{"access-control.properties":"access-control.name=opa\nopa.policy.uri=http://127.0.0.1:8181/v1/data/allodium/trino/allow\nopa.policy.batched-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batch\nopa.policy.row-filters-uri=http://127.0.0.1:8181/v1/data/allodium/trino/rowFilters\nopa.policy.batch-column-masking-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batchColumnMasks\nopa.identity.extra-credentials-keys=token\nopa.log-requests=false\nopa.log-responses=false\nopa.allow-permission-management-operations=true\n","config.properties":"coordinator=true\nnode-scheduler.include-coordinator=false\nhttp-server.http.port=8080\ndiscovery.uri=http://trino-wh-abc12:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\n","jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","lakehouse.properties":"connector.name=iceberg\niceberg.catalog.type=rest\niceberg.rest-catalog.uri=\niceberg.rest-catalog.warehouse=\niceberg.rest-catalog.security=OAUTH2\niceberg.rest-catalog.oauth2.credential=${ENV:TRINO_CATALOG_CREDENTIAL}\niceberg.rest-catalog.oauth2.scope=\niceberg.rest-catalog.session=USER\niceberg.rest-catalog.oauth2.token-refresh-enabled=false\niceberg.rest-catalog.oauth2.server-uri=/v1/oauth/tokens\nfs.native-s3.enabled=true\ns3.endpoint=\ns3.path-style-access=true\ns3.aws-access-key=${ENV:AWS_ACCESS_KEY_ID}\ns3.aws-secret-key=${ENV:AWS_SECRET_ACCESS_KEY}\ns3.region=us-east-1\niceberg.register-table-procedure.enabled=false\niceberg.add-files-procedure.enabled=false\n","log.properties":"io.trino=INFO\n","node.properties":"node.environment=production\nnode.id=trino-wh-abc12\n","opa-authz.rego":"\u003cembedded opa/system_authz.rego\u003e","opa-data.json":"{}","opa-policy.rego":"\u003cembedded opa/allodium.rego\u003e","tpch.properties":"connector.name=tpch\n","worker-config.properties":"coordinator=false\nhttp-server.http.port=8080\ndiscovery.uri=http://trino-wh-abc12:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\n","worker-jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","worker-node.properties":"node.environment=production\n"},"kind":"ConfigMap","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-config","namespace":"ns"}}`
	goldenNoauthKedaCoord          = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12","namespace":"ns"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"trino-warehouse","role":"coordinator","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"AWS_ACCESS_KEY_ID","valueFrom":{"secretKeyRef":{"key":"access-key","name":"object-store-credentials"}}},{"name":"AWS_SECRET_ACCESS_KEY","valueFrom":{"secretKeyRef":{"key":"secret-key","name":"object-store-credentials"}}},{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"},{"mountPath":"/etc/trino/access-control.properties","name":"config","subPath":"access-control.properties"}]},{"args":["run","--server","--addr=127.0.0.1:8181","--diagnostic-addr=0.0.0.0:8282","--log-level=error","--disable-telemetry","--authorization=basic","/etc/opa/policy/allodium.rego","/etc/opa/policy/system_authz.rego","/etc/opa/policy/data.json"],"image":"openpolicyagent/opa@sha256:12cecac5a174368f7d3f09d3a19d040ebe0c91d576e520335ae7a985a26e39d3","imagePullPolicy":"IfNotPresent","livenessProbe":{"failureThreshold":3,"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":10,"periodSeconds":20},"name":"opa","ports":[{"containerPort":8282,"name":"opa-diag","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":2,"periodSeconds":5},"resources":{"limits":{"cpu":"200m","memory":"256Mi"},"requests":{"cpu":"50m","memory":"128Mi"}},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsNonRoot":true},"volumeMounts":[{"mountPath":"/etc/opa/policy/allodium.rego","name":"config","subPath":"opa-policy.rego"},{"mountPath":"/etc/opa/policy/system_authz.rego","name":"config","subPath":"opa-authz.rego"},{"mountPath":"/etc/opa/policy/data.json","name":"config","subPath":"opa-data.json"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
	goldenNoauthKedaWorker         = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"worker","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-worker","namespace":"ns"},"spec":{"replicas":0,"selector":{"matchLabels":{"app":"trino-warehouse","role":"worker","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"worker","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"AWS_ACCESS_KEY_ID","valueFrom":{"secretKeyRef":{"key":"access-key","name":"object-store-credentials"}}},{"name":"AWS_SECRET_ACCESS_KEY","valueFrom":{"secretKeyRef":{"key":"secret-key","name":"object-store-credentials"}}},{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"worker-node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"worker-config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"worker-jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
	goldenNoauthKedaScaledobject   = `{"apiVersion":"keda.sh/v1alpha1","kind":"ScaledObject","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-worker-scaler","namespace":"ns"},"spec":{"cooldownPeriod":300,"maxReplicaCount":3,"minReplicaCount":1,"pollingInterval":15,"scaleTargetRef":{"apiVersion":"apps/v1","kind":"Deployment","name":"trino-wh-abc12-worker"},"triggers":[{"metadata":{"metricName":"trino_active_queries_total","query":"trino_active_queries_total{warehouse_id=\"wh-abc12345\"}","serverAddress":"http://prometheus.ns.svc.cluster.local:9090","threshold":"1"},"type":"prometheus"}]}}`
	goldenAuthstaticNoworkersCm    = `{"apiVersion":"v1","data":{"access-control.properties":"access-control.name=opa\nopa.policy.uri=http://127.0.0.1:8181/v1/data/allodium/trino/allow\nopa.policy.batched-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batch\nopa.policy.row-filters-uri=http://127.0.0.1:8181/v1/data/allodium/trino/rowFilters\nopa.policy.batch-column-masking-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batchColumnMasks\nopa.identity.extra-credentials-keys=token\nopa.log-requests=false\nopa.log-responses=false\nopa.allow-permission-management-operations=true\n","config.properties":"coordinator=true\nnode-scheduler.include-coordinator=true\nhttp-server.http.port=8080\ndiscovery.uri=http://localhost:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\nhttp-server.authentication.jwt.key-file=/etc/trino/jwt/${KID}.pem\nhttp-server.authentication.jwt.principal-field=preferred_username\nhttp-server.authentication.jwt.required-audience=trino-tenant-a\nhttp-server.authentication.jwt.required-issuer=https://kc/realms/tenant-a\nhttp-server.authentication.type=JWT\ninternal-communication.shared-secret=${ENV:TRINO_INTERNAL_SHARED_SECRET}\n","jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","k1.pem":"-----BEGIN PUBLIC KEY-----\nMB0wDQYJKoZIhvcNAQEBBQADDAAwCQICabcCAwEAAQ==\n-----END PUBLIC KEY-----\n","lakehouse.properties":"connector.name=iceberg\niceberg.catalog.type=rest\niceberg.rest-catalog.uri=\niceberg.rest-catalog.warehouse=\niceberg.rest-catalog.security=OAUTH2\niceberg.rest-catalog.oauth2.credential=${ENV:TRINO_CATALOG_CREDENTIAL}\niceberg.rest-catalog.oauth2.scope=\niceberg.rest-catalog.session=USER\niceberg.rest-catalog.oauth2.token-refresh-enabled=false\niceberg.rest-catalog.oauth2.server-uri=/v1/oauth/tokens\nfs.native-s3.enabled=true\ns3.endpoint=\ns3.path-style-access=true\ns3.aws-access-key=${ENV:AWS_ACCESS_KEY_ID}\ns3.aws-secret-key=${ENV:AWS_SECRET_ACCESS_KEY}\ns3.region=us-east-1\niceberg.register-table-procedure.enabled=false\niceberg.add-files-procedure.enabled=false\n","log.properties":"io.trino=INFO\n","node.properties":"node.environment=production\nnode.id=trino-wh-abc12\n","opa-authz.rego":"\u003cembedded opa/system_authz.rego\u003e","opa-data.json":"{\"identity\":{\"issuer\":\"https://kc/realms/tenant-a\",\"audience\":\"trino-tenant-a\",\"keys\":{\"k1\":\"-----BEGIN PUBLIC KEY-----\\nMB0wDQYJKoZIhvcNAQEBBQADDAAwCQICabcCAwEAAQ==\\n-----END PUBLIC KEY-----\\n\"}}}","opa-policy.rego":"\u003cembedded opa/allodium.rego\u003e","tpch.properties":"connector.name=tpch\n"},"kind":"ConfigMap","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-config","namespace":"allodium-dataplane-compute"}}`
	goldenAuthstaticNoworkersCoord = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12","namespace":"allodium-dataplane-compute"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"trino-warehouse","role":"coordinator","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"AWS_ACCESS_KEY_ID","valueFrom":{"secretKeyRef":{"key":"access-key","name":"object-store-credentials"}}},{"name":"AWS_SECRET_ACCESS_KEY","valueFrom":{"secretKeyRef":{"key":"secret-key","name":"object-store-credentials"}}},{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}},{"name":"TRINO_INTERNAL_SHARED_SECRET","valueFrom":{"secretKeyRef":{"key":"internal-key","name":"agent-trino-internal"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"},{"mountPath":"/etc/trino/access-control.properties","name":"config","subPath":"access-control.properties"},{"mountPath":"/etc/trino/jwt/k1.pem","name":"config","subPath":"k1.pem"}]},{"args":["run","--server","--addr=127.0.0.1:8181","--diagnostic-addr=0.0.0.0:8282","--log-level=error","--disable-telemetry","--authorization=basic","/etc/opa/policy/allodium.rego","/etc/opa/policy/system_authz.rego","/etc/opa/policy/data.json"],"image":"openpolicyagent/opa@sha256:12cecac5a174368f7d3f09d3a19d040ebe0c91d576e520335ae7a985a26e39d3","imagePullPolicy":"IfNotPresent","livenessProbe":{"failureThreshold":3,"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":10,"periodSeconds":20},"name":"opa","ports":[{"containerPort":8282,"name":"opa-diag","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":2,"periodSeconds":5},"resources":{"limits":{"cpu":"200m","memory":"256Mi"},"requests":{"cpu":"50m","memory":"128Mi"}},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsNonRoot":true},"volumeMounts":[{"mountPath":"/etc/opa/policy/allodium.rego","name":"config","subPath":"opa-policy.rego"},{"mountPath":"/etc/opa/policy/system_authz.rego","name":"config","subPath":"opa-authz.rego"},{"mountPath":"/etc/opa/policy/data.json","name":"config","subPath":"opa-data.json"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
	goldenAuthuriStaticCm          = `{"apiVersion":"v1","data":{"access-control.properties":"access-control.name=opa\nopa.policy.uri=http://127.0.0.1:8181/v1/data/allodium/trino/allow\nopa.policy.batched-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batch\nopa.policy.row-filters-uri=http://127.0.0.1:8181/v1/data/allodium/trino/rowFilters\nopa.policy.batch-column-masking-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batchColumnMasks\nopa.identity.extra-credentials-keys=token\nopa.log-requests=false\nopa.log-responses=false\nopa.allow-permission-management-operations=true\n","config.properties":"coordinator=true\nnode-scheduler.include-coordinator=false\nhttp-server.http.port=8080\ndiscovery.uri=http://trino-wh-abc12:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\nhttp-server.authentication.jwt.key-file=https://kc/realms/tenant-a/protocol/openid-connect/certs\nhttp-server.authentication.jwt.principal-field=preferred_username\nhttp-server.authentication.jwt.required-audience=trino-tenant-a\nhttp-server.authentication.jwt.required-issuer=https://kc/realms/tenant-a\nhttp-server.authentication.type=JWT\ninternal-communication.shared-secret=${ENV:TRINO_INTERNAL_SHARED_SECRET}\n","jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","lakehouse.properties":"connector.name=iceberg\niceberg.catalog.type=rest\niceberg.rest-catalog.uri=\niceberg.rest-catalog.warehouse=\niceberg.rest-catalog.security=OAUTH2\niceberg.rest-catalog.oauth2.credential=${ENV:TRINO_CATALOG_CREDENTIAL}\niceberg.rest-catalog.oauth2.scope=\niceberg.rest-catalog.session=USER\niceberg.rest-catalog.oauth2.token-refresh-enabled=false\niceberg.rest-catalog.oauth2.server-uri=/v1/oauth/tokens\nfs.native-s3.enabled=true\ns3.endpoint=\ns3.path-style-access=true\ns3.aws-access-key=${ENV:AWS_ACCESS_KEY_ID}\ns3.aws-secret-key=${ENV:AWS_SECRET_ACCESS_KEY}\ns3.region=us-east-1\niceberg.register-table-procedure.enabled=false\niceberg.add-files-procedure.enabled=false\n","log.properties":"io.trino=INFO\n","node.properties":"node.environment=production\nnode.id=trino-wh-abc12\n","opa-authz.rego":"\u003cembedded opa/system_authz.rego\u003e","opa-data.json":"{\"identity\":{\"issuer\":\"https://kc/realms/tenant-a\",\"audience\":\"trino-tenant-a\",\"jwksUri\":\"https://kc/realms/tenant-a/protocol/openid-connect/certs\"}}","opa-policy.rego":"\u003cembedded opa/allodium.rego\u003e","tpch.properties":"connector.name=tpch\n","worker-config.properties":"coordinator=false\nhttp-server.http.port=8080\ndiscovery.uri=http://trino-wh-abc12:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\ninternal-communication.shared-secret=${ENV:TRINO_INTERNAL_SHARED_SECRET}\n","worker-jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","worker-node.properties":"node.environment=production\n"},"kind":"ConfigMap","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-config","namespace":"allodium-dataplane-compute"}}`
	goldenAuthuriStaticCoord       = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12","namespace":"allodium-dataplane-compute"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"trino-warehouse","role":"coordinator","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"AWS_ACCESS_KEY_ID","valueFrom":{"secretKeyRef":{"key":"access-key","name":"object-store-credentials"}}},{"name":"AWS_SECRET_ACCESS_KEY","valueFrom":{"secretKeyRef":{"key":"secret-key","name":"object-store-credentials"}}},{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}},{"name":"TRINO_INTERNAL_SHARED_SECRET","valueFrom":{"secretKeyRef":{"key":"internal-key","name":"agent-trino-internal"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"},{"mountPath":"/etc/trino/access-control.properties","name":"config","subPath":"access-control.properties"}]},{"args":["run","--server","--addr=127.0.0.1:8181","--diagnostic-addr=0.0.0.0:8282","--log-level=error","--disable-telemetry","--authorization=basic","/etc/opa/policy/allodium.rego","/etc/opa/policy/system_authz.rego","/etc/opa/policy/data.json"],"image":"openpolicyagent/opa@sha256:12cecac5a174368f7d3f09d3a19d040ebe0c91d576e520335ae7a985a26e39d3","imagePullPolicy":"IfNotPresent","livenessProbe":{"failureThreshold":3,"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":10,"periodSeconds":20},"name":"opa","ports":[{"containerPort":8282,"name":"opa-diag","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":2,"periodSeconds":5},"resources":{"limits":{"cpu":"200m","memory":"256Mi"},"requests":{"cpu":"50m","memory":"128Mi"}},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsNonRoot":true},"volumeMounts":[{"mountPath":"/etc/opa/policy/allodium.rego","name":"config","subPath":"opa-policy.rego"},{"mountPath":"/etc/opa/policy/system_authz.rego","name":"config","subPath":"opa-authz.rego"},{"mountPath":"/etc/opa/policy/data.json","name":"config","subPath":"opa-data.json"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
	goldenAuthuriStaticWorker      = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"worker","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-worker","namespace":"allodium-dataplane-compute"},"spec":{"replicas":3,"selector":{"matchLabels":{"app":"trino-warehouse","role":"worker","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"worker","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"AWS_ACCESS_KEY_ID","valueFrom":{"secretKeyRef":{"key":"access-key","name":"object-store-credentials"}}},{"name":"AWS_SECRET_ACCESS_KEY","valueFrom":{"secretKeyRef":{"key":"secret-key","name":"object-store-credentials"}}},{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}},{"name":"TRINO_INTERNAL_SHARED_SECRET","valueFrom":{"secretKeyRef":{"key":"internal-key","name":"agent-trino-internal"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"worker-node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"worker-config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"worker-jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
	goldenVendedStaticCm           = `{"apiVersion":"v1","data":{"access-control.properties":"access-control.name=opa\nopa.policy.uri=http://127.0.0.1:8181/v1/data/allodium/trino/allow\nopa.policy.batched-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batch\nopa.policy.row-filters-uri=http://127.0.0.1:8181/v1/data/allodium/trino/rowFilters\nopa.policy.batch-column-masking-uri=http://127.0.0.1:8181/v1/data/allodium/trino/batchColumnMasks\nopa.identity.extra-credentials-keys=token\nopa.log-requests=false\nopa.log-responses=false\nopa.allow-permission-management-operations=true\n","config.properties":"coordinator=true\nnode-scheduler.include-coordinator=false\nhttp-server.http.port=8080\ndiscovery.uri=http://trino-wh-abc12:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\n","jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","lakehouse.properties":"connector.name=iceberg\niceberg.catalog.type=rest\niceberg.rest-catalog.uri=\niceberg.rest-catalog.warehouse=\niceberg.rest-catalog.security=OAUTH2\niceberg.rest-catalog.oauth2.credential=${ENV:TRINO_CATALOG_CREDENTIAL}\niceberg.rest-catalog.oauth2.scope=\niceberg.rest-catalog.session=USER\niceberg.rest-catalog.oauth2.token-refresh-enabled=false\niceberg.rest-catalog.oauth2.server-uri=/v1/oauth/tokens\niceberg.rest-catalog.vended-credentials-enabled=true\nfs.native-s3.enabled=true\ns3.endpoint=\ns3.path-style-access=true\ns3.region=us-east-1\niceberg.metadata-cache.enabled=false\nfs.cache.enabled=false\niceberg.parquet-footer-cache.type=NONE\niceberg.register-table-procedure.enabled=false\niceberg.add-files-procedure.enabled=false\n","log.properties":"io.trino=INFO\n","node.properties":"node.environment=production\nnode.id=trino-wh-abc12\n","opa-authz.rego":"\u003cembedded opa/system_authz.rego\u003e","opa-data.json":"{}","opa-policy.rego":"\u003cembedded opa/allodium.rego\u003e","tpch.properties":"connector.name=tpch\n","worker-config.properties":"coordinator=false\nhttp-server.http.port=8080\ndiscovery.uri=http://trino-wh-abc12:8080\nhttp-server.process-forwarded=true\nquery.max-memory-per-node=768MB\nmemory.heap-headroom-per-node=512MB\n","worker-jvm.config":"-server\n-Xmx2G\n-XX:InitialRAMPercentage=80\n-XX:MaxRAMPercentage=80\n-XX:+UseG1GC\n-XX:G1HeapRegionSize=32M\n-XX:+ExplicitGCInvokesConcurrent\n-XX:+HeapDumpOnOutOfMemoryError\n-XX:+ExitOnOutOfMemoryError\n-Djdk.attach.allowAttachSelf=true\n","worker-node.properties":"node.environment=production\n"},"kind":"ConfigMap","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-config","namespace":"ns"}}`
	goldenVendedStaticCoord        = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12","namespace":"ns"},"spec":{"replicas":1,"selector":{"matchLabels":{"app":"trino-warehouse","role":"coordinator","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"coordinator","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"},{"mountPath":"/etc/trino/access-control.properties","name":"config","subPath":"access-control.properties"}]},{"args":["run","--server","--addr=127.0.0.1:8181","--diagnostic-addr=0.0.0.0:8282","--log-level=error","--disable-telemetry","--authorization=basic","/etc/opa/policy/allodium.rego","/etc/opa/policy/system_authz.rego","/etc/opa/policy/data.json"],"image":"openpolicyagent/opa@sha256:12cecac5a174368f7d3f09d3a19d040ebe0c91d576e520335ae7a985a26e39d3","imagePullPolicy":"IfNotPresent","livenessProbe":{"failureThreshold":3,"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":10,"periodSeconds":20},"name":"opa","ports":[{"containerPort":8282,"name":"opa-diag","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/health","port":"opa-diag"},"initialDelaySeconds":2,"periodSeconds":5},"resources":{"limits":{"cpu":"200m","memory":"256Mi"},"requests":{"cpu":"50m","memory":"128Mi"}},"securityContext":{"allowPrivilegeEscalation":false,"capabilities":{"drop":["ALL"]},"readOnlyRootFilesystem":true,"runAsNonRoot":true},"volumeMounts":[{"mountPath":"/etc/opa/policy/allodium.rego","name":"config","subPath":"opa-policy.rego"},{"mountPath":"/etc/opa/policy/system_authz.rego","name":"config","subPath":"opa-authz.rego"},{"mountPath":"/etc/opa/policy/data.json","name":"config","subPath":"opa-data.json"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
	goldenVendedStaticWorker       = `{"apiVersion":"apps/v1","kind":"Deployment","metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"worker","warehouse-id":"wh-abc12345"},"name":"trino-wh-abc12-worker","namespace":"ns"},"spec":{"replicas":3,"selector":{"matchLabels":{"app":"trino-warehouse","role":"worker","warehouse-id":"wh-abc12345"}},"template":{"metadata":{"labels":{"app":"trino-warehouse","managed-by":"platform-agent","role":"worker","warehouse-id":"wh-abc12345"}},"spec":{"containers":[{"env":[{"name":"TRINO_CATALOG_CREDENTIAL","valueFrom":{"secretKeyRef":{"key":"trino-key","name":"polaris-catalog-credentials"}}}],"image":"trino:test","imagePullPolicy":"IfNotPresent","livenessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":30,"periodSeconds":20},"name":"trino","ports":[{"containerPort":8080,"name":"http","protocol":"TCP"}],"readinessProbe":{"httpGet":{"path":"/v1/info","port":"http"},"initialDelaySeconds":20,"periodSeconds":10},"resources":{"limits":{"cpu":"1","memory":"3072Mi"},"requests":{"cpu":"1","memory":"2560Mi"}},"volumeMounts":[{"mountPath":"/etc/trino/node.properties","name":"config","subPath":"worker-node.properties"},{"mountPath":"/etc/trino/config.properties","name":"config","subPath":"worker-config.properties"},{"mountPath":"/etc/trino/jvm.config","name":"config","subPath":"worker-jvm.config"},{"mountPath":"/etc/trino/log.properties","name":"config","subPath":"log.properties"},{"mountPath":"/etc/trino/catalog/tpch.properties","name":"config","subPath":"tpch.properties"},{"mountPath":"/etc/trino/catalog/lakehouse.properties","name":"config","subPath":"lakehouse.properties"}]}],"volumes":[{"configMap":{"name":"trino-wh-abc12-config"},"name":"config"}]}}}}`
)

// TestBuildWhResources_RenderUnchanged pins the rendered k8s resources against
// the golden consts above.
func TestBuildWhResources_RenderUnchanged(t *testing.T) {
	cfgNoAuth := Config{Namespace: "ns", TrinoImage: "trino:test", S3Region: "us-east-1", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds}
	cfgAuthStatic := authCfg()
	cfgAuthURI := authURICfg()
	cfgVended := cfgNoAuth
	cfgVended.WarehouseVendedCredentials = true

	cases := []struct {
		name       string
		cfg        Config
		spec       domain.WarehouseSpec
		wantCM     string
		wantCoord  string
		wantWorker string // "" when the spec has no workers
		wantScaled string // "" when the spec is not keda
	}{
		{
			name: "noauth_noworkers", cfg: cfgNoAuth,
			spec:   domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2},
			wantCM: goldenNoauthNoworkersCm, wantCoord: goldenNoauthNoworkersCoord,
		},
		{
			name: "noauth_static", cfg: cfgNoAuth,
			spec:   domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: "static", WorkerHeapSizeGb: 2, WorkerMaxReplicas: 3},
			wantCM: goldenNoauthStaticCm, wantCoord: goldenNoauthStaticCoord, wantWorker: goldenNoauthStaticWorker,
		},
		{
			name: "noauth_keda", cfg: cfgNoAuth,
			spec:   domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: "keda", WorkerHeapSizeGb: 2, WorkerMinReplicas: 1, WorkerMaxReplicas: 3},
			wantCM: goldenNoauthKedaCm, wantCoord: goldenNoauthKedaCoord, wantWorker: goldenNoauthKedaWorker,
			wantScaled: goldenNoauthKedaScaledobject,
		},
		{
			name: "authstatic_noworkers", cfg: cfgAuthStatic,
			spec:   domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2},
			wantCM: goldenAuthstaticNoworkersCm, wantCoord: goldenAuthstaticNoworkersCoord,
		},
		{
			name: "authuri_static", cfg: cfgAuthURI,
			spec:   domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: "static", WorkerHeapSizeGb: 2, WorkerMaxReplicas: 3},
			wantCM: goldenAuthuriStaticCm, wantCoord: goldenAuthuriStaticCoord, wantWorker: goldenAuthuriStaticWorker,
		},
		{
			name: "vended_static", cfg: cfgVended,
			spec:   domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: "static", WorkerHeapSizeGb: 2, WorkerMaxReplicas: 3},
			wantCM: goldenVendedStaticCm, wantCoord: goldenVendedStaticCoord, wantWorker: goldenVendedStaticWorker,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			e := newTestExecutor(tc.cfg)
			auth, err := e.resolveWarehouseAuth()
			if err != nil {
				t.Fatal(err)
			}
			pre := whShortName(tc.spec.ID)
			cmName := pre + "-config"

			cmB, err := json.Marshal(withGoldenOPAPolicy(t, e.buildWhConfigMap(tc.spec, pre, cmName, auth)))
			if err != nil {
				t.Fatal(err)
			}
			if string(cmB) != tc.wantCM {
				t.Errorf("configmap JSON changed:\ngot:  %s\nwant: %s", cmB, tc.wantCM)
			}

			coordB, err := json.Marshal(e.buildWhCoordDeployment(tc.spec, pre, cmName, auth))
			if err != nil {
				t.Fatal(err)
			}
			if string(coordB) != tc.wantCoord {
				t.Errorf("coordinator deployment JSON changed:\ngot:  %s\nwant: %s", coordB, tc.wantCoord)
			}

			if tc.wantWorker != "" {
				workerB, err := json.Marshal(e.buildWhWorkerDeployment(tc.spec, pre, cmName, auth))
				if err != nil {
					t.Fatal(err)
				}
				if string(workerB) != tc.wantWorker {
					t.Errorf("worker deployment JSON changed:\ngot:  %s\nwant: %s", workerB, tc.wantWorker)
				}
			}

			if tc.wantScaled != "" {
				soB, err := json.Marshal(e.buildWhScaledObject(tc.spec, pre))
				if err != nil {
					t.Fatal(err)
				}
				if string(soB) != tc.wantScaled {
					t.Errorf("scaledobject JSON changed:\ngot:  %s\nwant: %s", soB, tc.wantScaled)
				}
			}
		})
	}
}

// goldenOPAPolicies stands in, by ConfigMap key, for the embedded OPA
// policies in the golden ConfigMaps. The policies have their own tests and
// change on their own; what the goldens pin is that the ConfigMap carries
// each under its key, and TestWarehouse_AccessControlOnCoordinator checks the
// bytes are the embedded files verbatim.
var goldenOPAPolicies = map[string]struct{ embedded, standIn string }{
	whOPAPolicyKey: {whOPAPolicy, "<embedded opa/allodium.rego>"},
	whOPAAuthzKey:  {whOPAAuthzPolicy, "<embedded opa/system_authz.rego>"},
}

// withGoldenOPAPolicy returns a copy of a rendered warehouse ConfigMap whose
// policy entries, which must be the embedded policies, are their stand-ins.
func withGoldenOPAPolicy(t *testing.T, cm map[string]any) map[string]any {
	t.Helper()
	data := maps.Clone(configMapData(t, cm))
	for key, p := range goldenOPAPolicies {
		if data[key] != p.embedded {
			t.Errorf("ConfigMap %s is not the embedded policy:\n%s", key, data[key])
		}
		data[key] = p.standIn
	}
	out := maps.Clone(cm)
	out["data"] = data
	return out
}

// TestCreateWarehouseResources exercises createWarehouseResources (and its
// applyWarehouseWorkers tail) across every WorkerMode and both auth states,
// and asserts each step's error is wrapped with the documented prefix.
func TestCreateWarehouseResources(t *testing.T) {
	baseSpec := func(workerMode string) domain.WarehouseSpec {
		s := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2}
		s.WorkerMode = workerMode
		if workerMode != "" {
			s.WorkerHeapSizeGb = 2
			s.WorkerMaxReplicas = 3
			if workerMode == "keda" {
				s.WorkerMinReplicas = 1
			}
		}
		return s
	}

	t.Run("worker mode variations, no auth", func(t *testing.T) {
		for _, mode := range []string{"", "static", "keda"} {
			name := mode
			if name == "" {
				name = "none"
			}
			t.Run(name, func(t *testing.T) {
				fake := &fakeK8s{postDefault: http.StatusCreated}
				e := newWithClient(Config{Namespace: "ns"}, fake)
				if err := e.createWarehouseResources(context.Background(), baseSpec(mode), warehouseAuth{}); err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				wantPosts := 3 // configmap, service, coordinator
				if mode == "static" || mode == "keda" {
					wantPosts++
				}
				if mode == "keda" {
					wantPosts++
				}
				if len(fake.posts) != wantPosts {
					t.Errorf("posts = %v, want %d calls", fake.posts, wantPosts)
				}
			})
		}
	})

	t.Run("auth enabled posts the same resources and reads nothing", func(t *testing.T) {
		fake := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}, postDefault: http.StatusCreated}
		e := newWithClient(authCfg(), fake)
		auth, err := e.resolveWarehouseAuth()
		if err != nil {
			t.Fatal(err)
		}
		if err := e.createWarehouseResources(context.Background(), baseSpec(""), auth); err != nil {
			t.Fatalf("unexpected error: %v", err)
		}
		if len(fake.gets) != 0 {
			t.Errorf("creating a warehouse must not GET anything, got %v", fake.gets)
		}
		ns := authCfg().Namespace
		want := []string{
			"/api/v1/namespaces/" + ns + "/configmaps",
			"/api/v1/namespaces/" + ns + "/services",
			"/apis/apps/v1/namespaces/" + ns + "/deployments",
		}
		if strings.Join(fake.posts, "\n") != strings.Join(want, "\n") {
			t.Errorf("posts = %v, want %v", fake.posts, want)
		}
	})

	t.Run("step error wrapping", func(t *testing.T) {
		tests := []struct {
			name       string
			workerMode string
			failAt     int // 0-based POST call index to fail (>=400, non-409)
			authOn     bool
			wantPrefix string
		}{
			{"configmap", "", 0, false, "configmap: "},
			{"service", "", 1, false, "service: "},
			{"coordinator", "", 2, false, "coordinator: "},
			{"coordinator with auth", "", 2, true, "coordinator: "},
			{"worker", "static", 3, false, "worker: "},
			{"scaledobject", "keda", 4, false, "scaledobject: "},
		}
		for _, tc := range tests {
			t.Run(tc.name, func(t *testing.T) {
				var cfg Config
				var auth warehouseAuth
				fake := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}}
				if tc.authOn {
					cfg = authCfg()
					e := newWithClient(cfg, fake)
					var err error
					auth, err = e.resolveWarehouseAuth()
					if err != nil {
						t.Fatal(err)
					}
				} else {
					cfg = Config{Namespace: "ns"}
				}
				seq := make([]fakePostResp, tc.failAt+1)
				for i := range seq {
					seq[i] = fakePostResp{status: http.StatusCreated}
				}
				seq[tc.failAt] = fakePostResp{status: http.StatusInternalServerError}
				fake.postSeq = seq
				e := newWithClient(cfg, fake)
				err := e.createWarehouseResources(context.Background(), baseSpec(tc.workerMode), auth)
				if err == nil || !strings.HasPrefix(err.Error(), tc.wantPrefix) {
					t.Errorf("err = %v, want prefix %q", err, tc.wantPrefix)
				}
			})
		}
	})
}

// TestDeleteWarehouseResources verifies teardown removes every warehouse
// resource, scaler first, and surfaces each failed delete instead of discarding
// it. NotFound is success at the client (see k8sclient TestClient_Delete), so a
// warehouse without workers or KEDA still tears down cleanly.
func TestDeleteWarehouseResources(t *testing.T) {
	pre := whShortName("wh-1")

	t.Run("deletes every resource, scaler first", func(t *testing.T) {
		fake := &recordingK8s{}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		if err := e.deleteWarehouseResources(context.Background(), "wh-1"); err != nil {
			t.Fatalf("deleteWarehouseResources: %v", err)
		}
		want := []string{
			"/apis/keda.sh/v1alpha1/namespaces/ns/scaledobjects/" + pre + "-worker-scaler",
			"/apis/apps/v1/namespaces/ns/deployments/" + pre + "-worker",
			"/apis/apps/v1/namespaces/ns/deployments/" + pre,
			"/api/v1/namespaces/ns/services/" + pre,
			"/api/v1/namespaces/ns/configmaps/" + pre + "-config",
		}
		if strings.Join(fake.deletes, "\n") != strings.Join(want, "\n") {
			t.Errorf("deletes =\n%s\nwant\n%s", strings.Join(fake.deletes, "\n"), strings.Join(want, "\n"))
		}
	})

	t.Run("scaler and worker delete errors are surfaced, and teardown continues", func(t *testing.T) {
		// A 403 on the ScaledObject used to be discarded, silently leaving the
		// scaler behind while the warehouse reported as stopped.
		soErr := errors.New("DELETE scaledobject returned 403")
		workerErr := errors.New("DELETE worker returned 500")
		fake := &fakeK8s{deleteErrByPath: map[string]error{
			"/apis/keda.sh/v1alpha1/namespaces/ns/scaledobjects/" + pre + "-worker-scaler": soErr,
			"/apis/apps/v1/namespaces/ns/deployments/" + pre + "-worker":                   workerErr,
		}}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		err := e.deleteWarehouseResources(context.Background(), "wh-1")
		if err == nil {
			t.Fatal("expected the scaler and worker delete errors to surface")
		}
		want := soErr.Error() + "; " + workerErr.Error()
		if err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
		if len(fake.deletes) != 5 {
			t.Errorf("a failed delete must not stop teardown: %d of 5 deletes attempted: %v", len(fake.deletes), fake.deletes)
		}
	})

	t.Run("required deletes' errors are joined", func(t *testing.T) {
		depErr := errors.New("deployment gone")
		svcErr := errors.New("service gone")
		fake := &fakeK8s{deleteErrByPath: map[string]error{
			"/apis/apps/v1/namespaces/ns/deployments/" + pre: depErr,
			"/api/v1/namespaces/ns/services/" + pre:          svcErr,
		}}
		e := newWithClient(Config{Namespace: "ns"}, fake)
		err := e.deleteWarehouseResources(context.Background(), "wh-1")
		if err == nil {
			t.Fatal("expected a joined error")
		}
		want := depErr.Error() + "; " + svcErr.Error()
		if err.Error() != want {
			t.Errorf("err = %q, want %q", err.Error(), want)
		}
	})
}

// Workers carry the coordinator's app and warehouse-id labels, so both
// objects that pick out the coordinator must name its role. The Service is
// discovery.uri and the client endpoint; the coordinator Deployment's
// selector decides which pods its ReplicaSet claims. Each must match the
// coordinator pod and no worker pod.
func TestWarehouseCoordinatorSelectors_MatchCoordinatorOnly(t *testing.T) {
	e := &Executor{cfg: Config{Namespace: "ns"}}
	w := domain.WarehouseSpec{ID: "wh-abc12345", WorkerMode: "static", WorkerMinReplicas: 2}
	coord := e.buildWhCoordDeployment(w, "trino-wh-abc12", "trino-wh-abc12-config", warehouseAuth{})
	worker := e.buildWhWorkerDeployment(w, "trino-wh-abc12", "trino-wh-abc12-config", warehouseAuth{})
	podLabels := func(dep map[string]any) map[string]string {
		tmpl := dep["spec"].(map[string]any)["template"].(map[string]any)
		return tmpl["metadata"].(map[string]any)["labels"].(map[string]string)
	}
	svc := e.buildWhService(w.ID, "trino-wh-abc12")
	for name, sel := range map[string]map[string]string{
		"service":                svc["spec"].(map[string]any)["selector"].(map[string]string),
		"coordinator deployment": coord["spec"].(map[string]any)["selector"].(map[string]any)["matchLabels"].(map[string]string),
	} {
		t.Run(name, func(t *testing.T) {
			matches := func(labels map[string]string) bool {
				for k, v := range sel {
					if labels[k] != v {
						return false
					}
				}
				return true
			}
			if !matches(podLabels(coord)) {
				t.Errorf("selector %v does not match coordinator pod labels %v", sel, podLabels(coord))
			}
			if matches(podLabels(worker)) {
				t.Errorf("selector %v also matches worker pod labels %v", sel, podLabels(worker))
			}
		})
	}
}

// TestWarehouse_S3CredentialsOnlyBySecretRef pins that the object-store keys
// reach Trino only through secretKeyRef env: the catalog file references the
// env vars, and every Trino container reads them from the configured Secret.
func TestWarehouse_S3CredentialsOnlyBySecretRef(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", agentEnvAccessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", agentEnvSecretKey)
	noAuth := Config{Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds}
	for name, cfg := range map[string]Config{"auth off": noAuth, "auth on": authCfg()} {
		t.Run(name, func(t *testing.T) {
			f := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}, postDefault: http.StatusCreated}
			spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: "static", WorkerHeapSizeGb: 2, WorkerMaxReplicas: 2}
			if err := newWithClient(cfg, f).EnsureWarehouseRunning(context.Background(), spec); err != nil {
				t.Fatal(err)
			}
			var deployments int
			for i, body := range f.postBodies {
				assertNoS3KeyLiteral(t, f.posts[i], body)
				switch {
				case strings.HasSuffix(f.posts[i], "/configmaps"):
					var cm struct {
						Data map[string]string `json:"data"`
					}
					if err := json.Unmarshal(body, &cm); err != nil {
						t.Fatal(err)
					}
					for _, line := range []string{"s3.aws-access-key=${ENV:AWS_ACCESS_KEY_ID}\n", "s3.aws-secret-key=${ENV:AWS_SECRET_ACCESS_KEY}\n"} {
						if !strings.Contains(cm.Data["lakehouse.properties"], line) {
							t.Errorf("lakehouse.properties lacks %q", line)
						}
					}
				case strings.HasSuffix(f.posts[i], "/deployments"):
					deployments++
					assertS3SecretRefEnv(t, body, "trino", testS3Creds)
				}
			}
			if deployments != 2 {
				t.Errorf("posted %d deployments, want coordinator and worker", deployments)
			}
		})
	}
}

// TestWarehouse_CatalogCredentialOnlyBySecretRef pins that the Trino catalog
// credential reaches a warehouse only by reference to the catalog credentials
// Secret: no object the agent posts carries it or writes that Secret,
// lakehouse.properties expands it from the env, and every Trino pod,
// coordinator and workers alike since all of them load lakehouse.properties,
// reads the configured Trino key by secretKeyRef. No Trino pod references the
// Spark key.
func TestWarehouse_CatalogCredentialOnlyBySecretRef(t *testing.T) {
	noAuth := Config{Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds}
	cfgs := map[string]Config{"auth off": noAuth, "auth on": authCfg(), "vended": vended(noAuth)}
	modes := map[string]int{"": 1, "static": 2, "keda": 2} // worker mode: Trino Deployments
	for name, cfg := range cfgs {
		for mode, wantDeployments := range modes {
			t.Run(name+"/mode "+mode, func(t *testing.T) {
				f := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}, postDefault: http.StatusCreated}
				spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: mode, WorkerHeapSizeGb: 2, WorkerMinReplicas: 1, WorkerMaxReplicas: 2}
				if err := newWithClient(cfg, f).EnsureWarehouseRunning(context.Background(), spec); err != nil {
					t.Fatal(err)
				}
				var deployments int
				for i, body := range f.postBodies {
					assertNoCatalogCredential(t, f.posts[i], body)
					switch {
					case strings.HasSuffix(f.posts[i], "/configmaps"):
						var cm struct {
							Data map[string]string `json:"data"`
						}
						if err := json.Unmarshal(body, &cm); err != nil {
							t.Fatal(err)
						}
						if want := "\niceberg.rest-catalog.oauth2.credential=${ENV:TRINO_CATALOG_CREDENTIAL}\n"; !strings.Contains(cm.Data["lakehouse.properties"], want) {
							t.Errorf("lakehouse.properties lacks %q:\n%s", strings.TrimSpace(want), cm.Data["lakehouse.properties"])
						}
					case strings.HasSuffix(f.posts[i], "/deployments"):
						deployments++
						for _, c := range deploymentContainers(t, body) {
							// The coordinator's OPA sidecar loads no catalog
							// and must reference no key of the Secret.
							if c.Name == whOPAContainerName {
								assertOnlyCatalogCredentialRef(t, c, "", "")
								continue
							}
							assertOnlyCatalogCredentialRef(t, c, "TRINO_CATALOG_CREDENTIAL", testCatalogCreds.TrinoKey)
						}
					}
				}
				if deployments != wantDeployments {
					t.Errorf("posted %d Trino deployments, want %d", deployments, wantDeployments)
				}
			})
		}
	}
}

func vended(cfg Config) Config {
	cfg.WarehouseVendedCredentials = true
	return cfg
}

// TestWarehouse_VendedCredentialsHoldNoStorageKey pins that with vended
// credentials a warehouse holds no object-store key in any form: the catalog
// asks Polaris for per-table credentials and names no key, and no posted object
// (ConfigMap, coordinator, worker, ScaledObject) references the static-key
// Secret or the env vars it would arrive as, even with that Secret configured.
// The store's location settings stay, since Polaris vends keys, not endpoints.
// The agent's own env carries key values throughout, so the leak check still
// proves no literal key reaches the API server.
func TestWarehouse_VendedCredentialsHoldNoStorageKey(t *testing.T) {
	t.Setenv("AWS_ACCESS_KEY_ID", agentEnvAccessKey)
	t.Setenv("AWS_SECRET_ACCESS_KEY", agentEnvSecretKey)
	noAuth := Config{Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds}
	for name, cfg := range map[string]Config{"auth off": vended(noAuth), "auth on": vended(authCfg())} {
		cfg.S3Endpoint, cfg.S3Region = "http://minio:9000", "eu-north-1"
		for _, mode := range []string{"static", "keda"} {
			t.Run(name+"/"+mode, func(t *testing.T) {
				f := &fakeK8s{getDefault: fakeGetResp{status: http.StatusNotFound}, postDefault: http.StatusCreated}
				spec := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: mode, WorkerHeapSizeGb: 2, WorkerMinReplicas: 1, WorkerMaxReplicas: 2}
				if err := newWithClient(cfg, f).EnsureWarehouseRunning(context.Background(), spec); err != nil {
					t.Fatal(err)
				}
				lakehouse, deployments := assertNoStorageKeyPosted(t, f)
				if deployments != 2 {
					t.Errorf("posted %d deployments, want coordinator and worker", deployments)
				}
				for _, line := range []string{
					"\niceberg.rest-catalog.vended-credentials-enabled=true\n",
					"\nfs.native-s3.enabled=true\n",
					"\ns3.endpoint=http://minio:9000\n",
					"\ns3.path-style-access=true\n",
					"\ns3.region=eu-north-1\n",
				} {
					if !strings.Contains(lakehouse, line) {
						t.Errorf("lakehouse.properties lacks %q:\n%s", strings.TrimSpace(line), lakehouse)
					}
				}
				for _, key := range []string{"s3.aws-access-key", "s3.aws-secret-key"} {
					if strings.Contains(lakehouse, key) {
						t.Errorf("lakehouse.properties sets %s:\n%s", key, lakehouse)
					}
				}
			})
		}
	}
}

// assertNoStorageKeyPosted checks every posted object for a literal key and for
// any reference to the static-key Secret or its env vars, and returns the
// posted lakehouse.properties and the number of Deployments posted.
func assertNoStorageKeyPosted(t *testing.T, f *fakeK8s) (lakehouse string, deployments int) {
	t.Helper()
	for i, body := range f.postBodies {
		assertNoS3KeyLiteral(t, f.posts[i], body)
		for _, ref := range []string{testS3Creds.Name, "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY"} {
			if strings.Contains(string(body), ref) {
				t.Errorf("POST %s references %q", f.posts[i], ref)
			}
		}
		switch {
		case strings.HasSuffix(f.posts[i], "/configmaps"):
			var cm struct {
				Data map[string]string `json:"data"`
			}
			if err := json.Unmarshal(body, &cm); err != nil {
				t.Fatal(err)
			}
			lakehouse = cm.Data["lakehouse.properties"]
		case strings.HasSuffix(f.posts[i], "/deployments"):
			deployments++
		}
	}
	return lakehouse, deployments
}

// TestWarehouse_CatalogOnlyNeverVends pins that catalog-only storage leaves
// Polaris credential vending off, so the static key is the only one Trino uses.
func TestWarehouse_CatalogOnlyNeverVends(t *testing.T) {
	e := newTestExecutor(Config{Namespace: "ns", S3CredentialsSecret: testS3Creds, CatalogCredentialsSecret: testCatalogCreds})
	if l := e.whLakehouseProperties(); strings.Contains(l, "vended-credentials") {
		t.Errorf("catalog-only lakehouse.properties mentions vended credentials:\n%s", l)
	}
}

// TestWarehouse_VendedCachesNoFiles pins that a warehouse with vended
// credentials turns off every per-path file cache Trino has, since a cached
// file is served without the credentials that scope the read, and that
// catalog-only keeps Trino's metadata cache, which serves nothing there that
// the bucket-wide key would not.
func TestWarehouse_VendedCachesNoFiles(t *testing.T) {
	lines := func(vended bool) map[string]string {
		cfg := testCfg()
		cfg.WarehouseVendedCredentials = vended
		props := map[string]string{}
		for _, line := range strings.Split(newTestExecutor(cfg).whLakehouseProperties(), "\n") {
			if key, value, ok := strings.Cut(line, "="); ok {
				props[strings.TrimSpace(key)] = strings.TrimSpace(value)
			}
		}
		return props
	}
	vended := lines(true)
	for key, want := range map[string]string{
		"iceberg.metadata-cache.enabled":    "false",
		"fs.cache.enabled":                  "false",
		"iceberg.parquet-footer-cache.type": "NONE",
	} {
		if got, set := vended[key]; !set || got != want {
			t.Errorf("vended lakehouse.properties %s = %q (set: %v), want %q", key, got, set, want)
		}
	}
	if got := lines(false)["iceberg.metadata-cache.enabled"]; got == "false" {
		t.Errorf("catalog-only lakehouse.properties turns off the metadata cache, which only costs it re-reads")
	}
}

// TestWarehouse_NoFileAdoptingProcedures pins that the warehouse renders
// Trino's add_files and register_table procedures off, explicitly, in either
// storage mode, and enables no other procedure switch. Both make a table's
// metadata list files it did not write, such as a table with access rules,
// which would then be readable through a name no rule names; and Polaris
// deletes every file a dropped table lists when it purges, with the
// bucket-wide key in catalog-only mode. Trino ships both off, so the test
// needs the lines present, not just absent of a true.
func TestWarehouse_NoFileAdoptingProcedures(t *testing.T) {
	for _, vended := range []bool{true, false} {
		cfg := testCfg()
		cfg.WarehouseVendedCredentials = vended
		props := newTestExecutor(cfg).whLakehouseProperties()
		got := map[string]string{}
		for _, line := range strings.Split(props, "\n") {
			key, value, _ := strings.Cut(line, "=")
			key, value = strings.TrimSpace(key), strings.TrimSpace(value)
			if strings.HasSuffix(key, "procedure.enabled") {
				got[key] = value
				if value != "false" {
					t.Errorf("vended=%v: lakehouse.properties enables a procedure: %q", vended, line)
				}
			}
		}
		for _, key := range []string{"iceberg.register-table-procedure.enabled", "iceberg.add-files-procedure.enabled"} {
			if got[key] != "false" {
				t.Errorf("vended=%v: lakehouse.properties does not render %s=false (got %q)", vended, key, got[key])
			}
		}
	}
}

// TestStaticKeySecretRequiredWhereUsed pins which compute refuses to start
// without the static-key Secret configured: a catalog-only warehouse, but not
// a warehouse with vended credentials, which never references it, nor a Spark
// cluster in either mode, which reads with a key of its own. A refusal makes
// no k8s call.
func TestStaticKeySecretRequiredWhereUsed(t *testing.T) {
	warehouse := func(e *Executor) error {
		return e.EnsureWarehouseRunning(context.Background(), domain.WarehouseSpec{ID: "wh-1", Name: "w", Profile: "s", HeapSizeGb: 2})
	}
	spark := func(e *Executor) error {
		return e.EnsureSparkClusterRunning(context.Background(), domain.SparkClusterSpec{ID: "sc-1"})
	}
	cases := []struct {
		name     string
		vended   bool
		run      func(e *Executor) error
		required bool
	}{
		{"warehouse, vended", true, warehouse, false},
		{"warehouse, catalog-only", false, warehouse, true},
		{"spark cluster, vended", true, spark, false},
		{"spark cluster, catalog-only", false, spark, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			cfg := testCfg()
			cfg.S3CredentialsSecret = S3CredentialsSecret{}
			cfg.WarehouseVendedCredentials = tc.vended
			fake := &recordingK8s{}
			err := tc.run(admitted(newWithClient(cfg, fake)))
			if !tc.required {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				return
			}
			if err == nil || !strings.Contains(err.Error(), "S3_CREDENTIALS_SECRET") {
				t.Fatalf("want error naming S3_CREDENTIALS_SECRET, got %v", err)
			}
			if len(fake.posts)+len(fake.deletes)+len(fake.patches)+len(fake.gets) != 0 {
				t.Errorf("rejected config made k8s calls: %+v", fake)
			}
		})
	}
}

func TestBuildWhPodDeployment_CPUResources(t *testing.T) {
	cases := []struct {
		name          string
		spec          domain.WarehouseSpec
		wantCoordCPU  string
		wantWorkerCPU string
	}{
		{
			name:         "explicit coordinator vcpus",
			spec:         domain.WarehouseSpec{ID: "wh-cpu-1", Name: "w", HeapSizeGb: 4, VCPUs: 4},
			wantCoordCPU: "4",
		},
		{
			name:          "explicit coordinator and worker vcpus",
			spec:          domain.WarehouseSpec{ID: "wh-cpu-2", Name: "w", HeapSizeGb: 4, VCPUs: 2, WorkerMode: "static", WorkerHeapSizeGb: 8, WorkerVCPUs: 6, WorkerMaxReplicas: 2},
			wantCoordCPU:  "2",
			wantWorkerCPU: "6",
		},
		{
			name:         "legacy zero vcpus with 1 GiB heap floors at 1",
			spec:         domain.WarehouseSpec{ID: "wh-cpu-3", Name: "w", HeapSizeGb: 1},
			wantCoordCPU: "1",
		},
		{
			name:         "legacy zero vcpus with 2 GiB heap derives 1",
			spec:         domain.WarehouseSpec{ID: "wh-cpu-4", Name: "w", HeapSizeGb: 2},
			wantCoordCPU: "1",
		},
		{
			name:         "legacy zero vcpus with 4 GiB heap derives 2",
			spec:         domain.WarehouseSpec{ID: "wh-cpu-5", Name: "w", HeapSizeGb: 4},
			wantCoordCPU: "2",
		},
		{
			name:          "legacy zero vcpus with 8 GiB heap derives 4 on coordinator and workers",
			spec:          domain.WarehouseSpec{ID: "wh-cpu-6", Name: "w", HeapSizeGb: 8, WorkerMode: "keda", WorkerHeapSizeGb: 8, WorkerMaxReplicas: 3},
			wantCoordCPU:  "4",
			wantWorkerCPU: "4",
		},
	}

	e := newTestExecutor(testCfg())
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			pre := whShortName(tc.spec.ID)
			coord := e.buildWhCoordDeployment(tc.spec, pre, pre+"-config", warehouseAuth{})
			assertTrinoPodCPU(t, "coordinator", podContainers(t, coord), tc.wantCoordCPU)
			if tc.wantWorkerCPU != "" {
				worker := e.buildWhWorkerDeployment(tc.spec, pre, pre+"-config", warehouseAuth{})
				assertTrinoPodCPU(t, "worker", podContainers(t, worker), tc.wantWorkerCPU)
			}
		})
	}
}

func assertTrinoPodCPU(t *testing.T, role string, containers []map[string]any, wantTrinoCPU string) {
	t.Helper()
	if len(containers) == 0 {
		t.Fatalf("%s has no containers", role)
	}
	for _, c := range containers {
		res := c["resources"].(map[string]any)
		lim := res["limits"].(map[string]any)
		if cpu, _ := lim["cpu"].(string); cpu == "" {
			t.Errorf("%s container %v has no CPU limit", role, c["name"])
		}
	}
	trino := containers[0]
	if trino["name"] != "trino" {
		t.Fatalf("%s first container = %v, want trino", role, trino["name"])
	}
	res := trino["resources"].(map[string]any)
	reqCPU := res["requests"].(map[string]any)["cpu"]
	limCPU := res["limits"].(map[string]any)["cpu"]
	if reqCPU != wantTrinoCPU || limCPU != wantTrinoCPU {
		t.Errorf("%s trino CPU request=%v limit=%v, want %q for both", role, reqCPU, limCPU, wantTrinoCPU)
	}
}
