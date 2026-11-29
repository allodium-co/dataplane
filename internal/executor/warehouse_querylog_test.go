package executor

import (
	"strings"
	"testing"

	"github.com/allodium-co/dataplane/internal/domain"
)

const testCollectorURL = "http://allodium-query-log.compute.svc.cluster.local:4318/v1/logs"

// wantQueryLogListener is the whole listener file a coordinator of warehouse
// wh-abc12345 must get. The factory name is "http": Trino registers its HTTP
// event listener under that name and refuses to start on any other.
const wantQueryLogListener = "event-listener.name=http\n" +
	"http-event-listener.log-completed=true\n" +
	"http-event-listener.log-created=false\n" +
	"http-event-listener.log-split=false\n" +
	"http-event-listener.connect-ingest-uri=" + testCollectorURL + "\n" +
	"http-event-listener.connect-http-headers=X-Allodium-Warehouse-Id:wh-abc12345\n" +
	"http-event-listener.connect-retry-count=10\n" +
	"http-event-listener.connect-retry-delay=1s\n" +
	"http-event-listener.connect-backoff-base=2\n" +
	"http-event-listener.connect-max-delay=1m\n"

const (
	queryLogConfigFilesLine = "event-listener.config-files=/etc/trino/query-log-listener.properties\n"
	queryLogMaxOutputLine   = "event.max-output-stage-size=1kB\n"
)

func queryLogCfg(url string) Config {
	return Config{
		Namespace: "ns", TrinoImage: "trino:test", S3CredentialsSecret: testS3Creds,
		CatalogCredentialsSecret: testCatalogCreds, QueryLogCollectorURL: url,
	}
}

// renderQueryLogWarehouse renders the ConfigMap data and the coordinator and
// worker mounts of a warehouse in mode; worker is nil without workers.
func renderQueryLogWarehouse(t *testing.T, cfg Config, mode string) (data map[string]string, coord, worker []map[string]any) {
	t.Helper()
	e := newTestExecutor(cfg)
	w := domain.WarehouseSpec{ID: "wh-abc12345", Name: "w", Profile: "s", HeapSizeGb: 2, WorkerMode: mode, WorkerHeapSizeGb: 2, WorkerMaxReplicas: 2}
	auth, err := e.preflightWarehouse(w)
	if err != nil {
		t.Fatal(err)
	}
	r := e.renderWarehouse(w, auth)
	data = configMapData(t, r.cm)
	coord = coordVolumeMounts(t, r.coord)
	if r.worker != nil {
		worker = coordVolumeMounts(t, r.worker)
	}
	return data, coord, worker
}

// listenerMounts returns where mounts put the query-log listener's
// ConfigMap key.
func listenerMounts(mounts []map[string]any) []string {
	var at []string
	for _, m := range mounts {
		if m["subPath"] == "query-log-listener.properties" {
			at = append(at, m["mountPath"].(string))
		}
	}
	return at
}

// TestWarehouse_QueryLogOnCoordinator checks, with and without workers, that
// an agent configured with a Collector makes the coordinator load Trino's HTTP
// event listener pointed at it, tagged with the warehouse's ID, and that no
// worker gets the listener: only the coordinator emits query-completed events,
// and only it may reach the Collector.
func TestWarehouse_QueryLogOnCoordinator(t *testing.T) {
	for _, mode := range []string{"", "static", "keda"} {
		t.Run(orDef(mode, "none"), func(t *testing.T) {
			data, coord, worker := renderQueryLogWarehouse(t, queryLogCfg(testCollectorURL), mode)

			config := data["config.properties"]
			for _, line := range []string{queryLogConfigFilesLine, queryLogMaxOutputLine} {
				if strings.Count(config, line) != 1 {
					t.Errorf("coordinator config.properties must contain %q exactly once:\n%s", line, config)
				}
			}
			if got := data["query-log-listener.properties"]; got != wantQueryLogListener {
				t.Errorf("query-log-listener.properties =\n%s\nwant\n%s", got, wantQueryLogListener)
			}
			if at := listenerMounts(coord); len(at) != 1 || at[0] != "/etc/trino/query-log-listener.properties" {
				t.Errorf("coordinator mounts query-log-listener.properties at %v, want [/etc/trino/query-log-listener.properties]", at)
			}
			assertConfigMountsExist(t, "coordinator", coord, data)

			if mode == "" {
				return
			}
			if at := listenerMounts(worker); len(at) != 0 {
				t.Errorf("worker mounts query-log-listener.properties at %v, want no mount", at)
			}
			if wc := data["worker-config.properties"]; strings.Contains(wc, "event-listener") || strings.Contains(wc, "event.max-output-stage-size") {
				t.Errorf("worker-config.properties must not configure an event listener:\n%s", wc)
			}
		})
	}
}

// TestWarehouse_QueryLogOffRendersNothing checks that without a Collector the
// warehouse carries no trace of the listener, so a tenant without the query
// log renders, and hashes, exactly as before.
func TestWarehouse_QueryLogOffRendersNothing(t *testing.T) {
	for _, mode := range []string{"", "static"} {
		t.Run(orDef(mode, "none"), func(t *testing.T) {
			data, coord, worker := renderQueryLogWarehouse(t, queryLogCfg(""), mode)
			if _, ok := data["query-log-listener.properties"]; ok {
				t.Error("ConfigMap has query-log-listener.properties without a Collector")
			}
			for key, v := range data {
				if strings.Contains(v, "event-listener") || strings.Contains(v, "event.max-output-stage-size") {
					t.Errorf("%s configures an event listener without a Collector:\n%s", key, v)
				}
			}
			if at := append(listenerMounts(coord), listenerMounts(worker)...); len(at) != 0 {
				t.Errorf("query-log-listener.properties mounted at %v without a Collector", at)
			}
		})
	}
}

// TestWarehouse_QueryLogHeaderSafeWarehouseID checks that with the query log
// on, a warehouse ID that is not a label value is refused before anything is
// rendered: Trino splits connect-http-headers on commas and colons, so such an
// ID would tag events with a wrong or broken header. With the query log off
// the check does not apply.
func TestWarehouse_QueryLogHeaderSafeWarehouseID(t *testing.T) {
	tests := []struct {
		id      string
		url     string
		wantErr bool
	}{
		{id: "wh-abc12345", url: testCollectorURL},
		{id: "0f3c2a1e-7b9d-4c1a-9e8f-2d6b5a4c3e21", url: testCollectorURL},
		{id: "wh-a,X-Other:1", url: testCollectorURL, wantErr: true},
		{id: "wh:abc", url: testCollectorURL, wantErr: true},
		{id: "-wh", url: testCollectorURL, wantErr: true},
		{id: strings.Repeat("a", 64), url: testCollectorURL, wantErr: true},
		{id: strings.Repeat("a", 63), url: testCollectorURL},
		{id: "wh-a,b", url: ""},
	}
	for _, tt := range tests {
		t.Run(tt.id+"/"+orDef(tt.url, "off"), func(t *testing.T) {
			e := newTestExecutor(queryLogCfg(tt.url))
			w := domain.WarehouseSpec{ID: tt.id, Name: "w", Profile: "s", HeapSizeGb: 2}
			_, err := e.preflightWarehouse(w)
			if tt.wantErr {
				if err == nil || !strings.Contains(err.Error(), "label value") {
					t.Fatalf("preflightWarehouse(%q) err = %v, want a refusal naming the label-value rule", tt.id, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("preflightWarehouse(%q) unexpected error: %v", tt.id, err)
			}
		})
	}
}
