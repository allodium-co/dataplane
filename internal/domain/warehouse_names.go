package domain

// The names under which a running warehouse's Trino coordinator is reached
// inside the data plane. The agent renders them and the auth gateway's rule
// dry run dials them, so they live here, where both can import them without
// either importing the other. The executor's tests hold its rendering to
// these values.
const (
	// WarehouseTrinoPort is the coordinator's HTTP port, on its container and
	// on its Service.
	WarehouseTrinoPort = 8080
	// WarehouseTrinoCatalog is the Trino catalog every warehouse mounts its
	// Polaris catalog as: the catalog file is <name>.properties, and Trino
	// names a catalog after its file.
	WarehouseTrinoCatalog = "lakehouse"
)

// warehouseServiceIDChars is how much of a warehouse's ID its resource names
// keep: the IDs are long, and the names must fit a DNS label with a suffix
// such as "-worker" or "-config" after them.
const warehouseServiceIDChars = 8

// WarehouseServiceName is the name of the Service in front of a warehouse's
// coordinator, which is also its coordinator Deployment's name and the
// prefix of every other resource of the warehouse: "trino-" and the first
// eight characters of the warehouse's ID.
func WarehouseServiceName(warehouseID string) string {
	if len(warehouseID) > warehouseServiceIDChars {
		warehouseID = warehouseID[:warehouseServiceIDChars]
	}
	return "trino-" + warehouseID
}
