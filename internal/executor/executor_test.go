package executor

// newTestExecutor builds an Executor with no live k8s client — shared by the
// executor package's tests (spark cluster, tenant isolation, T2 boundary).
func newTestExecutor(cfg Config) *Executor {
	return &Executor{cfg: cfg}
}
