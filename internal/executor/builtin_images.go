package executor

func BuiltInImageDefaults() map[string]string {
	return map[string]string{
		"TRINO_OPA_IMAGE":        defaultTrinoOPAImage,
		"SPARK_AUTH_PROXY_IMAGE": defaultSparkAuthProxyImage,
	}
}
