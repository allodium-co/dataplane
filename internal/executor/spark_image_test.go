package executor

import (
	"os"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

const sparkImageDockerfile = "../../images/spark-connect/Dockerfile"

var (
	reFrom     = regexp.MustCompile(`(?m)^FROM apache/spark:(\d+)\.(\d+)\.(\d+)\s*$`)
	reARG      = regexp.MustCompile(`(?m)^ARG ([A-Z0-9_]+)=(\S+)\s*$`)
	reRuntime  = regexp.MustCompile(`^iceberg-spark-runtime-(\d+)\.(\d+)_2\.13$`)
	rePyspark  = regexp.MustCompile(`pyspark\[connect\]==(\d+\.\d+\.\d+)`)
	reJarPath  = regexp.MustCompile(`/opt/spark/jars/[^\s,:]+\.jar`)
	reJarWrite = regexp.MustCompile(`-o /opt/spark/jars/(\S+\.jar)`)
	reArgRef   = regexp.MustCompile(`\$\{([A-Z0-9_]+)\}`)
)

// sparkImage is the parts of images/spark-connect/Dockerfile the agent's Spark
// configuration has to agree with.
type sparkImage struct {
	sparkVersion string // from FROM apache/spark:X.Y.Z
	args         map[string]string
	dockerfile   string
	jars         map[string]bool // file names written under /opt/spark/jars
}

func loadSparkImage(t *testing.T) sparkImage {
	t.Helper()
	raw, err := os.ReadFile(sparkImageDockerfile)
	if err != nil {
		t.Fatal(err)
	}
	df := string(raw)
	img := sparkImage{dockerfile: df, args: map[string]string{}, jars: map[string]bool{}}

	from := reFrom.FindStringSubmatch(df)
	if from == nil {
		t.Fatal("Dockerfile has no literal `FROM apache/spark:X.Y.Z` line (the publish workflow greps for it)")
	}
	img.sparkVersion = from[1] + "." + from[2] + "." + from[3]

	for _, m := range reARG.FindAllStringSubmatch(df, -1) {
		img.args[m[1]] = m[2]
	}
	for _, m := range reJarWrite.FindAllStringSubmatch(df, -1) {
		img.jars[img.resolve(t, m[1])] = true
	}
	return img
}

// resolve substitutes ${ARG} references with their ARG defaults.
func (img sparkImage) resolve(t *testing.T, s string) string {
	t.Helper()
	return reArgRef.ReplaceAllStringFunc(s, func(ref string) string {
		name := reArgRef.FindStringSubmatch(ref)[1]
		v, ok := img.args[name]
		if !ok {
			t.Fatalf("Dockerfile references ${%s} but declares no ARG default for it", name)
		}
		return v
	})
}

func sparkMinor(version string) string {
	parts := strings.SplitN(version, ".", 3)
	return parts[0] + "." + parts[1]
}

// TestSparkImage_IcebergRuntimeMatchesSparkMinor pins that the Iceberg runtime
// jar the image downloads is built for the Spark minor of its base image.
func TestSparkImage_IcebergRuntimeMatchesSparkMinor(t *testing.T) {
	img := loadSparkImage(t)
	rt := reRuntime.FindStringSubmatch(img.args["ICEBERG_SPARK_RUNTIME"])
	if rt == nil {
		t.Fatalf("ARG ICEBERG_SPARK_RUNTIME = %q, want iceberg-spark-runtime-A.B_2.13", img.args["ICEBERG_SPARK_RUNTIME"])
	}
	if got, want := rt[1]+"."+rt[2], sparkMinor(img.sparkVersion); got != want {
		t.Errorf("Iceberg runtime is built for Spark %s but the base image is Spark %s", got, img.sparkVersion)
	}
}

// TestSparkImage_ConfigRPCWithholdsRedactedSettings pins the base image at or
// above the first Spark release whose Spark Connect Config RPC withholds the
// settings spark.redaction.regex matches. Below it, any client of a cluster
// reads the catalog credential and the object-store keys the driver holds
// with spark.conf.get, without running any code on the cluster.
func TestSparkImage_ConfigRPCWithholdsRedactedSettings(t *testing.T) {
	img := loadSparkImage(t)
	floor := [3]int{4, 1, 4}
	var got [3]int
	for i, p := range strings.Split(img.sparkVersion, ".") {
		n, err := strconv.Atoi(p)
		if err != nil {
			t.Fatalf("Spark version %q: %v", img.sparkVersion, err)
		}
		got[i] = n
	}
	for i := range got {
		if got[i] != floor[i] {
			if got[i] < floor[i] {
				t.Errorf("base image is Spark %s, whose Config RPC returns redacted settings; want 4.1.4 or later", img.sparkVersion)
			}
			return
		}
	}
}

// TestSparkImage_PysparkMatchesSparkVersion pins that the Python Connect client
// installed in the image is the same Spark release as the server.
func TestSparkImage_PysparkMatchesSparkVersion(t *testing.T) {
	img := loadSparkImage(t)
	m := rePyspark.FindStringSubmatch(img.dockerfile)
	if m == nil {
		t.Fatal("Dockerfile has no pyspark[connect]==X.Y.Z pin")
	}
	if m[1] != img.sparkVersion {
		t.Errorf("pyspark[connect]==%s but the base image is Spark %s", m[1], img.sparkVersion)
	}
}

// TestSparkClusterConfig_JarPathsExistInImage pins that the Dockerfile is the
// only place a jar version is named: the rendered spark-defaults must not name
// the Iceberg runtime, and any /opt/spark/jars path it does name must be a file
// the image writes.
func TestSparkClusterConfig_JarPathsExistInImage(t *testing.T) {
	img := loadSparkImage(t)
	defaults := scConfigMapData(t, isolationTestExecutor())["spark-defaults.conf"]

	if strings.Contains(defaults, "iceberg-spark-runtime") {
		t.Errorf("spark-defaults names the Iceberg runtime; the image's classpath already has it:\n%s", defaults)
	}
	for _, p := range reJarPath.FindAllString(defaults, -1) {
		name := strings.TrimPrefix(p, "/opt/spark/jars/")
		if !img.jars[name] {
			t.Errorf("spark-defaults names %s, which the Dockerfile does not write", p)
		}
	}
}
