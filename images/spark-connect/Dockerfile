# Spark Connect server image — Spark with Iceberg + S3A pre-staged.
#
# Replaces the old spark-livy image. No Livy; Spark Connect gRPC server
# runs on port 15002.
#
# Build & load into kind, with the agent image, at the checkout's commit tag:
#   make build-dataplane-images
#
# The Connect server is started via sbin/start-connect-server.sh which
# reads spark-defaults.conf for catalog / S3 configuration.

# 4.1.4 is the floor: before it, the Spark Connect Config RPC hands any
# client the settings spark.redaction.regex marks secret, the catalog
# credential and object-store keys among them, through spark.conf.get.
# internal/executor/spark_image_test.go enforces it.
FROM apache/spark:4.1.4

USER root

# The Spark base image bundles Hadoop 3.4.x — use matching hadoop-aws.
ARG HADOOP_AWS_VERSION=3.4.1
# AWS SDK versions
ARG AWS_SDK_V2_VERSION=2.29.52
ARG AWS_SDK_VERSION=1.12.565
# Delta Lake for Scala 2.13
ARG DELTA_VERSION=4.3.0
# Unity Catalog Spark connector
# (removed — platform now uses Polaris Iceberg REST exclusively)
# Apache Iceberg — Spark runtime + AWS bundle (S3FileIO) for the Polaris
# REST catalog. The runtime artifact must be built for the base image's Spark
# minor version; internal/executor/spark_image_test.go enforces that.
ARG ICEBERG_VERSION=1.11.0
ARG ICEBERG_SPARK_RUNTIME=iceberg-spark-runtime-4.1_2.13

RUN apt-get update -qq && \
    apt-get upgrade -y -qq && \
    apt-get install -y -qq --no-install-recommends curl && \
    # S3A support (hadoop-aws + v1 SDK for Hadoop internals)
    curl -fsSL "https://repo1.maven.org/maven2/org/apache/hadoop/hadoop-aws/${HADOOP_AWS_VERSION}/hadoop-aws-${HADOOP_AWS_VERSION}.jar" \
         -o /opt/spark/jars/hadoop-aws-${HADOOP_AWS_VERSION}.jar && \
    curl -fsSL "https://repo1.maven.org/maven2/com/amazonaws/aws-java-sdk-bundle/${AWS_SDK_VERSION}/aws-java-sdk-bundle-${AWS_SDK_VERSION}.jar" \
         -o /opt/spark/jars/aws-java-sdk-bundle-${AWS_SDK_VERSION}.jar && \
    # AWS SDK v2 bundle
    curl -fsSL "https://repo1.maven.org/maven2/software/amazon/awssdk/bundle/${AWS_SDK_V2_VERSION}/bundle-${AWS_SDK_V2_VERSION}.jar" \
         -o /opt/spark/jars/aws-sdk-bundle-v2-${AWS_SDK_V2_VERSION}.jar && \
    # Delta Lake — baked in so AwsVendedTokenProvider is on Hadoop's bootstrap classpath
    curl -fsSL "https://repo1.maven.org/maven2/io/delta/delta-spark_2.13/${DELTA_VERSION}/delta-spark_2.13-${DELTA_VERSION}.jar" \
         -o /opt/spark/jars/delta-spark_2.13-${DELTA_VERSION}.jar && \
    curl -fsSL "https://repo1.maven.org/maven2/io/delta/delta-storage/${DELTA_VERSION}/delta-storage-${DELTA_VERSION}.jar" \
         -o /opt/spark/jars/delta-storage-${DELTA_VERSION}.jar && \
    # Apache Iceberg Spark runtime (includes SparkCatalog + extensions) + AWS bundle (S3FileIO)
    curl -fsSL "https://repo1.maven.org/maven2/org/apache/iceberg/${ICEBERG_SPARK_RUNTIME}/${ICEBERG_VERSION}/${ICEBERG_SPARK_RUNTIME}-${ICEBERG_VERSION}.jar" \
         -o /opt/spark/jars/${ICEBERG_SPARK_RUNTIME}-${ICEBERG_VERSION}.jar && \
    curl -fsSL "https://repo1.maven.org/maven2/org/apache/iceberg/iceberg-aws-bundle/${ICEBERG_VERSION}/iceberg-aws-bundle-${ICEBERG_VERSION}.jar" \
         -o /opt/spark/jars/iceberg-aws-bundle-${ICEBERG_VERSION}.jar && \
    # Verify
    ls -lh /opt/spark/jars/hadoop-aws* /opt/spark/jars/aws-java-sdk-bundle* /opt/spark/jars/aws-sdk-bundle-v2* \
            /opt/spark/jars/delta-* /opt/spark/jars/iceberg-* && \
    apt-get purge -y --auto-remove curl && \
    rm -rf /var/lib/apt/lists/* && \
    chown -R spark:spark /opt/spark/jars

# Install all PySpark Connect runtime dependencies in one shot.
# pyspark[connect] pulls pandas, pyarrow, grpcio, grpcio-status, protobuf,
# google-auth and their transitive requirements at the correct versions.
RUN pip3 install --no-cache-dir "pyspark[connect]==4.1.4"

ENV SPARK_HOME=/opt/spark

USER spark

# Spark Connect gRPC port
EXPOSE 15002

# Default: start the Connect gRPC server.
# The K8s deployment overrides this with the full startup command that
# injects spark.driver.host from the pod IP at runtime.
CMD ["/opt/spark/sbin/start-connect-server.sh", "--wait"]
