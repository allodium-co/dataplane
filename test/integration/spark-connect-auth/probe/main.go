// Command probe dials a gRPC endpoint (the Envoy jwt_authn sidecar in front
// of Spark Connect, or the loopback Spark Connect port itself) and invokes an
// arbitrary method, optionally with a bearer token attached, then prints the
// resulting gRPC status code name to stdout.
//
// It deliberately avoids depending on Spark Connect's protobuf definitions:
// a raw byte payload is sent under a codec that just passes bytes through
// (rawCodec below), so the exact request shape doesn't matter for this
// test — only whether the RPC gets past Envoy's auth gate. Envoy's jwt_authn
// filter, on a missing/invalid token, terminates the request itself with an
// HTTP 401, which grpc-go's client transport maps to codes.Unauthenticated
// (google.golang.org/grpc/internal/transport/http_util.go's
// HTTPStatusConvTab) — no proto decoding needed to observe that.
//
// This is a dev/test-only tool used by scripts/verify-spark-connect-auth.sh
// (which invokes it via `go run ./test/integration/spark-connect-auth/probe`)
// against a local kind cluster. It is not imported by, and does not ship
// with, any production binary.
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"time"

	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

func main() {
	if err := run(); err != nil {
		fmt.Fprintln(os.Stderr, "probe:", err)
		os.Exit(1)
	}
}

func run() error {
	addr := flag.String("addr", "127.0.0.1:15002", "gRPC target address (host:port)")
	token := flag.String("token", "", "bearer token to send in the authorization header (empty = no token)")
	method := flag.String("method", "/spark.connect.SparkConnectService/Probe", "fully-qualified gRPC method to invoke")
	timeout := flag.Duration("timeout", 5*time.Second, "dial + RPC timeout")
	flag.Parse()

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()

	conn, err := grpc.NewClient(*addr, grpc.WithTransportCredentials(insecure.NewCredentials()))
	if err != nil {
		return fmt.Errorf("create client for %s: %w", *addr, err)
	}
	defer conn.Close()

	if *token != "" {
		ctx = metadata.AppendToOutgoingContext(ctx, "authorization", "Bearer "+*token)
	}

	var reqBody, respBody []byte
	err = conn.Invoke(ctx, *method, &reqBody, &respBody, grpc.ForceCodec(rawCodec{}))

	st, ok := status.FromError(err)
	if !ok {
		// Not a gRPC status at all — a transport-level failure (connection
		// refused, DNS, TLS handshake, deadline before headers). Report it
		// distinctly so the caller doesn't mistake "couldn't connect" for a
		// gRPC status code.
		return fmt.Errorf("non-gRPC transport error dialing %s: %w", *addr, err)
	}

	fmt.Println(st.Code().String())
	return nil
}

// rawCodec passes request/response bytes through unmodified instead of
// proto-marshaling them, so this probe never needs Spark Connect's actual
// protobuf message types — only the raw gRPC status code the call returns.
// It registers under the "proto" content-subtype name so it satisfies
// grpc-go's expectation that ForceCodec's codec matches the wire
// content-subtype grpc-go itself sends by default.
type rawCodec struct{}

func (rawCodec) Marshal(v any) ([]byte, error) {
	b, ok := v.(*[]byte)
	if !ok {
		return nil, fmt.Errorf("rawCodec: Marshal expects *[]byte, got %T", v)
	}
	return *b, nil
}

func (rawCodec) Unmarshal(data []byte, v any) error {
	b, ok := v.(*[]byte)
	if !ok {
		return fmt.Errorf("rawCodec: Unmarshal expects *[]byte, got %T", v)
	}
	*b = data
	return nil
}

func (rawCodec) Name() string { return "proto" }
