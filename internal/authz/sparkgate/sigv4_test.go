package sparkgate

import (
	"net/http"
	"net/url"
	"testing"
	"time"
)

// The key and secret of AWS's own SigV4 examples, which open nothing.
var awsExampleKey = credentials{accessKey: "AKIAIOSFODNN7EXAMPLE", secretKey: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"} //nolint:gosec // AWS's published example key

func TestSignV4(t *testing.T) {
	tests := []struct {
		name, url, region string
		at                time.Time
		scope, signature  string
	}{
		{
			// The "GET Bucket (List Objects)" example of AWS's S3 SigV4
			// documentation.
			name:      "AWS documentation example",
			url:       "https://examplebucket.s3.amazonaws.com/?max-keys=2&prefix=J",
			region:    "us-east-1",
			at:        time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC),
			scope:     "20130524/us-east-1/s3/aws4_request",
			signature: "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		},
		{
			// An empty path is signed as "/", as it is sent.
			name:      "AWS documentation example without a path",
			url:       "https://examplebucket.s3.amazonaws.com?max-keys=2&prefix=J",
			region:    "us-east-1",
			at:        time.Date(2013, 5, 24, 0, 0, 0, 0, time.UTC),
			scope:     "20130524/us-east-1/s3/aws4_request",
			signature: "34b48302e7b5fa45bde8084f4b7868a86f0a534bc59db6670ed5711ef69dc6f7",
		},
		{
			// The probe's own request on a path-style endpoint with a port,
			// as botocore's S3SigV4Auth signs it; signed in UTC whatever the
			// clock's zone.
			name:      "probe request",
			url:       "http://minio.example:9000/lakehouse?list-type=2&max-keys=0",
			region:    "eu-central-1",
			at:        time.Date(2026, 12, 7, 11, 11, 12, 0, time.FixedZone("CET", 3600)),
			scope:     "20261207/eu-central-1/s3/aws4_request",
			signature: "da44ba26e75e51bbf549ea7379a780a7988149b9ccaecb247f6539f44ee82cec",
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			req, err := http.NewRequestWithContext(t.Context(), http.MethodGet, tc.url, nil)
			if err != nil {
				t.Fatal(err)
			}
			signV4(req, awsExampleKey, tc.region, tc.at)
			want := "AWS4-HMAC-SHA256 Credential=" + awsExampleKey.accessKey + "/" + tc.scope +
				", SignedHeaders=host;x-amz-content-sha256;x-amz-date, Signature=" + tc.signature
			if got := req.Header.Get("Authorization"); got != want {
				t.Fatalf("Authorization =\n%s\nwant\n%s", got, want)
			}
			if got := req.Header.Get("X-Amz-Content-Sha256"); got != emptyPayloadSHA256 {
				t.Errorf("x-amz-content-sha256 = %q", got)
			}
			if got := req.Header.Get("X-Amz-Date"); got != tc.at.UTC().Format(amzDateFormat) {
				t.Errorf("x-amz-date = %q", got)
			}
		})
	}
}

func TestCanonicalQuery(t *testing.T) {
	q := url.Values{"prefix": {"a b", "a+b"}, "list-type": {"2"}, "empty": {""}, "tilde": {"~x/y"}}
	want := "empty=&list-type=2&prefix=a%20b&prefix=a%2Bb&tilde=~x%2Fy"
	if got := canonicalQuery(q); got != want {
		t.Fatalf("canonicalQuery = %q, want %q", got, want)
	}
	if got := canonicalQuery(nil); got != "" {
		t.Fatalf("canonicalQuery(nil) = %q", got)
	}
}
