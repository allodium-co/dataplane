package sparkgate

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"maps"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"
)

// AWS Signature Version 4 for S3, for the one request the probe makes: a
// GET with no body. It is written out here rather than taken from an SDK
// because one signed GET is all the gateway sends to an object store.
const (
	sigV4Algorithm = "AWS4-HMAC-SHA256"
	s3Service      = "s3"
	// emptyPayloadSHA256 is the SHA-256 of an empty body, which S3 wants in
	// x-amz-content-sha256 and as the canonical request's payload hash.
	emptyPayloadSHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
	signedHeaders      = "host;x-amz-content-sha256;x-amz-date"
	amzDateFormat      = "20060102T150405Z"
	scopeDateFormat    = "20060102"
)

// credentials is a storage key. Neither field is ever logged or put in an
// error.
type credentials struct {
	accessKey, secretKey string
}

// signV4 signs req, a bodiless request to the host in its URL, with cred
// for region at now, setting x-amz-date, x-amz-content-sha256 and
// Authorization.
func signV4(req *http.Request, cred credentials, region string, now time.Time) {
	now = now.UTC()
	amzDate := now.Format(amzDateFormat)
	day := now.Format(scopeDateFormat)
	scope := day + "/" + region + "/" + s3Service + "/aws4_request"
	req.Header.Set("X-Amz-Date", amzDate)
	req.Header.Set("X-Amz-Content-Sha256", emptyPayloadSHA256)
	toSign := sigV4Algorithm + "\n" + amzDate + "\n" + scope + "\n" + hexSHA256(canonicalRequest(req, amzDate))
	signature := hex.EncodeToString(hmacSHA256(signingKey(cred.secretKey, day, region), toSign))
	req.Header.Set("Authorization", sigV4Algorithm+" Credential="+cred.accessKey+"/"+scope+
		", SignedHeaders="+signedHeaders+", Signature="+signature)
}

// canonicalRequest is req as SigV4 hashes it. The host is the URL's, which
// is the Host header the HTTP client sends for a request whose Host field
// is unset.
func canonicalRequest(req *http.Request, amzDate string) string {
	path := req.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	headers := "host:" + req.URL.Host + "\n" +
		"x-amz-content-sha256:" + emptyPayloadSHA256 + "\n" +
		"x-amz-date:" + amzDate + "\n"
	return strings.Join([]string{req.Method, path, canonicalQuery(req.URL.Query()), headers, signedHeaders, emptyPayloadSHA256}, "\n")
}

// canonicalQuery sorts the parameters by name, then value, and escapes
// each as SigV4 does: everything but unreserved characters, a space as %20.
func canonicalQuery(q url.Values) string {
	var parts []string
	for _, k := range slices.Sorted(maps.Keys(q)) {
		for _, v := range slices.Sorted(slices.Values(q[k])) {
			parts = append(parts, sigV4Escape(k)+"="+sigV4Escape(v))
		}
	}
	return strings.Join(parts, "&")
}

func sigV4Escape(s string) string {
	return strings.ReplaceAll(url.QueryEscape(s), "+", "%20")
}

func signingKey(secret, day, region string) []byte {
	k := hmacSHA256([]byte("AWS4"+secret), day)
	k = hmacSHA256(k, region)
	k = hmacSHA256(k, s3Service)
	return hmacSHA256(k, "aws4_request")
}

func hmacSHA256(key []byte, data string) []byte {
	m := hmac.New(sha256.New, key)
	m.Write([]byte(data))
	return m.Sum(nil)
}

func hexSHA256(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
