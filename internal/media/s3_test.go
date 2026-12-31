package media

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

func TestNewHandlerRejectsUnknownDriver(t *testing.T) {
	if _, err := NewHandler(nil, "gcs", "", "https://example.com", make([]byte, 32), 1024); err == nil {
		t.Fatal("expected error for unsupported storage driver")
	}
}

func TestNewS3StoreValidatesRequiredFields(t *testing.T) {
	cases := []S3Config{
		{Bucket: "b", AccessKey: "ak", SecretKey: "sk"},
		{Endpoint: "ftp://bad", Bucket: "b", AccessKey: "ak", SecretKey: "sk"},
		{Endpoint: "https://example.r2.cloudflarestorage.com", AccessKey: "ak", SecretKey: "sk"},
		{Endpoint: "https://example.r2.cloudflarestorage.com", Bucket: "b"},
	}
	for i, c := range cases {
		if _, err := NewS3Store(c); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}
}

func TestS3SigV4PresignDeterministicAndEncoding(t *testing.T) {
	store, err := NewS3Store(S3Config{
		Endpoint:  "https://acct.r2.cloudflarestorage.com:443",
		Bucket:    "still-blobs",
		Region:    "auto",
		AccessKey: "AKIA_TEST",
		SecretKey: "SECRET_TEST",
	})
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}
	fixed := time.Date(2026, 12, 31, 12, 0, 0, 0, time.UTC)
	store.nowFn = func() time.Time { return fixed }

	key := "550e8400-e29b-41d4-a716-446655440000.enc"
	u1, exp1, err := store.PresignPut(key, 15*time.Minute)
	if err != nil {
		t.Fatalf("PresignPut: %v", err)
	}
	u2, exp2, err := store.PresignPut(key, 15*time.Minute)
	if err != nil {
		t.Fatalf("PresignPut repeat: %v", err)
	}
	if u1 != u2 || exp1 != exp2 {
		t.Fatal("expected deterministic presigned URL for fixed timestamp")
	}
	parsed, err := url.Parse(u1)
	if err != nil {
		t.Fatalf("parse URL: %v", err)
	}
	if parsed.Host != "acct.r2.cloudflarestorage.com" {
		t.Fatalf("expected default :443 stripped from host, got %q", parsed.Host)
	}
	if parsed.Path != "/still-blobs/"+key {
		t.Fatalf("unexpected path-style URI: %q", parsed.Path)
	}
	q := parsed.Query()
	if q.Get("X-Amz-Algorithm") != "AWS4-HMAC-SHA256" ||
		q.Get("X-Amz-SignedHeaders") != "host" ||
		q.Get("X-Amz-Expires") != "900" ||
		q.Get("X-Amz-Credential") != "AKIA_TEST/20261231/auto/s3/aws4_request" ||
		len(q.Get("X-Amz-Signature")) != 64 {
		t.Fatalf("unexpected SigV4 query parameters: %v", q)
	}
	if strings.Contains(u1, "+") {
		t.Fatalf("query string must use RFC3986 encoding, not '+': %s", u1)
	}
	if awsPercentEncode("a b~c/d") != "a%20b~c%2Fd" {
		t.Fatalf("unexpected awsPercentEncode output: %q", awsPercentEncode("a b~c/d"))
	}
}

func TestS3LifecycleAndSizeVerification(t *testing.T) {
	var mu sync.Mutex
	objects := map[string][]byte{}

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("X-Amz-Signature") == "" {
			http.Error(w, "missing sig", http.StatusForbidden)
			return
		}
		key := strings.TrimPrefix(r.URL.Path, "/still-blobs/")
		switch r.Method {
		case http.MethodPut:
			body, _ := io.ReadAll(r.Body)
			mu.Lock()
			objects[key] = body
			mu.Unlock()
			w.WriteHeader(http.StatusOK)
		case http.MethodHead:
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.Header().Set("Content-Length", strconv.Itoa(len(data)))
			w.WriteHeader(http.StatusOK)
		case http.MethodGet:
			mu.Lock()
			data, ok := objects[key]
			mu.Unlock()
			if !ok {
				w.WriteHeader(http.StatusNotFound)
				return
			}
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write(data)
		case http.MethodDelete:
			mu.Lock()
			delete(objects, key)
			mu.Unlock()
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusMethodNotAllowed)
		}
	}))
	defer srv.Close()

	store, err := NewS3Store(S3Config{
		Endpoint:  srv.URL,
		Bucket:    "still-blobs",
		Region:    "auto",
		AccessKey: "ak",
		SecretKey: "sk",
	})
	if err != nil {
		t.Fatalf("NewS3Store: %v", err)
	}
	h, err := NewHandler(nil, "s3", "", "https://still.publicvm.com", make([]byte, 32), 1024)
	if err != nil {
		t.Fatalf("NewHandler: %v", err)
	}
	h.SetS3Store(store)

	key := "550e8400-e29b-41d4-a716-446655440000.enc"
	ctx := context.Background()

	// Not uploaded yet
	ok, err := h.VerifyAndConsumeS3Upload(ctx, key, 11)
	if err != nil || ok {
		t.Fatalf("expected (false, nil) before upload, got (%v, %v)", ok, err)
	}

	// Upload matching payload
	putURL, _, err := store.PresignPut(key, 5*time.Minute)
	if err != nil {
		t.Fatalf("PresignPut: %v", err)
	}
	req, _ := http.NewRequest(http.MethodPut, putURL, strings.NewReader("cipherbytes"))
	resp, err := http.DefaultClient.Do(req)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("PUT failed: resp=%v err=%v", resp, err)
	}
	_ = resp.Body.Close()

	ok, err = h.VerifyAndConsumeS3Upload(ctx, key, 11)
	if err != nil || !ok {
		t.Fatalf("expected verified upload (true, nil), got (%v, %v)", ok, err)
	}

	// Size mismatch deletes tampered object
	ok, err = h.VerifyAndConsumeS3Upload(ctx, key, 999)
	if err != nil || ok {
		t.Fatalf("expected mismatch rejection (false, nil), got (%v, %v)", ok, err)
	}
	if _, err := store.HeadObject(ctx, key); err != ErrObjectNotFound {
		t.Fatalf("expected mismatched object deleted, got err=%v", err)
	}

	// Delete of absent key is idempotent
	if err := store.DeleteObject(ctx, key); err != nil {
		t.Fatalf("expected idempotent 404 delete, got %v", err)
	}
}
