package media

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strconv"
	"strings"
	"time"
)

var ErrObjectNotFound = errors.New("s3 object not found")

// S3Config holds connection settings for any S3-compatible object store
// (Cloudflare R2, AWS S3, Backblaze B2, MinIO).
type S3Config struct {
	Endpoint       string // Required, e.g. https://<account-id>.r2.cloudflarestorage.com
	PublicEndpoint string // Optional override used only for client-facing presigned URLs
	Bucket         string
	Region         string // Use "auto" for Cloudflare R2
	AccessKey      string
	SecretKey      string
}

// S3Store implements pure-Go path-style AWS Signature V4 presigning and
// lightweight HEAD/DELETE checks without pulling in heavy cloud SDKs.
type S3Store struct {
	endpoint       *url.URL
	publicEndpoint *url.URL
	bucket         string
	region         string
	accessKey      string
	secretKey      string
	httpClient     *http.Client
	nowFn          func() time.Time
}

func NewS3Store(cfg S3Config) (*S3Store, error) {
	rawEP := strings.TrimRight(strings.TrimSpace(cfg.Endpoint), "/")
	if rawEP == "" {
		return nil, errors.New("STILL_S3_ENDPOINT is required when STILL_STORAGE_DRIVER=s3")
	}
	ep, err := parseEndpointURL(rawEP)
	if err != nil {
		return nil, fmt.Errorf("invalid STILL_S3_ENDPOINT: %w", err)
	}
	pubEP := ep
	if rawPub := strings.TrimRight(strings.TrimSpace(cfg.PublicEndpoint), "/"); rawPub != "" {
		p, pErr := parseEndpointURL(rawPub)
		if pErr != nil {
			return nil, fmt.Errorf("invalid STILL_S3_PUBLIC_ENDPOINT: %w", pErr)
		}
		pubEP = p
	}
	bucket := strings.TrimSpace(cfg.Bucket)
	if bucket == "" {
		return nil, errors.New("STILL_S3_BUCKET is required when STILL_STORAGE_DRIVER=s3")
	}
	accessKey := strings.TrimSpace(cfg.AccessKey)
	secretKey := strings.TrimSpace(cfg.SecretKey)
	if accessKey == "" || secretKey == "" {
		return nil, errors.New("STILL_S3_ACCESS_KEY and STILL_S3_SECRET_KEY are required when STILL_STORAGE_DRIVER=s3")
	}
	region := strings.TrimSpace(cfg.Region)
	if region == "" {
		region = "us-east-1"
	}
	return &S3Store{
		endpoint:       ep,
		publicEndpoint: pubEP,
		bucket:         bucket,
		region:         region,
		accessKey:      accessKey,
		secretKey:      secretKey,
		httpClient:     &http.Client{Timeout: 8 * time.Second},
		nowFn:          time.Now,
	}, nil
}

func parseEndpointURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "https" && u.Scheme != "http" {
		return nil, errors.New("scheme must be https or http")
	}
	if u.Host == "" {
		return nil, errors.New("host is required")
	}
	return u, nil
}

func (s *S3Store) PresignPut(objectKey string, ttl time.Duration) (string, int64, error) {
	return s.presign(s.publicEndpoint, http.MethodPut, objectKey, ttl)
}

func (s *S3Store) PresignGet(objectKey string, ttl time.Duration) (string, int64, error) {
	return s.presign(s.publicEndpoint, http.MethodGet, objectKey, ttl)
}

func (s *S3Store) HeadObject(ctx context.Context, objectKey string) (int64, error) {
	u, _, err := s.presign(s.endpoint, http.MethodHead, objectKey, 2*time.Minute)
	if err != nil {
		return 0, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, u, nil)
	if err != nil {
		return 0, err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound {
		return 0, ErrObjectNotFound
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return 0, fmt.Errorf("s3 HEAD failed with status %d", resp.StatusCode)
	}
	if resp.ContentLength < 0 {
		return 0, errors.New("s3 HEAD missing Content-Length")
	}
	return resp.ContentLength, nil
}

func (s *S3Store) DeleteObject(ctx context.Context, objectKey string) error {
	u, _, err := s.presign(s.endpoint, http.MethodDelete, objectKey, 2*time.Minute)
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, u, nil)
	if err != nil {
		return err
	}
	resp, err := s.httpClient.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode == http.StatusNotFound || (resp.StatusCode >= 200 && resp.StatusCode < 300) {
		return nil
	}
	return fmt.Errorf("s3 DELETE failed with status %d", resp.StatusCode)
}

func (s *S3Store) presign(base *url.URL, method, objectKey string, ttl time.Duration) (string, int64, error) {
	if err := validateObjectKey(objectKey); err != nil {
		return "", 0, err
	}
	expiresSec := int64(ttl.Seconds())
	if expiresSec < 1 {
		expiresSec = 60
	}
	if expiresSec > 7*24*3600 {
		expiresSec = 7 * 24 * 3600
	}

	now := s.nowFn().UTC()
	amzDate := now.Format("20060102T150405Z")
	dateStamp := now.Format("20060102")
	scope := dateStamp + "/" + s.region + "/s3/aws4_request"

	basePath := strings.TrimRight(base.Path, "/")
	rawPath := basePath + "/" + s.bucket + "/" + objectKey
	canonicalURI := canonicalizePath(rawPath)
	host := canonicalHost(base)

	queryPairs := [][2]string{
		{"X-Amz-Algorithm", "AWS4-HMAC-SHA256"},
		{"X-Amz-Credential", s.accessKey + "/" + scope},
		{"X-Amz-Date", amzDate},
		{"X-Amz-Expires", strconv.FormatInt(expiresSec, 10)},
		{"X-Amz-SignedHeaders", "host"},
	}
	sort.Slice(queryPairs, func(i, j int) bool {
		if queryPairs[i][0] == queryPairs[j][0] {
			return queryPairs[i][1] < queryPairs[j][1]
		}
		return queryPairs[i][0] < queryPairs[j][0]
	})
	var qBuilder strings.Builder
	for i, kv := range queryPairs {
		if i > 0 {
			qBuilder.WriteByte('&')
		}
		qBuilder.WriteString(awsPercentEncode(kv[0]))
		qBuilder.WriteByte('=')
		qBuilder.WriteString(awsPercentEncode(kv[1]))
	}
	canonicalQuery := qBuilder.String()

	canonicalReq := strings.Join([]string{
		method,
		canonicalURI,
		canonicalQuery,
		"host:" + host + "\n",
		"host",
		"UNSIGNED-PAYLOAD",
	}, "\n")
	reqHash := sha256Hex(canonicalReq)
	stringToSign := strings.Join([]string{
		"AWS4-HMAC-SHA256",
		amzDate,
		scope,
		reqHash,
	}, "\n")

	signingKey := deriveSigningKey(s.secretKey, dateStamp, s.region, "s3")
	sig := hex.EncodeToString(hmacSHA256(signingKey, stringToSign))

	finalURL := fmt.Sprintf("%s://%s%s?%s&X-Amz-Signature=%s", base.Scheme, host, canonicalURI, canonicalQuery, sig)
	return finalURL, now.Add(time.Duration(expiresSec) * time.Second).Unix(), nil
}

func canonicalHost(u *url.URL) string {
	hostname := strings.ToLower(u.Hostname())
	port := u.Port()
	if port == "" || (u.Scheme == "https" && port == "443") || (u.Scheme == "http" && port == "80") {
		if strings.Contains(hostname, ":") {
			return "[" + hostname + "]"
		}
		return hostname
	}
	if strings.Contains(hostname, ":") {
		return "[" + hostname + "]:" + port
	}
	return hostname + ":" + port
}

func canonicalizePath(p string) string {
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	parts := strings.Split(p, "/")
	for i, part := range parts {
		parts[i] = awsPercentEncode(part)
	}
	return strings.Join(parts, "/")
}

func awsPercentEncode(s string) string {
	const hexChars = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'A' && c <= 'Z') ||
			(c >= 'a' && c <= 'z') ||
			(c >= '0' && c <= '9') ||
			c == '-' || c == '_' || c == '.' || c == '~' {
			b.WriteByte(c)
		} else {
			b.WriteByte('%')
			b.WriteByte(hexChars[c>>4])
			b.WriteByte(hexChars[c&0x0F])
		}
	}
	return b.String()
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func hmacSHA256(key []byte, data string) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(data))
	return mac.Sum(nil)
}

func deriveSigningKey(secretKey, dateStamp, region, service string) []byte {
	kDate := hmacSHA256([]byte("AWS4"+secretKey), dateStamp)
	kRegion := hmacSHA256(kDate, region)
	kService := hmacSHA256(kRegion, service)
	return hmacSHA256(kService, "aws4_request")
}
