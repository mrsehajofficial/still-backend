package web

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestWebRoutesServeHardenedAssets(t *testing.T) {
	r := chi.NewRouter()
	RegisterRoutes(r)

	htmlPaths := []string{"/", "/web", "/web/approve"}
	for _, p := range htmlPaths {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", p, rec.Code)
		}
		if rec.Header().Get("Content-Security-Policy") == "" {
			t.Fatalf("%s missing CSP header", p)
		}
		if rec.Header().Get("X-Frame-Options") != "DENY" {
			t.Fatalf("%s missing X-Frame-Options DENY", p)
		}
		if !strings.Contains(rec.Body.String(), "Still") {
			t.Fatalf("%s missing Still branding", p)
		}
	}

	assets := map[string]string{
		"/styles.css":                "text/css",
		"/app.js":                    "javascript",
		"/web.js":                    "javascript",
		"/approve.js":                "javascript",
		"/fonts/geist_regular.ttf":   "font/ttf",
		"/fonts/geist_medium.ttf":    "font/ttf",
		"/fonts/geist_semibold.ttf":  "font/ttf",
		"/fonts/doto_700.ttf":        "font/ttf",
		"/fonts/doto_900.ttf":        "font/ttf",
	}
	for p, wantCT := range assets {
		req := httptest.NewRequest(http.MethodGet, p, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d", p, rec.Code)
		}
		if !strings.Contains(rec.Header().Get("Content-Type"), wantCT) {
			t.Fatalf("%s unexpected content-type %q", p, rec.Header().Get("Content-Type"))
		}
	}
}
