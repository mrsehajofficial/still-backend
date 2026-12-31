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

	req := httptest.NewRequest(http.MethodGet, "/", nil)
	rec := httptest.NewRecorder()
	r.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("/ returned %d", rec.Code)
	}
	if rec.Header().Get("Content-Security-Policy") == "" {
		t.Fatal("/ missing CSP header")
	}
	if rec.Header().Get("X-Frame-Options") != "DENY" {
		t.Fatal("/ missing X-Frame-Options DENY")
	}
	if !strings.Contains(rec.Body.String(), "Still") {
		t.Fatal("/ missing Still branding")
	}
	if strings.Contains(rec.Body.String(), `href="/web"`) {
		t.Fatal("/ should not link to removed /web portal")
	}

	for _, removed := range []string{"/web", "/web/", "/web/approve", "/web.js", "/approve.js"} {
		req := httptest.NewRequest(http.MethodGet, removed, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusNotFound {
			t.Fatalf("expected removed route %s to return 404, got %d", removed, rec.Code)
		}
	}

	assets := map[string]string{
		"/styles.css":               "text/css",
		"/app.js":                   "javascript",
		"/fonts/geist_regular.ttf":  "font/ttf",
		"/fonts/geist_medium.ttf":   "font/ttf",
		"/fonts/geist_semibold.ttf": "font/ttf",
		"/fonts/doto_700.ttf":       "font/ttf",
		"/fonts/doto_900.ttf":       "font/ttf",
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
