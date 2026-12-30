package server

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-chi/chi/v5"
)

func TestLegalPagesServeHardenedHTML(t *testing.T) {
	r := chi.NewRouter()
	registerLegalRoutes(r)

	for _, path := range []string{"/privacy", "/terms", "/account-deletion", "/support"} {
		req := httptest.NewRequest(http.MethodGet, path, nil)
		rec := httptest.NewRecorder()
		r.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Fatalf("%s returned %d, expected 200", path, rec.Code)
		}
		if got := rec.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Fatalf("%s missing nosniff header, got %q", path, got)
		}
		if !strings.Contains(rec.Body.String(), "Still") {
			t.Fatalf("%s missing Still branding", path)
		}
	}
}
