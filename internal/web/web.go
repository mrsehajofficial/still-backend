package web

import (
	"embed"
	"io/fs"
	"net/http"
)

//go:embed static/*
var staticFS embed.FS

const siteCSP = "default-src 'self'; font-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self'; connect-src 'self'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'"

func setHTMLHeaders(w http.ResponseWriter, cacheControl string) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Frame-Options", "DENY")
	w.Header().Set("Referrer-Policy", "no-referrer")
	w.Header().Set("Content-Security-Policy", siteCSP)
	w.Header().Set("Cache-Control", cacheControl)
}

func serveEmbedded(sub fs.FS, name, contentType, cacheControl string, isHTML bool) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		data, err := fs.ReadFile(sub, name)
		if err != nil {
			http.NotFound(w, nil)
			return
		}
		if isHTML {
			setHTMLHeaders(w, cacheControl)
		} else {
			w.Header().Set("Content-Type", contentType)
			w.Header().Set("X-Content-Type-Options", "nosniff")
			w.Header().Set("Cache-Control", cacheControl)
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write(data)
	}
}

// RegisterRoutes mounts the Still showcase website, Web Connect QR portal, and static assets.
func RegisterRoutes(r interface {
	Get(pattern string, h http.HandlerFunc)
}) {
	sub, err := fs.Sub(staticFS, "static")
	if err != nil {
		panic(err)
	}
	r.Get("/", serveEmbedded(sub, "index.html", "text/html; charset=utf-8", "public, max-age=120", true))
	r.Get("/web", serveEmbedded(sub, "web.html", "text/html; charset=utf-8", "no-store", true))
	r.Get("/web/", serveEmbedded(sub, "web.html", "text/html; charset=utf-8", "no-store", true))
	r.Get("/web/approve", serveEmbedded(sub, "approve.html", "text/html; charset=utf-8", "no-store", true))
	r.Get("/styles.css", serveEmbedded(sub, "styles.css", "text/css; charset=utf-8", "public, max-age=300", false))
	r.Get("/app.js", serveEmbedded(sub, "app.js", "application/javascript; charset=utf-8", "public, max-age=300", false))
	r.Get("/web.js", serveEmbedded(sub, "web.js", "application/javascript; charset=utf-8", "public, max-age=300", false))
	r.Get("/approve.js", serveEmbedded(sub, "approve.js", "application/javascript; charset=utf-8", "public, max-age=300", false))

	for _, f := range []string{
		"geist_regular.ttf",
		"geist_medium.ttf",
		"geist_semibold.ttf",
		"doto_700.ttf",
		"doto_900.ttf",
	} {
		r.Get("/fonts/"+f, serveEmbedded(sub, "fonts/"+f, "font/ttf", "public, max-age=86400", false))
	}
}
