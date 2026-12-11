package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"testing/fstest"

	"github.com/stretchr/testify/require"
)

func TestSPAHandler(t *testing.T) {
	mockFS := fstest.MapFS{
		"index.html":        &fstest.MapFile{Data: []byte(`<!doctype html><div id="root"></div>`)},
		"assets/app.js":     &fstest.MapFile{Data: []byte(`console.log("ok")`)},
	}
	h := http.StripPrefix("/ui", spaHandler(mockFS))

	// Index page
	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.True(t, strings.Contains(rec.Body.String(), `<div id="root"></div>`))

	// Static asset
	reqAsset := httptest.NewRequest(http.MethodGet, "/ui/assets/app.js", nil)
	recAsset := httptest.NewRecorder()
	h.ServeHTTP(recAsset, reqAsset)
	require.Equal(t, http.StatusOK, recAsset.Code)
	require.Contains(t, recAsset.Body.String(), `console.log("ok")`)

	// SPA fallback route
	reqFallback := httptest.NewRequest(http.MethodGet, "/ui/proxies", nil)
	recFallback := httptest.NewRecorder()
	h.ServeHTTP(recFallback, reqFallback)
	require.Equal(t, http.StatusOK, recFallback.Code)
	require.True(t, strings.Contains(recFallback.Body.String(), `<div id="root"></div>`))
}

func TestHandlerAvailability(t *testing.T) {
	h := http.StripPrefix("/ui", Handler())
	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	// When ui/dist is present (or built with -tags embed_ui) returns 200;
	// on a clean CI checkout without ui/dist returns 503 gracefully.
	require.Contains(t, []int{http.StatusOK, http.StatusServiceUnavailable}, rec.Code)
}
