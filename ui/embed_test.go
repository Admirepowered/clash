package ui

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestEmbeddedUIHandler(t *testing.T) {
	h := http.StripPrefix("/ui", Handler())

	// Index page
	req := httptest.NewRequest(http.MethodGet, "/ui/", nil)
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	require.Equal(t, http.StatusOK, rec.Code)
	require.True(t, strings.Contains(rec.Body.String(), `<div id="root"></div>`))
	require.True(t, strings.Contains(rec.Body.String(), `/ui/assets/`))

	// SPA fallback route
	req2 := httptest.NewRequest(http.MethodGet, "/ui/proxies", nil)
	rec2 := httptest.NewRecorder()
	h.ServeHTTP(rec2, req2)
	require.Equal(t, http.StatusOK, rec2.Code)
	require.True(t, strings.Contains(rec2.Body.String(), `<div id="root"></div>`))
}
