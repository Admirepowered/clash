//go:build !embed_ui

package ui

import (
	"net/http"
	"os"
	"path/filepath"
)

func resolveDistDir() string {
	candidates := []string{
		filepath.Join("ui", "dist"),
		"dist",
	}
	if exe, err := os.Executable(); err == nil {
		exeDir := filepath.Dir(exe)
		candidates = append(candidates,
			filepath.Join(exeDir, "ui", "dist"),
			filepath.Join(exeDir, "..", "ui", "dist"),
		)
	}
	for _, dir := range candidates {
		if st, err := os.Stat(filepath.Join(dir, "index.html")); err == nil && !st.IsDir() {
			return dir
		}
	}
	return ""
}

// Handler returns a native net/http handler serving Control UI from ui/dist on disk
// when built without -tags embed_ui.
func Handler() http.Handler {
	if dir := resolveDistDir(); dir != "" {
		return spaHandler(os.DirFS(dir))
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(http.StatusServiceUnavailable)
		_, _ = w.Write([]byte("Control UI not built yet. Run `npm install && npm run build` in ui/src (or build Clash with `-tags embed_ui`).\n"))
	})
}
