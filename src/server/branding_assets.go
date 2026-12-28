package server

import (
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
)

const maxBrandImageAssetSize = paths.BrandAssetMaxSize

func (s *Server) handleConfigAsset(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("filename")
	if name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, `/\\`) {
		http.NotFound(w, r)
		return
	}
	extension := strings.ToLower(filepath.Ext(name))
	contentType := mime.TypeByExtension(extension)
	if !supportedBrandImageAssetExtension(extension) || !strings.HasPrefix(contentType, "image/") {
		http.NotFound(w, r)
		return
	}
	assetsPath := filepath.Join(paths.DataDir(), "assets")
	assetsInfo, err := os.Lstat(assetsPath)
	if err != nil || assetsInfo.Mode()&os.ModeSymlink != 0 || !assetsInfo.IsDir() || assetsInfo.Mode().Perm() != 0o700 {
		http.NotFound(w, r)
		return
	}
	root, err := os.OpenRoot(assetsPath)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = root.Close() }()
	fileInfo, err := root.Lstat(name)
	if err != nil || fileInfo.Mode()&os.ModeSymlink != 0 || !fileInfo.Mode().IsRegular() || fileInfo.Size() > maxBrandImageAssetSize || fileInfo.Mode().Perm() != 0o600 {
		http.NotFound(w, r)
		return
	}
	file, err := root.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = file.Close() }()
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	http.ServeContent(w, r, name, fileInfo.ModTime(), file)
}

func supportedBrandImageAssetExtension(extension string) bool {
	switch extension {
	case ".ico", ".jpg", ".png", ".svg", ".webp":
		return true
	default:
		return false
	}
}
