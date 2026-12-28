package server

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/urlutil"
	"github.com/webappsgo/tachyonci/src/paths"
)

const brandImageCacheMaxAge = 24 * time.Hour

func (s *Server) resolveBrandImage(ctx context.Context, image string) string {
	if !strings.HasPrefix(strings.ToLower(image), "https://") {
		return image
	}
	cacheDir := filepath.Join(paths.CacheDir(), "branding-images")
	if err := os.MkdirAll(cacheDir, 0o700); err != nil {
		log.Printf("WARN: branding image cache is unavailable")
		return ""
	}
	info, err := os.Lstat(cacheDir)
	if err != nil || info.Mode()&os.ModeSymlink != 0 || !info.IsDir() || info.Mode().Perm() != 0o700 {
		log.Printf("WARN: branding image cache directory is unsafe")
		return ""
	}
	key := sha256.Sum256([]byte(image))
	base := hex.EncodeToString(key[:])
	cfg := urlutil.DefaultFetchRemoteImageConfig()
	cfg.MaxSize = paths.BrandAssetMaxSize
	for _, extension := range []string{".png", ".jpg", ".webp", ".ico"} {
		name := base + extension
		path := filepath.Join(cacheDir, name)
		cached, statErr := os.Lstat(path)
		if statErr == nil && cached.Mode().IsRegular() && cached.Mode().Perm() == 0o600 && cached.Size() <= cfg.MaxSize && cached.ModTime().After(time.Now().Add(-brandImageCacheMaxAge)) && !cached.ModTime().After(time.Now()) {
			return "/branding-cache/" + name
		}
	}
	data, mediaType, err := urlutil.FetchRemoteImage(ctx, image, cfg)
	if err != nil {
		log.Printf("WARN: remote branding image could not be fetched; using the embedded default")
		return ""
	}
	extension := map[string]string{"image/png": ".png", "image/jpeg": ".jpg", "image/webp": ".webp", "image/x-icon": ".ico"}[mediaType]
	if extension == "" {
		log.Printf("WARN: remote branding image has an unsupported type; using the embedded default")
		return ""
	}
	name := base + extension
	temporary, err := os.CreateTemp(cacheDir, ".branding-image-*")
	if err != nil {
		return ""
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return ""
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return ""
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return ""
	}
	if err := temporary.Close(); err != nil {
		return ""
	}
	if err := os.Rename(temporaryPath, filepath.Join(cacheDir, name)); err != nil {
		return ""
	}
	return "/branding-cache/" + name
}

func (s *Server) handleBrandingCache(w http.ResponseWriter, r *http.Request) {
	name := r.PathValue("filename")
	if validateBrandCacheName(name) != nil {
		http.NotFound(w, r)
		return
	}
	cacheDir := filepath.Join(paths.CacheDir(), "branding-images")
	dirInfo, err := os.Lstat(cacheDir)
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o700 {
		http.NotFound(w, r)
		return
	}
	root, err := os.OpenRoot(cacheDir)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = root.Close() }()
	fileInfo, err := root.Lstat(name)
	if err != nil || !fileInfo.Mode().IsRegular() || fileInfo.Mode().Perm() != 0o600 || fileInfo.Size() > paths.BrandAssetMaxSize || time.Since(fileInfo.ModTime()) >= brandImageCacheMaxAge || fileInfo.ModTime().After(time.Now()) {
		http.NotFound(w, r)
		return
	}
	file, err := root.Open(name)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = file.Close() }()
	w.Header().Set("Content-Type", mime.TypeByExtension(filepath.Ext(name)))
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	http.ServeContent(w, r, name, fileInfo.ModTime(), file)
}

func validateBrandCacheName(name string) error {
	extension := filepath.Ext(name)
	if (extension != ".png" && extension != ".jpg" && extension != ".ico" && extension != ".webp") || len(name) != 64+len(extension) {
		return os.ErrInvalid
	}
	_, err := hex.DecodeString(strings.TrimSuffix(name, extension))
	return err
}
