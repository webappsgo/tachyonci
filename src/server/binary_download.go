package server

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
)

type binaryRelease struct {
	Version string `json:"version"`
	SHA256  string `json:"sha256"`
}

func discoverBinaryVersions(kind, directory string) map[string]binaryRelease {
	result := make(map[string]binaryRelease)
	if directory == "" {
		directory = filepath.Join(paths.DataDir(), kind)
	}
	versionBytes, err := os.ReadFile(filepath.Join(directory, "version.txt"))
	if err != nil {
		return result
	}
	version := strings.TrimSpace(string(versionBytes))
	if version == "" || strings.ContainsAny(version, "\r\n") {
		return result
	}
	checksumBytes, err := os.ReadFile(filepath.Join(directory, "sha256.txt"))
	if err != nil {
		return result
	}
	checksums := parseChecksums(string(checksumBytes))
	entries, err := os.ReadDir(directory)
	if err != nil {
		return result
	}
	prefix := paths.ProjectName + "-" + kind + "-"
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		platform := strings.TrimPrefix(entry.Name(), prefix)
		platform = strings.TrimSuffix(platform, ".exe")
		if !validPlatform(platform) {
			continue
		}
		if expected := checksums[entry.Name()]; expected != "" {
			actual, err := hashFile(filepath.Join(directory, entry.Name()))
			if err == nil && strings.EqualFold(expected, actual) {
				result[platform] = binaryRelease{Version: version, SHA256: actual}
			} else {
				log.Printf("binary release checksum mismatch; not publishing %s", entry.Name())
			}
		} else {
			log.Printf("binary release checksum is missing; not publishing %s", entry.Name())
		}
	}
	return result
}

func parseChecksums(contents string) map[string]string {
	checksums := make(map[string]string)
	for _, line := range strings.Split(contents, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 2 && len(fields[0]) == sha256.Size*2 {
			if _, err := hex.DecodeString(fields[0]); err == nil {
				checksums[filepath.Base(fields[1])] = strings.ToLower(fields[0])
			}
		}
	}
	return checksums
}

func validPlatform(platform string) bool {
	parts := strings.Split(platform, "-")
	if len(parts) != 2 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, r := range part {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') {
				return false
			}
		}
	}
	return true
}

func hashFile(path string) (string, error) {
	file, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil {
		return "", err
	}
	if !info.Mode().IsRegular() {
		return "", fmt.Errorf("binary is not a regular file")
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		return "", err
	}
	return hex.EncodeToString(hash.Sum(nil)), nil
}

func (s *Server) handleCLIBinary(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if s == nil || s.config == nil || strings.TrimSpace(s.config.Server.APIVersion) == "" {
		http.NotFound(w, r)
		return
	}
	routePrefix := "/api/" + s.config.Server.APIVersion + "/cli/binaries/"
	if !strings.HasPrefix(r.URL.Path, routePrefix) {
		http.NotFound(w, r)
		return
	}
	name := strings.TrimPrefix(r.URL.Path, routePrefix)
	if name == "" || filepath.Base(name) != name || strings.Contains(name, "..") {
		http.NotFound(w, r)
		return
	}
	if s.config != nil && s.config.CLI.RequireAuth && !s.validBinaryBearer(r) {
		w.Header().Set("WWW-Authenticate", "Bearer realm=\"tachyonci\"")
		localizedHTTPError(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	directory := s.cliBinaryDirectory()
	path := filepath.Join(directory, name)
	if _, err := os.Stat(path); err != nil {
		http.NotFound(w, r)
		return
	}
	metadata := discoverBinaryVersions("cli", directory)
	prefix := paths.ProjectName + "-cli-"
	platform := strings.TrimSuffix(strings.TrimPrefix(name, prefix), ".exe")
	release, ok := metadata[platform]
	if !ok || !strings.HasPrefix(name, prefix) {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename=%q", name))
	w.Header().Set("X-Checksum-SHA256", release.SHA256)
	w.Header().Set("Cache-Control", "public, max-age=300")
	log.Printf("audit event=cli.update_started platform=%s version=%s remote_ip=%s", platform, release.Version, remoteIP(r.RemoteAddr))
	http.ServeFile(w, r, path)
}

func remoteIP(remoteAddr string) string {
	if remoteAddr == "tor" || remoteAddr == "i2p" {
		return remoteAddr
	}
	if strings.HasPrefix(remoteAddr, "tor:") {
		circuit := strings.TrimPrefix(remoteAddr, "tor:")
		if circuit != "" {
			if _, err := strconv.ParseUint(circuit, 10, 32); err == nil {
				return remoteAddr
			}
		}
		return "tor"
	}
	address, ok := normalizeIPValue(remoteAddr)
	if !ok {
		return "unknown"
	}
	return address.String()
}

func (s *Server) cliBinaryDirectory() string {
	if s.config != nil && s.config.CLI.BinaryDirectory != "" {
		return s.config.CLI.BinaryDirectory
	}
	return filepath.Join(paths.DataDir(), "cli")
}

func (s *Server) validBinaryBearer(r *http.Request) bool {
	parts := strings.Fields(r.Header.Get("Authorization"))
	if len(parts) != 2 || !strings.EqualFold(parts[0], "Bearer") || parts[1] == "" {
		return false
	}
	token := parts[1]
	if strings.HasPrefix(token, "adm_") {
		_, err := s.adminMiddleware.AccountFromRequest(r)
		return err == nil
	}
	if strings.HasPrefix(token, "casci_") {
		_, err := s.userService.GetByAPIToken(r.Context(), token)
		return err == nil
	}
	_, _, err := s.userMiddleware.ResolveBearer(r.Context(), token)
	return err == nil
}
