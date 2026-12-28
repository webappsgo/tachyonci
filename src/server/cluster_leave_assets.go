package server

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
)

type clusterLeaveAsset struct {
	data    []byte
	deleted bool
}

type clusterLeaveAssetRow struct {
	ContentType string `json:"content_type"`
	SHA256      string `json:"sha256"`
	Data        string `json:"data"`
	Deleted     bool   `json:"deleted"`
}

func decodeClusterLeaveAssets(rows map[string]string) (map[string]clusterLeaveAsset, error) {
	assets := make(map[string]clusterLeaveAsset, len(rows))
	for key, value := range rows {
		name := strings.TrimPrefix(key, "assets.")
		if name == key || name == "" || name == "." || name == ".." || filepath.Base(name) != name || strings.ContainsAny(name, "/\\\x00") {
			return nil, fmt.Errorf("cluster asset name %q is unsafe", key)
		}
		extension := strings.ToLower(filepath.Ext(name))
		if !supportedBrandImageAssetExtension(extension) {
			return nil, fmt.Errorf("cluster asset %q has an unsupported file type", key)
		}
		decoder := json.NewDecoder(strings.NewReader(value))
		decoder.DisallowUnknownFields()
		var row clusterLeaveAssetRow
		if err := decoder.Decode(&row); err != nil {
			return nil, fmt.Errorf("cluster asset %q has invalid JSON", key)
		}
		if err := decoder.Decode(new(any)); err != io.EOF {
			return nil, fmt.Errorf("cluster asset %q has trailing JSON data", key)
		}
		if row.Deleted && row.ContentType == "" && row.SHA256 == "" && row.Data == "" {
			assets[name] = clusterLeaveAsset{deleted: true}
			continue
		}
		if row.Deleted || row.ContentType == "" || row.SHA256 == "" || row.Data == "" {
			return nil, fmt.Errorf("cluster asset %q has an incomplete content row", key)
		}
		if !clusterAssetContentTypeMatches(extension, row.ContentType) {
			return nil, fmt.Errorf("cluster asset %q has a content type that does not match its name", key)
		}
		data, err := base64.StdEncoding.DecodeString(row.Data)
		if err != nil || len(data) == 0 || int64(len(data)) > paths.BrandAssetMaxSize {
			return nil, fmt.Errorf("cluster asset %q has invalid or oversized image data", key)
		}
		digest, err := hex.DecodeString(row.SHA256)
		if err != nil || len(digest) != sha256.Size {
			return nil, fmt.Errorf("cluster asset %q has an invalid SHA-256 digest", key)
		}
		actual := sha256.Sum256(data)
		if !equalClusterAssetDigest(digest, actual[:]) {
			return nil, fmt.Errorf("cluster asset %q failed SHA-256 verification", key)
		}
		assets[name] = clusterLeaveAsset{data: data}
	}
	return assets, nil
}

func clusterAssetContentTypeMatches(extension, contentType string) bool {
	contentType = strings.TrimSpace(strings.ToLower(contentType))
	switch extension {
	case ".ico":
		return contentType == "image/x-icon" || contentType == "image/vnd.microsoft.icon"
	case ".jpg":
		return contentType == "image/jpeg"
	default:
		return contentType == strings.ToLower(mime.TypeByExtension(extension))
	}
}

func equalClusterAssetDigest(left, right []byte) bool {
	if len(left) != len(right) {
		return false
	}
	var difference byte
	for index := range left {
		difference |= left[index] ^ right[index]
	}
	return difference == 0
}

func installClusterLeaveAssets(dataDir string, rows map[string]string) (func() error, func(), error) {
	assets, err := decodeClusterLeaveAssets(rows)
	if err != nil {
		return nil, nil, err
	}
	if len(assets) == 0 {
		return func() error { return nil }, func() {}, nil
	}
	dataInfo, err := os.Lstat(dataDir)
	if err != nil || !dataInfo.IsDir() || dataInfo.Mode()&os.ModeSymlink != 0 {
		return nil, nil, fmt.Errorf("data directory for cluster assets is unsafe")
	}
	assetsDir := filepath.Join(dataDir, "assets")
	assetsInfo, err := os.Lstat(assetsDir)
	directoryCreated := false
	if os.IsNotExist(err) {
		for _, asset := range assets {
			if !asset.deleted {
				if err := os.Mkdir(assetsDir, 0o700); err != nil {
					return nil, nil, fmt.Errorf("create local asset directory: %w", err)
				}
				if err := os.Chmod(assetsDir, 0o700); err != nil {
					_ = os.Remove(assetsDir)
					return nil, nil, fmt.Errorf("secure local asset directory: %w", err)
				}
				directoryCreated = true
				break
			}
		}
	} else if err != nil {
		return nil, nil, fmt.Errorf("inspect local asset directory: %w", err)
	} else if !assetsInfo.IsDir() || assetsInfo.Mode()&os.ModeSymlink != 0 || assetsInfo.Mode().Perm() != 0o700 {
		return nil, nil, fmt.Errorf("local asset directory is unsafe")
	}
	if !directoryCreated {
		assetsInfo, err = os.Lstat(assetsDir)
		if err == nil && (!assetsInfo.IsDir() || assetsInfo.Mode()&os.ModeSymlink != 0 || assetsInfo.Mode().Perm() != 0o700) {
			return nil, nil, fmt.Errorf("local asset directory is unsafe")
		}
		if err != nil && !os.IsNotExist(err) {
			return nil, nil, fmt.Errorf("inspect local asset directory: %w", err)
		}
	}
	tempRoot, err := clusterLeaveTempRoot()
	if err != nil {
		if directoryCreated {
			_ = os.Remove(assetsDir)
		}
		return nil, nil, err
	}
	stage, err := os.MkdirTemp(tempRoot, paths.InternalName+"-asset-leave-")
	if err != nil {
		if directoryCreated {
			_ = os.Remove(assetsDir)
		}
		return nil, nil, fmt.Errorf("create temporary asset rollback directory: %w", err)
	}
	if err := os.Chmod(stage, 0o700); err != nil {
		_ = os.RemoveAll(stage)
		if directoryCreated {
			_ = os.Remove(assetsDir)
		}
		return nil, nil, fmt.Errorf("secure temporary asset rollback directory: %w", err)
	}
	cleanup := func() {
		if err := os.RemoveAll(stage); err != nil {
			slog.Warn("cluster leave asset rollback cleanup failed", "error", err)
		}
	}
	type previousAsset struct {
		name       string
		backupPath string
		existed    bool
	}
	ordered := make([]string, 0, len(assets))
	for name := range assets {
		ordered = append(ordered, name)
	}
	sort.Strings(ordered)
	previous := make([]previousAsset, 0, len(ordered))
	for _, name := range ordered {
		path := filepath.Join(assetsDir, name)
		info, err := os.Lstat(path)
		if os.IsNotExist(err) {
			previous = append(previous, previousAsset{name: name})
			continue
		}
		if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 || info.Size() > paths.BrandAssetMaxSize {
			cleanup()
			if directoryCreated {
				_ = os.Remove(assetsDir)
			}
			return nil, nil, fmt.Errorf("local asset %q is unsafe", name)
		}
		backup := filepath.Join(stage, name)
		if err := copyClusterFile(path, backup, 0o600); err != nil {
			cleanup()
			if directoryCreated {
				_ = os.Remove(assetsDir)
			}
			return nil, nil, fmt.Errorf("preserve local asset %q: %w", name, err)
		}
		previous = append(previous, previousAsset{name: name, backupPath: backup, existed: true})
	}
	rollback := func() error {
		var rollbackErr error
		for index := len(previous) - 1; index >= 0; index-- {
			entry := previous[index]
			target := filepath.Join(assetsDir, entry.name)
			if entry.existed {
				restore := filepath.Join(assetsDir, ".cluster-leave-restore-"+filepath.Base(stage)+"-"+entry.name)
				if err := copyClusterFile(entry.backupPath, restore, 0o600); err != nil {
					rollbackErr = errors.Join(rollbackErr, err)
					continue
				}
				if err := os.Rename(restore, target); err != nil {
					_ = os.Remove(restore)
					rollbackErr = errors.Join(rollbackErr, err)
				}
			} else if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
				rollbackErr = errors.Join(rollbackErr, err)
			}
		}
		if directoryCreated {
			if err := os.Remove(assetsDir); err != nil && !os.IsNotExist(err) {
				rollbackErr = errors.Join(rollbackErr, err)
			}
		}
		return rollbackErr
	}
	for _, name := range ordered {
		asset := assets[name]
		target := filepath.Join(assetsDir, name)
		if asset.deleted {
			if err := os.Remove(target); err != nil && !os.IsNotExist(err) {
				_ = rollback()
				cleanup()
				return nil, nil, fmt.Errorf("remove tombstoned cluster asset %q: %w", name, err)
			}
			continue
		}
		temporary, err := os.CreateTemp(assetsDir, ".cluster-leave-asset-*")
		if err != nil {
			_ = rollback()
			cleanup()
			return nil, nil, fmt.Errorf("create local asset %q: %w", name, err)
		}
		temporaryPath := temporary.Name()
		writeErr := func() error {
			if err := temporary.Chmod(0o600); err != nil {
				return err
			}
			if _, err := temporary.Write(asset.data); err != nil {
				return err
			}
			if err := temporary.Sync(); err != nil {
				return err
			}
			return temporary.Close()
		}()
		if writeErr != nil {
			_ = temporary.Close()
			_ = os.Remove(temporaryPath)
			_ = rollback()
			cleanup()
			return nil, nil, fmt.Errorf("write local asset %q: %w", name, writeErr)
		}
		if err := os.Rename(temporaryPath, target); err != nil {
			_ = os.Remove(temporaryPath)
			_ = rollback()
			cleanup()
			return nil, nil, fmt.Errorf("install local asset %q: %w", name, err)
		}
	}
	if directory, err := os.Open(assetsDir); err == nil {
		err = directory.Sync()
		_ = directory.Close()
		if err != nil {
			_ = rollback()
			cleanup()
			return nil, nil, fmt.Errorf("sync local asset directory: %w", err)
		}
	} else if !os.IsNotExist(err) {
		_ = rollback()
		cleanup()
		return nil, nil, fmt.Errorf("open local asset directory for sync: %w", err)
	}
	return rollback, cleanup, nil
}
