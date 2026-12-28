package server

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/xml"
	"fmt"
	"io"
	"log"
	"mime/multipart"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/tachyonci/src/paths"
)

func storeBrandingUpload(header *multipart.FileHeader) (string, error) {
	extension, data, err := readBrandingUpload(header)
	if err != nil {
		return "", err
	}
	assetsDir := filepath.Join(paths.DataDir(), "assets")
	if err := os.MkdirAll(assetsDir, 0o700); err != nil {
		return "", fmt.Errorf("branding asset storage is unavailable")
	}
	dirInfo, err := os.Lstat(assetsDir)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || dirInfo.Mode().Perm() != 0o700 {
		return "", fmt.Errorf("branding asset storage is unsafe")
	}
	hash := sha256.Sum256(data)
	name := hex.EncodeToString(hash[:]) + extension
	destination := filepath.Join(assetsDir, name)
	if existing, err := os.Lstat(destination); err == nil {
		if existing.Mode().IsRegular() && existing.Mode().Perm() == 0o600 && existing.Size() == int64(len(data)) {
			current, readErr := os.ReadFile(destination)
			if readErr == nil && bytes.Equal(current, data) {
				return name, nil
			}
		}
		return "", fmt.Errorf("branding asset destination already exists and is unsafe")
	} else if !os.IsNotExist(err) {
		return "", fmt.Errorf("inspect branding asset destination")
	}
	temporary, err := os.CreateTemp(assetsDir, ".branding-upload-*")
	if err != nil {
		return "", fmt.Errorf("create branding image")
	}
	temporaryPath := temporary.Name()
	defer func() {
		if err := os.Remove(temporaryPath); err != nil && !os.IsNotExist(err) {
			log.Printf("failed to remove temporary branding image: %v", err)
		}
	}()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("secure branding image")
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("write branding image")
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return "", fmt.Errorf("sync branding image")
	}
	if err := temporary.Close(); err != nil {
		return "", fmt.Errorf("close branding image")
	}
	if err := os.Link(temporaryPath, destination); err != nil {
		return "", fmt.Errorf("save branding image")
	}
	return name, nil
}

func validateBrandingUpload(header *multipart.FileHeader) error {
	_, _, err := readBrandingUpload(header)
	return err
}

func readBrandingUpload(header *multipart.FileHeader) (string, []byte, error) {
	if header == nil || header.Size <= 0 || header.Size > paths.BrandAssetMaxSize {
		return "", nil, fmt.Errorf("branding image must be between 1 byte and 256 KiB")
	}
	extension := strings.ToLower(filepath.Ext(header.Filename))
	if !supportedBrandImageAssetExtension(extension) {
		return "", nil, fmt.Errorf("unsupported branding image type")
	}
	file, err := header.Open()
	if err != nil {
		return "", nil, fmt.Errorf("open uploaded image")
	}
	data, err := io.ReadAll(io.LimitReader(file, paths.BrandAssetMaxSize+1))
	closeErr := file.Close()
	if err != nil || len(data) == 0 || int64(len(data)) > paths.BrandAssetMaxSize || !validBrandUploadContent(extension, data) {
		return "", nil, fmt.Errorf("uploaded branding image is invalid or exceeds 256 KiB")
	}
	if closeErr != nil {
		return "", nil, fmt.Errorf("close uploaded branding image")
	}
	return extension, data, nil
}

func validBrandUploadContent(extension string, data []byte) bool {
	switch extension {
	case ".png":
		return len(data) >= 8 && bytes.Equal(data[:8], []byte{137, 80, 78, 71, 13, 10, 26, 10})
	case ".jpg":
		return len(data) >= 3 && bytes.Equal(data[:3], []byte{255, 216, 255})
	case ".ico":
		return len(data) >= 6 && bytes.Equal(data[:4], []byte{0, 0, 1, 0})
	case ".webp":
		return len(data) >= 12 && string(data[:4]) == "RIFF" && string(data[8:12]) == "WEBP"
	case ".svg":
		decoder := xml.NewDecoder(bytes.NewReader(data))
		for {
			token, err := decoder.Token()
			if err != nil {
				return false
			}
			if start, ok := token.(xml.StartElement); ok {
				return start.Name.Local == "svg"
			}
		}
	default:
		return false
	}
}
