package privacy

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
)

const exportFileContext = "privacy_requests.file_path"

type exportFile struct {
	id   string
	path string
}

// ReencryptExportFiles keeps ready personal-data exports readable when the
// server encryption key changes.
func ReencryptExportFiles(ctx context.Context, db *database.Database, exportDir, oldKey, newKey string) error {
	if db == nil || strings.TrimSpace(exportDir) == "" || oldKey == "" || newKey == "" || oldKey == newKey {
		return fmt.Errorf("privacy export key rotation requires a database, directory and distinct keys")
	}
	files := make([]exportFile, 0)
	err := db.Read(ctx, func(read database.ReadQuerier) error {
		query, err := database.ResolveSQLTableNames(db.GetType(), "SELECT id, file_path FROM privacy_requests WHERE kind = 'export' AND status = 'ready' ORDER BY id")
		if err != nil {
			return err
		}
		query = database.BindSQLPlaceholders(db.GetType(), query)
		rows, err := read.Query(query)
		if err != nil {
			return err
		}
		for rows.Next() {
			var file exportFile
			if err := rows.Scan(&file.id, &file.path); err != nil {
				_ = rows.Close()
				return fmt.Errorf("scan ready personal-data export: %w", err)
			}
			files = append(files, file)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return fmt.Errorf("read ready personal-data exports: %w", err)
		}
		if err := rows.Close(); err != nil {
			return fmt.Errorf("close personal-data export rows: %w", err)
		}
		return nil
	})
	if err != nil {
		return fmt.Errorf("read ready personal-data exports: %w", err)
	}
	if len(files) == 0 {
		return nil
	}
	root, err := filepath.Abs(exportDir)
	if err != nil {
		return fmt.Errorf("resolve personal-data export directory: %w", err)
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return fmt.Errorf("inspect personal-data export directory: %w", err)
	}
	if !rootInfo.IsDir() || rootInfo.Mode()&fs.ModeSymlink != 0 {
		return fmt.Errorf("personal-data export directory is not a real directory")
	}
	oldLegacy := credential.NewEncryptor(oldKey)
	newLegacy := credential.NewEncryptor(newKey)
	for _, file := range files {
		if !validExportID(file.id) || filepath.Base(file.path) != file.id+".json.enc" {
			return fmt.Errorf("ready personal-data export %q has an invalid file path", file.id)
		}
		path, err := filepath.Abs(file.path)
		if err != nil {
			return fmt.Errorf("resolve personal-data export %q: %w", file.id, err)
		}
		relative, err := filepath.Rel(root, path)
		if err != nil || relative == "." || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) || filepath.Dir(relative) != "." {
			return fmt.Errorf("ready personal-data export %q is outside its export directory", file.id)
		}
		if err := reencryptExportFile(path, file.id, oldKey, newKey, oldLegacy, newLegacy); err != nil {
			return fmt.Errorf("reencrypt personal-data export %q: %w", file.id, err)
		}
	}
	return nil
}

func reencryptExportFile(path, id, oldKey, newKey string, oldLegacy, newLegacy *credential.Encryptor) error {
	info, err := os.Lstat(path)
	if err != nil {
		return err
	}
	if !info.Mode().IsRegular() || info.Mode()&fs.ModeSymlink != 0 {
		return errors.New("export file is not a regular file")
	}
	ciphertext, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	encoded := strings.TrimSpace(string(ciphertext))
	plaintext, oldErr := config.DecryptSensitiveValue(encoded, oldKey, exportFileContext)
	if oldErr != nil {
		if _, currentErr := config.DecryptSensitiveValue(encoded, newKey, exportFileContext); currentErr == nil {
			return nil
		}
		plaintext, oldErr = oldLegacy.Decrypt(encoded)
		if oldErr != nil {
			if _, currentErr := newLegacy.Decrypt(encoded); currentErr == nil {
				return nil
			}
			return fmt.Errorf("decrypt export with either rotation key: %w", oldErr)
		}
	}
	reencrypted, err := config.EncryptSensitiveValue(plaintext, newKey, exportFileContext)
	if err != nil {
		return err
	}
	directory := filepath.Dir(path)
	temp, err := os.CreateTemp(directory, "."+id+"-*.tmp")
	if err != nil {
		return err
	}
	tempPath := temp.Name()
	defer func() { _ = os.Remove(tempPath) }()
	if err := temp.Chmod(0o600); err != nil {
		_ = temp.Close()
		return err
	}
	if _, err := temp.WriteString(reencrypted); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Sync(); err != nil {
		_ = temp.Close()
		return err
	}
	if err := temp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tempPath, path); err != nil {
		return err
	}
	dir, err := os.Open(directory)
	if err != nil {
		return err
	}
	defer func() { _ = dir.Close() }()
	if err := dir.Sync(); err != nil {
		return err
	}
	return nil
}

func validExportID(value string) bool {
	if len(value) != 36 || value[8] != '-' || value[13] != '-' || value[18] != '-' || value[23] != '-' {
		return false
	}
	for _, character := range value {
		if character != '-' && (character < '0' || character > '9') && (character < 'a' || character > 'f') {
			return false
		}
	}
	return true
}
