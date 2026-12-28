package backup

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"os"
	"os/user"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/securitykey"
	"golang.org/x/crypto/argon2"
	"gopkg.in/yaml.v3"
	_ "modernc.org/sqlite"
)

const (
	manifestName     = "manifest.json"
	maxArchiveFiles  = 1_000_000
	maxArchiveBytes  = int64(20_000_000_000)
	argonMemoryKiB   = uint32(64 * 1024)
	argonIterations  = uint32(3)
	argonParallelism = uint8(2)
)

var encryptedMagic = []byte("BKUP1")
var incrementalHeaderMagic = []byte("BASE")
var errRestoreLimitExceeded = errors.New("restore limit exceeded")
var ErrPasswordMismatch = errors.New("password_mismatch")

// Options identifies the paths and optional content for a backup operation.
type Options struct {
	ConfigDir                 string
	DataDir                   string
	DatabaseDir               string
	BackupDir                 string
	AppVersion                string
	Driver                    string
	Filename                  string
	Password                  string
	IncludeSSL                bool
	IncludeData               bool
	MaxBackups                int
	KeepWeekly                int
	KeepMonthly               int
	KeepYearly                int
	MaxTotalSize              string
	BackupVolumeBytes         int64
	DiskThreshold             int
	CheckDiskSpace            bool
	FilesystemSpace           func(string) (int64, int64, error)
	ProtectedFiles            []string
	Audit                     func(context.Context, string, string, bool) error
	PrepareRestoreFiles       func(map[string][]byte) error
	RestoreLimits             RestoreLimits
	Context                   context.Context
	SQLiteSnapshot            func(context.Context, string, string) error
	SecurityKeyManager        *securitykey.Manager
	SecurityKeyManagerFactory func([]AppSecretRecord) (*securitykey.Manager, error)
	KeyserverHosts            []string
	AppSecretsProvider        func(context.Context) ([]byte, error)
	AppSecretsRestorer        func(context.Context, []byte) error
}

// AppSecretRecord is one versioned shared application-secret database row.
type AppSecretRecord struct {
	Name      string `json:"name"`
	Value     string `json:"value"`
	Version   int64  `json:"version"`
	UpdatedAt string `json:"updated_at"`
}

// RestoreLimits bounds archives and expanded content before any files are
// written to their live destinations.
type RestoreLimits struct {
	MaxArchiveSize  int64
	MaxExpandedSize int64
	MaxFiles        int
	MaxPathLength   int
}

func (limits RestoreLimits) withDefaults() RestoreLimits {
	if limits.MaxArchiveSize <= 0 {
		limits.MaxArchiveSize = maxArchiveBytes
	}
	if limits.MaxExpandedSize <= 0 {
		limits.MaxExpandedSize = 50_000_000_000
	}
	if limits.MaxFiles <= 0 {
		limits.MaxFiles = maxArchiveFiles
	}
	if limits.MaxPathLength <= 0 {
		limits.MaxPathLength = 4096
	}
	return limits
}

// Manifest describes an archive and hashes every file without hashing itself.
type Manifest struct {
	Version        string       `json:"version"`
	CreatedAt      time.Time    `json:"created_at"`
	CreatedBy      string       `json:"created_by,omitempty"`
	AppVersion     string       `json:"app_version"`
	Type           string       `json:"type"`
	SnapshotAt     time.Time    `json:"snapshot_at"`
	Contents       []string     `json:"contents"`
	Files          []FileRecord `json:"files"`
	TLSFiles       []TLSFileRef `json:"tls_files,omitempty"`
	Encrypted      bool         `json:"encrypted"`
	Encryption     string       `json:"encryption_method,omitempty"`
	Checksum       string       `json:"checksum"`
	DatabaseDriver string       `json:"database_driver,omitempty"`
	BaseBackup     string       `json:"base_backup,omitempty"`
	BaseSHA256     string       `json:"base_sha256,omitempty"`
	Deleted        []string     `json:"deleted,omitempty"`
}

// TLSFileRef maps a configured TLS path to the archive entry that carries it.
type TLSFileRef struct {
	ConfigFile  string   `json:"config_file"`
	KeyPath     []string `json:"key_path"`
	Archive     string   `json:"archive_path"`
	Destination string   `json:"destination"`
}

// FileRecord is the checksum and metadata record for one archived file.
type FileRecord struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	MTime  int64  `json:"mtime"`
	Mode   int64  `json:"mode"`
	SHA256 string `json:"sha256"`
}

type archiveEntry struct {
	name string
	data []byte
	info os.FileInfo
}

// Create writes and verifies a full backup archive. The returned path is the
// archive created; callers should not log or expose Options.Password.
func Create(opts Options) (string, error) {
	if opts.ConfigDir == "" || opts.DatabaseDir == "" || opts.BackupDir == "" {
		return "", errors.New("backup paths are incomplete")
	}
	if err := os.MkdirAll(opts.BackupDir, 0o700); err != nil {
		return "", fmt.Errorf("create backup directory %s: %w", opts.BackupDir, err)
	}
	probe, err := os.CreateTemp(opts.BackupDir, ".tachyonci-backup-probe-")
	if err != nil {
		return "", fmt.Errorf("backup directory %s is not writable: %w", opts.BackupDir, err)
	}
	probeName := probe.Name()
	if err := probe.Close(); err != nil {
		_ = os.Remove(probeName)
		return "", fmt.Errorf("close backup directory probe: %w", err)
	}
	if err := os.Remove(probeName); err != nil {
		return "", fmt.Errorf("remove backup directory probe: %w", err)
	}

	entries, tlsFiles, err := collectEntries(opts)
	if err != nil {
		return "", err
	}
	if len(entries) == 0 {
		return "", errors.New("no backup files were found")
	}
	created := time.Now().UTC()
	manifest := makeManifest(opts, entries, tlsFiles, created, "full")
	extension := backupExtension(opts.Password)
	filename := opts.Filename
	if filename == "" {
		filename = paths.ProjectName + "_backup_" + created.Format("2006-01-02_150405") + extension
	}
	if !filepath.IsAbs(filename) {
		filename = filepath.Join(opts.BackupDir, filename)
	}
	if !strings.HasSuffix(filename, extension) {
		return "", fmt.Errorf("backup filename must end with %s", extension)
	}
	archive, err := writeArchiveNew(opts, filename, manifest, entries)
	if err != nil {
		return "", err
	}
	retentionOpts := opts
	retentionOpts.ProtectedFiles = append(append([]string(nil), opts.ProtectedFiles...), archive)
	removed, err := ApplyRetention(retentionOpts)
	if err != nil {
		return archive, fmt.Errorf("backup verified, but retention cleanup failed: %w", err)
	}
	if err := recordRetentionCleanup(opts, removed); err != nil {
		return archive, fmt.Errorf("backup verified, but retention audit failed: %w", err)
	}
	return archive, nil
}

// CreateDaily snapshots once, writes a cumulative differential against the
// newest full backup when it is compatible, then writes a full at the same T0.
// A first run or a password change writes only the new full.
func CreateDaily(opts Options) (string, string, error) {
	if opts.ConfigDir == "" || opts.DatabaseDir == "" || opts.BackupDir == "" {
		return "", "", errors.New("backup paths are incomplete")
	}
	if err := os.MkdirAll(opts.BackupDir, 0o700); err != nil {
		return "", "", fmt.Errorf("create backup directory %s: %w", opts.BackupDir, err)
	}
	if err := sweepStagingBackups(opts); err != nil {
		return "", "", fmt.Errorf("sweep incomplete backup files: %w", err)
	}
	if err := checkScheduledBackupSpace(opts); err != nil {
		return "", "", err
	}
	snapshotAt := time.Now().UTC()
	entries, tlsFiles, err := collectEntries(opts)
	if err != nil {
		return "", "", err
	}
	if len(entries) == 0 {
		return "", "", errors.New("no backup files were found")
	}

	var incrementalPath string
	basePath, err := newestFull(opts.BackupDir)
	if err != nil {
		return "", "", err
	}
	if basePath != "" {
		baseMatches, matchErr := archivePasswordMatches(basePath, opts.Password)
		switch {
		case matchErr != nil:
			log.Printf("WARN: daily incremental skipped because base archive header is corrupt: %v", matchErr)
		case !baseMatches:
			log.Printf("INFO: daily incremental skipped because backup encryption password changed")
		default:
			baseManifest, _, readErr := readArchive(basePath, opts.Password)
			if readErr != nil || baseManifest.Type != "full" {
				if readErr == nil {
					readErr = errors.New("candidate archive is not a full backup")
				}
				log.Printf("WARN: daily incremental skipped because base full is invalid: %v", readErr)
			} else {
				incrementalPath, err = createDailyIncrement(opts, entries, tlsFiles, snapshotAt, basePath, baseManifest)
				if err != nil {
					return "", "", err
				}
				if incrementalPath != "" {
					stagedIncremental := incrementalPath
					defer func() { _ = os.Remove(stagedIncremental) }()
				}
			}
		}
	}

	fullName := paths.ProjectName + "_backup_" + snapshotAt.Format("2006-01-02") + backupExtension(opts.Password)
	fullPath := filepath.Join(opts.BackupDir, fullName)
	if _, err := os.Lstat(fullPath); err == nil {
		prefix := paths.ProjectName + "_backup_" + snapshotAt.Format("2006-01-02_150405")
		for sequence := 0; sequence < 1000; sequence++ {
			fullName = prefix + backupExtension(opts.Password)
			if sequence > 0 {
				fullName = prefix + fmt.Sprintf("_%03d", sequence) + backupExtension(opts.Password)
			}
			fullPath = filepath.Join(opts.BackupDir, fullName)
			if _, err := os.Lstat(fullPath); errors.Is(err, os.ErrNotExist) {
				break
			} else if err != nil {
				return "", "", err
			}
			if sequence == 999 {
				return "", "", errors.New("unable to find a unique timestamped full backup filename")
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return "", "", err
	}
	manifest := makeManifest(opts, entries, tlsFiles, snapshotAt, "full")
	stagedFull, err := stagedArchivePath(opts.BackupDir, backupExtension(opts.Password))
	if err != nil {
		if incrementalPath != "" {
			_ = os.Remove(incrementalPath)
		}
		return "", "", err
	}
	defer func() { _ = os.Remove(stagedFull) }()
	if _, err := writeArchiveNew(opts, stagedFull, manifest, entries); err != nil {
		if incrementalPath != "" {
			_ = os.Remove(incrementalPath)
		}
		return "", "", fmt.Errorf("create full backup: %w", err)
	}
	if err := publishArchive(stagedFull, fullPath); err != nil {
		if incrementalPath != "" {
			_ = os.Remove(incrementalPath)
		}
		return "", "", fmt.Errorf("publish full backup: %w", err)
	}
	if err := recordCreatedBackup(opts, fullPath, "scheduler"); err != nil {
		return fullPath, incrementalPath, fmt.Errorf("record full backup audit: %w", err)
	}
	if incrementalPath != "" {
		if err := replaceDailyIncrement(incrementalPath, opts.BackupDir, backupExtension(opts.Password)); err != nil {
			return fullPath, "", err
		}
		incrementalPath = filepath.Join(opts.BackupDir, paths.ProjectName+"-daily"+backupExtension(opts.Password))
		if err := recordCreatedBackup(opts, incrementalPath, "scheduler"); err != nil {
			return fullPath, incrementalPath, fmt.Errorf("record daily incremental audit: %w", err)
		}
		incrementalManifest, _, readErr := readArchive(incrementalPath, opts.Password)
		if readErr != nil {
			return fullPath, incrementalPath, fmt.Errorf("read verified daily incremental manifest: %w", readErr)
		}
		changes := len(incrementalManifest.Files) + len(incrementalManifest.Deleted)
		if err := emitAudit(opts, "backup.daily_updated", fmt.Sprintf("filename=%q changes=%d", filepath.Base(incrementalPath), changes), true); err != nil {
			return fullPath, incrementalPath, fmt.Errorf("record daily incremental audit: %w", err)
		}
	}
	retentionOpts := opts
	retentionOpts.ProtectedFiles = append([]string(nil), opts.ProtectedFiles...)
	retentionOpts.ProtectedFiles = append(retentionOpts.ProtectedFiles, fullPath)
	if incrementalPath != "" {
		retentionOpts.ProtectedFiles = append(retentionOpts.ProtectedFiles, incrementalPath)
	}
	removed, err := ApplyRetention(retentionOpts)
	if err != nil {
		return fullPath, incrementalPath, fmt.Errorf("backups verified, but retention cleanup failed: %w", err)
	}
	if err := recordRetentionCleanup(opts, removed); err != nil {
		return fullPath, incrementalPath, fmt.Errorf("backups verified, but retention audit failed: %w", err)
	}
	return fullPath, incrementalPath, nil
}

// CreateHourly creates one cumulative incremental against the newest full and
// atomically replaces the hourly archive only after verification succeeds.
func CreateHourly(opts Options) (string, error) {
	if opts.ConfigDir == "" || opts.DatabaseDir == "" || opts.BackupDir == "" {
		return "", errors.New("backup paths are incomplete")
	}
	if err := os.MkdirAll(opts.BackupDir, 0o700); err != nil {
		return "", fmt.Errorf("create backup directory %s: %w", opts.BackupDir, err)
	}
	if err := sweepStagingBackups(opts); err != nil {
		return "", fmt.Errorf("sweep incomplete backup files: %w", err)
	}
	if err := checkScheduledBackupSpace(opts); err != nil {
		return "", err
	}
	basePath, err := newestFull(opts.BackupDir)
	if err != nil {
		return "", err
	}
	if basePath == "" {
		log.Printf("INFO: hourly incremental skipped because no full backup exists")
		return "", nil
	}
	compatible, err := archivePasswordMatches(basePath, opts.Password)
	if err != nil {
		log.Printf("WARN: hourly incremental skipped because base archive header is corrupt: %v", err)
		return "", nil
	}
	if !compatible {
		log.Printf("INFO: hourly incremental skipped because backup encryption password changed")
		return "", nil
	}
	baseManifest, _, err := readArchive(basePath, opts.Password)
	if err != nil || baseManifest.Type != "full" {
		if err == nil {
			err = errors.New("candidate archive is not a full backup")
		}
		log.Printf("WARN: hourly incremental skipped because base full is invalid: %v", err)
		return "", nil
	}
	snapshotAt := time.Now().UTC()
	entries, tlsFiles, err := collectEntries(opts)
	if err != nil {
		return "", err
	}
	staged, err := createDailyIncrement(opts, entries, tlsFiles, snapshotAt, basePath, baseManifest)
	if err != nil {
		return "", err
	}
	defer func() { _ = os.Remove(staged) }()
	if err := replaceIncremental(staged, opts.BackupDir, paths.ProjectName+"-hourly", backupExtension(opts.Password)); err != nil {
		return "", err
	}
	archive := filepath.Join(opts.BackupDir, paths.ProjectName+"-hourly"+backupExtension(opts.Password))
	if err := recordCreatedBackup(opts, archive, "scheduler"); err != nil {
		return archive, fmt.Errorf("record hourly backup audit: %w", err)
	}
	retentionOpts := opts
	retentionOpts.ProtectedFiles = append(append([]string(nil), opts.ProtectedFiles...), archive)
	removed, err := ApplyRetention(retentionOpts)
	if err != nil {
		return archive, fmt.Errorf("hourly backup verified, but retention cleanup failed: %w", err)
	}
	if err := recordRetentionCleanup(opts, removed); err != nil {
		return archive, fmt.Errorf("hourly backup verified, but retention audit failed: %w", err)
	}
	return archive, nil
}

func recordCreatedBackup(opts Options, filename, createdBy string) error {
	info, err := os.Stat(filename)
	if err != nil {
		return fmt.Errorf("inspect verified backup %s: %w", filepath.Base(filename), err)
	}
	details := fmt.Sprintf("filename=%q size=%d encrypted=%t verification=passed created_by=%q", filepath.Base(filename), info.Size(), strings.HasSuffix(filename, ".enc"), createdBy)
	return emitAudit(opts, "backup.created", details, true)
}

func checkScheduledBackupSpace(opts Options) error {
	if !opts.CheckDiskSpace {
		return nil
	}
	space := opts.FilesystemSpace
	if space == nil {
		space = VolumeSpace
	}
	total, available, err := space(opts.BackupDir)
	if err != nil {
		return fmt.Errorf("check backup filesystem space: %w", err)
	}
	if total <= 0 || available < 0 || available > total {
		return fmt.Errorf("invalid backup filesystem capacity: total=%d available=%d", total, available)
	}
	threshold := opts.DiskThreshold
	if threshold <= 0 || threshold > 100 {
		threshold = 90
	}
	var latestSize int64
	files, err := SelectVerificationSet(opts.BackupDir, "")
	if err != nil && !errors.Is(err, ErrNoBackupArchives) {
		return fmt.Errorf("find most recent backup for space check: %w", err)
	}
	var latestModified time.Time
	foundLatest := false
	for _, filename := range files {
		info, statErr := os.Stat(filename)
		if statErr != nil {
			return fmt.Errorf("stat backup for space check: %w", statErr)
		}
		if !foundLatest || info.ModTime().After(latestModified) {
			foundLatest, latestModified, latestSize = true, info.ModTime(), info.Size()
		}
	}
	insufficient, usedPercent := backupSpaceInsufficient(total, available, latestSize, threshold)
	if !insufficient {
		return nil
	}
	details := fmt.Sprintf("free_bytes=%d disk_usage_percent=%d threshold_percent=%d latest_backup_bytes=%d", available, usedPercent, threshold, latestSize)
	if err := emitAudit(opts, "backup.skipped_disk_full", details, false); err != nil {
		return fmt.Errorf("record insufficient backup space: %w", err)
	}
	return fmt.Errorf("backup skipped: insufficient free space or disk usage exceeds threshold (%s)", details)
}

func sweepStagingBackups(opts Options) error {
	if opts.Context != nil {
		if err := opts.Context.Err(); err != nil {
			return err
		}
	}
	entries, err := os.ReadDir(opts.BackupDir)
	if err != nil {
		return fmt.Errorf("read backup directory: %w", err)
	}
	for _, entry := range entries {
		if entry.IsDir() || !isStagingBackupName(entry.Name()) {
			continue
		}
		filename := filepath.Join(opts.BackupDir, entry.Name())
		info, err := os.Lstat(filename)
		if err != nil {
			return fmt.Errorf("inspect staged backup %s: %w", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		verifyErr := VerifyWithOptions(filename, opts.Password, opts)
		if verifyErr == nil {
			manifest, _, readErr := readArchive(filename, opts.Password)
			if readErr != nil {
				return fmt.Errorf("read verified staged backup %s: %w", entry.Name(), readErr)
			}
			recovered, nameErr := recoveredBackupPath(opts.BackupDir, manifest)
			if nameErr != nil {
				return fmt.Errorf("name verified staged backup %s: %w", entry.Name(), nameErr)
			}
			if err := os.Rename(filename, recovered); err != nil {
				return fmt.Errorf("preserve verified staged backup %s: %w", entry.Name(), err)
			}
			continue
		}
		if errors.Is(verifyErr, context.Canceled) || errors.Is(verifyErr, context.DeadlineExceeded) {
			return verifyErr
		}
		if shouldPreserveStagingBackup(verifyErr) {
			continue
		}
		var pathErr *os.PathError
		if errors.As(verifyErr, &pathErr) {
			return fmt.Errorf("verify staged backup %s: %w", entry.Name(), verifyErr)
		}
		if err := os.Remove(filename); err != nil {
			return fmt.Errorf("remove unverified staged backup %s: %w", entry.Name(), err)
		}
	}
	return nil
}

func shouldPreserveStagingBackup(err error) bool {
	if errors.Is(err, ErrPasswordMismatch) || errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return true
	}
	message := err.Error()
	return strings.Contains(message, "ERR_RESTORE_LIMIT") || strings.Contains(message, "security key manager") || strings.Contains(message, "installation_secret")
}

func isStagingBackupName(name string) bool {
	const prefix = ".tachyonci-stage-"
	if !strings.HasPrefix(name, prefix) {
		return false
	}
	remainder := strings.TrimPrefix(name, prefix)
	for _, suffix := range []string{".tar.gz.enc", ".tar.gz", ".old"} {
		if !strings.HasSuffix(remainder, suffix) {
			continue
		}
		randomPart := strings.TrimSuffix(remainder, suffix)
		if len(randomPart) != 24 {
			return false
		}
		_, err := hex.DecodeString(randomPart)
		return err == nil
	}
	return false
}

func recoveredBackupPath(directory string, manifest Manifest) (string, error) {
	stamp := manifest.SnapshotAt.UTC().Format("20060102_150405")
	prefix := paths.ProjectName + "-recovered-" + stamp
	if manifest.Type == "full" {
		prefix = paths.ProjectName + "_backup_" + manifest.SnapshotAt.UTC().Format("2006-01-02_150405") + "_recovered"
	}
	extension := ".tar.gz"
	if manifest.Encrypted {
		extension += ".enc"
	}
	for sequence := 0; sequence < 1000; sequence++ {
		name := prefix + extension
		if sequence > 0 {
			name = fmt.Sprintf("%s_%03d%s", prefix, sequence, extension)
		}
		filename := filepath.Join(directory, name)
		if _, err := os.Lstat(filename); errors.Is(err, os.ErrNotExist) {
			return filename, nil
		} else if err != nil {
			return "", err
		}
	}
	return "", errors.New("unable to find a unique recovered backup filename")
}

func backupSpaceInsufficient(total, available, latestSize int64, threshold int) (bool, int) {
	usedPercent := int(float64(total-available) * 100 / float64(total))
	needsTwoBackups := latestSize > 0 && (latestSize > int64(^uint64(0)>>1)/2 || available < latestSize*2)
	return needsTwoBackups || usedPercent > threshold, usedPercent
}

func recordRetentionCleanup(opts Options, removed []string) error {
	if len(removed) == 0 || opts.Audit == nil {
		return nil
	}
	remaining, err := scanRetentionFiles(opts.BackupDir)
	if err != nil {
		return fmt.Errorf("count remaining backups: %w", err)
	}
	names := make([]string, len(removed))
	for index, filename := range removed {
		names[index] = filepath.Base(filename)
	}
	details := fmt.Sprintf("files=%q reason=%q remaining=%d", names, "configured_retention", len(remaining))
	return emitAudit(opts, "backup.retention_cleanup", details, true)
}

func emitAudit(opts Options, action, details string, success bool) error {
	if opts.Audit == nil {
		return nil
	}
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	return opts.Audit(ctx, action, details, success)
}

func makeManifest(opts Options, entries []archiveEntry, tlsFiles []TLSFileRef, snapshotAt time.Time, archiveType string) Manifest {
	manifest := Manifest{
		Version: "1.0.0", CreatedAt: snapshotAt, SnapshotAt: snapshotAt, AppVersion: opts.AppVersion,
		Type: archiveType, Contents: make([]string, 0, len(entries)), Files: make([]FileRecord, 0, len(entries)),
		DatabaseDriver: opts.Driver, TLSFiles: tlsFiles,
	}
	if current, err := user.Current(); err == nil {
		manifest.CreatedBy = current.Username
	}
	for _, entry := range entries {
		digest := sha256.Sum256(entry.data)
		manifest.Contents = append(manifest.Contents, entry.name)
		manifest.Files = append(manifest.Files, FileRecord{
			Path: entry.name, Size: int64(len(entry.data)), MTime: entry.info.ModTime().Unix(),
			Mode: int64(entry.info.Mode().Perm()), SHA256: hex.EncodeToString(digest[:]),
		})
	}
	manifest.Checksum = manifestChecksumFor(manifest)
	if opts.Password != "" {
		manifest.Encrypted = true
		manifest.Encryption = "AES-256-GCM"
	}
	return manifest
}

func backupExtension(password string) string {
	if password != "" {
		return ".tar.gz.enc"
	}
	return ".tar.gz"
}

func encodeArchive(opts Options, manifest Manifest, entries []archiveEntry) ([]byte, error) {
	manifest.Files = make([]FileRecord, 0, len(entries))
	manifest.Contents = make([]string, 0, len(entries))
	for _, entry := range entries {
		digest := sha256.Sum256(entry.data)
		manifest.Contents = append(manifest.Contents, entry.name)
		manifest.Files = append(manifest.Files, FileRecord{
			Path: entry.name, Size: int64(len(entry.data)), MTime: entry.info.ModTime().Unix(),
			Mode: int64(entry.info.Mode().Perm()), SHA256: hex.EncodeToString(digest[:]),
		})
	}
	manifest.Checksum = manifestChecksumFor(manifest)
	manifest.Encrypted = opts.Password != ""
	manifest.Encryption = ""
	if manifest.Encrypted {
		manifest.Encryption = "AES-256-GCM"
	}
	manifestData, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return nil, fmt.Errorf("encode backup manifest: %w", err)
	}
	compressed, err := buildTarGzip(entries, manifestData)
	if err != nil {
		return nil, err
	}
	if opts.Password == "" {
		return compressed, nil
	}
	return encryptArchive(compressed, opts.Password, manifest.BaseBackup)
}

func writeArchiveNew(opts Options, filename string, manifest Manifest, entries []archiveEntry) (string, error) {
	if !strings.HasSuffix(filename, backupExtension(opts.Password)) {
		return "", fmt.Errorf("backup filename must end with %s", backupExtension(opts.Password))
	}
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return "", fmt.Errorf("create backup output directory: %w", err)
	}
	data, err := encodeArchive(opts, manifest, entries)
	if err != nil {
		return "", err
	}
	if err := writeNewPrivateFile(filename, data); err != nil {
		return "", fmt.Errorf("write backup %s: %w", filename, err)
	}
	if err := Verify(filename, opts.Password); err != nil {
		_ = os.Remove(filename)
		return "", fmt.Errorf("verify backup; failed archive was removed: %w", err)
	}
	return filename, nil
}

// Verify checks encryption/authentication, gzip/tar readability, manifest
// checksum, every content checksum, and configured extraction bounds.
func Verify(filename, password string) error {
	return VerifyWithRestoreLimits(filename, password, RestoreLimits{}.withDefaults())
}

// VerifyWithRestoreLimits verifies an archive using the configured restore
// policy without modifying any files.
func VerifyWithRestoreLimits(filename, password string, limits RestoreLimits) error {
	limits = limits.withDefaults()
	manifest, changed, err := readArchiveWithRestoreLimits(filename, password, limits)
	if err != nil {
		return err
	}
	if manifest.Type == "incremental" {
		baseManifest, baseFiles, err := validateIncrementalBaseWithRestoreLimits(filename, manifest, password, limits)
		if err != nil {
			return err
		}
		if len(baseFiles)+len(changed)+2 > limits.MaxFiles {
			return errors.New("ERR_RESTORE_LIMIT: combined archive entry count exceeds configured limit")
		}
		changed, manifest, err = mergeIncrementalWithLimits(baseManifest, baseFiles, manifest, changed, limits.MaxExpandedSize, limits.MaxFiles)
		if err != nil {
			if errors.Is(err, errRestoreLimitExceeded) {
				return fmt.Errorf("ERR_RESTORE_LIMIT: %w", err)
			}
			return err
		}
	}
	return validateRestoredExpansion(changed, manifest, limits)
}

// VerifyWithOptions verifies archive integrity and any included security
// keypair against the installation secret stored in that same archive.
func VerifyWithOptions(filename, password string, opts Options) (returnErr error) {
	_, _, returnErr = VerifyWithOptionsAndWarnings(filename, password, opts)
	return returnErr
}

func VerifyWithOptionsAndWarnings(filename, password string, opts Options) (warnings []string, appVersion string, returnErr error) {
	limits := opts.RestoreLimits.withDefaults()
	manifest, files, err := readArchiveWithRestoreLimits(filename, password, limits)
	if err != nil {
		return nil, "", err
	}
	if manifest.Type == "incremental" {
		baseManifest, baseFiles, err := validateIncrementalBaseWithRestoreLimits(filename, manifest, password, limits)
		if err != nil {
			return nil, "", err
		}
		if len(baseFiles)+len(files)+2 > limits.MaxFiles {
			return nil, "", errors.New("ERR_RESTORE_LIMIT: combined archive entry count exceeds configured limit")
		}
		files, manifest, err = mergeIncrementalWithLimits(baseManifest, baseFiles, manifest, files, limits.MaxExpandedSize, limits.MaxFiles)
		if err != nil {
			return nil, "", err
		}
	}
	if err := validateRestoredExpansion(files, manifest, limits); err != nil {
		return nil, "", err
	}
	workspace, err := newPrivateWorkspace()
	if err != nil {
		return nil, "", fmt.Errorf("create private backup verification workspace: %w", err)
	}
	defer func() {
		if cleanupErr := paths.RemoveRunTempDir(workspace); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary backup verification workspace: %w", cleanupErr))
		}
	}()
	if err := verifyExtractedContent(workspace, manifest, files); err != nil {
		return nil, "", err
	}
	if _, err := validateBackupSecurity(files, opts.SecurityKeyManager, opts.SecurityKeyManagerFactory); err != nil {
		return nil, "", err
	}
	warnings, err = VersionWarnings(manifest.AppVersion, opts.AppVersion)
	if err != nil {
		return nil, "", err
	}
	return warnings, manifest.AppVersion, nil
}

func verifyExtractedContent(workspace string, manifest Manifest, files map[string][]byte) error {
	for _, record := range manifest.Files {
		if !safeArchivePath(record.Path) {
			return fmt.Errorf("backup manifest contains unsafe path %q", record.Path)
		}
		data, exists := files[record.Path]
		if !exists || int64(len(data)) != record.Size {
			return fmt.Errorf("backup content is missing or truncated: %s", record.Path)
		}
		filename := filepath.Join(workspace, filepath.FromSlash(record.Path))
		if err := writePrivateFile(filename, data); err != nil {
			return fmt.Errorf("extract backup content %s: %w", record.Path, err)
		}
		extracted, err := os.ReadFile(filename)
		if err != nil {
			return fmt.Errorf("read extracted backup content %s: %w", record.Path, err)
		}
		digest := sha256.Sum256(extracted)
		if !hmac.Equal([]byte(hex.EncodeToString(digest[:])), []byte(record.SHA256)) {
			return fmt.Errorf("backup checksum mismatch for %s", record.Path)
		}
	}
	return nil
}

func validateBackupSecurity(files map[string][]byte, fallback *securitykey.Manager, factory func([]AppSecretRecord) (*securitykey.Manager, error)) (*securitykey.Manager, error) {
	var records []AppSecretRecord
	if data, found := files["app_secrets.json"]; found {
		if err := json.Unmarshal(data, &records); err != nil {
			return nil, fmt.Errorf("decode backup application secrets: %w", err)
		}
	}
	manager := fallback
	_, hasPublic := files["security/pgp.pub.asc"]
	_, hasState := files["security/keyservers.state"]
	if (hasPublic || hasState) && factory != nil {
		var err error
		manager, err = factory(records)
		if err != nil {
			return nil, fmt.Errorf("initialize backup security key manager: %w", err)
		}
	}
	if public, hasPublic := files["security/pgp.pub.asc"]; hasPublic {
		if manager == nil {
			return nil, errors.New("backup contains a PGP keypair but no security key manager is configured")
		}
		private, hasPrivate := files["security/pgp.priv.asc.enc"]
		metadataBytes, hasMetadata := files["security/keypair.json"]
		if !hasPrivate || !hasMetadata {
			return nil, errors.New("backup contains an incomplete PGP keypair")
		}
		var metadata securitykey.KeyInfo
		if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
			return nil, fmt.Errorf("decode backup PGP key metadata: %w", err)
		}
		if err := manager.ValidateBackupKeyMaterial(public, private, metadata); err != nil {
			return nil, fmt.Errorf("validate backup PGP keypair: %w", err)
		}
	}
	if state, found := files["security/keyservers.state"]; found {
		if manager == nil {
			return nil, errors.New("backup contains keyserver state but no security key manager is configured")
		}
		if err := manager.ValidateKeyserverState(state); err != nil {
			return nil, fmt.Errorf("validate backup keyserver state: %w", err)
		}
	}
	return manager, nil
}

// Restore verifies the complete archive before changing any destination file.
func Restore(filename, password string, opts Options) (returnErr error) {
	limits := opts.RestoreLimits.withDefaults()
	manifest, files, err := readArchiveWithRestoreLimits(filename, password, limits)
	if err != nil {
		return err
	}
	if manifest.Type != "full" {
		if manifest.Type != "incremental" {
			return fmt.Errorf("unsupported backup type %q", manifest.Type)
		}
		baseManifest, baseFiles, err := validateIncrementalBaseWithRestoreLimits(filename, manifest, password, limits)
		if err != nil {
			return err
		}
		if len(baseFiles)+len(files)+2 > limits.MaxFiles {
			return errors.New("ERR_RESTORE_LIMIT: combined archive entry count exceeds configured limit")
		}
		files, manifest, err = mergeIncrementalWithLimits(baseManifest, baseFiles, manifest, files, limits.MaxExpandedSize, limits.MaxFiles)
		if err != nil {
			if errors.Is(err, errRestoreLimitExceeded) {
				return fmt.Errorf("ERR_RESTORE_LIMIT: %w", err)
			}
			return err
		}
	}
	if _, err := VersionWarnings(manifest.AppVersion, opts.AppVersion); err != nil {
		return err
	}
	if err := validateRestoredExpansion(files, manifest, limits); err != nil {
		return err
	}
	if opts.ConfigDir == "" || opts.DatabaseDir == "" {
		return errors.New("restore paths are incomplete")
	}
	for _, ref := range manifest.TLSFiles {
		if !safeArchivePath(ref.ConfigFile) || !safeArchivePath(ref.Archive) || !safeArchivePath(ref.Destination) || len(ref.KeyPath) == 0 || !strings.HasPrefix(ref.Destination, "ssl/") {
			return errors.New("backup manifest has an unsafe TLS file reference")
		}
		configData, ok := files[ref.ConfigFile]
		if !ok {
			return fmt.Errorf("backup is missing TLS configuration file %q", ref.ConfigFile)
		}
		if _, ok := files[ref.Archive]; !ok {
			return fmt.Errorf("backup is missing TLS file %q", ref.Archive)
		}
		rewritten, err := rewriteYAMLPath(configData, ref.KeyPath, filepath.Join(opts.ConfigDir, filepath.FromSlash(ref.Destination)))
		if err != nil {
			return fmt.Errorf("rewrite TLS reference in %s: %w", ref.ConfigFile, err)
		}
		files[ref.ConfigFile] = rewritten
	}
	if opts.PrepareRestoreFiles != nil {
		if err := opts.PrepareRestoreFiles(files); err != nil {
			return fmt.Errorf("prepare restore files: %w", err)
		}
	}
	workspace, err := newPrivateWorkspace()
	if err != nil {
		return fmt.Errorf("create private restore workspace: %w", err)
	}
	defer func() {
		if cleanupErr := paths.RemoveRunTempDir(workspace); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary restore workspace: %w", cleanupErr))
		}
	}()
	deleted := append([]string(nil), manifest.Deleted...)
	destinations := make(map[string]string, len(files))
	for name := range files {
		if name == "app_secrets.json" {
			continue
		}
		destination, _, err := restoreDestination(name, opts)
		if err != nil {
			return err
		}
		destinations[name] = destination
	}
	deletedDestinations := make([]string, 0, len(deleted))
	for _, name := range deleted {
		if !safeArchivePath(name) {
			return fmt.Errorf("backup contains unsafe deleted path %q", name)
		}
		destination, _, err := restoreDestination(name, opts)
		if err != nil {
			return fmt.Errorf("resolve deleted backup path %s: %w", name, err)
		}
		deletedDestinations = append(deletedDestinations, destination)
	}
	for name, data := range files {
		if err := writePrivateFile(filepath.Join(workspace, filepath.FromSlash(name)), data); err != nil {
			return fmt.Errorf("stage restore file %s: %w", name, err)
		}
	}
	var backupPublic, backupPrivate, backupKeyserverState []byte
	var backupKeyMetadata securitykey.KeyInfo
	keyManager := opts.SecurityKeyManager
	var appSecrets []AppSecretRecord
	var appSecretsJSON []byte
	if secretBytes, found := files["app_secrets.json"]; found {
		if err := json.Unmarshal(secretBytes, &appSecrets); err != nil {
			return fmt.Errorf("decode backup application secrets: %w", err)
		}
		appSecretsJSON = secretBytes
	}
	_, hasPublicKey := files["security/pgp.pub.asc"]
	_, hasKeyserverState := files["security/keyservers.state"]
	if (hasPublicKey || hasKeyserverState) && opts.SecurityKeyManagerFactory != nil {
		keyManager, err = opts.SecurityKeyManagerFactory(appSecrets)
		if err != nil {
			return fmt.Errorf("initialize backup security key manager: %w", err)
		}
	}
	if public, hasPublic := files["security/pgp.pub.asc"]; hasPublic {
		backupPublic = public
		if keyManager == nil {
			return errors.New("backup contains a PGP keypair but no security key manager is configured")
		}
		var hasPrivate bool
		backupPrivate, hasPrivate = files["security/pgp.priv.asc.enc"]
		metadataBytes, hasMetadata := files["security/keypair.json"]
		if !hasPrivate || !hasMetadata {
			return errors.New("backup contains an incomplete PGP keypair")
		}
		if err := json.Unmarshal(metadataBytes, &backupKeyMetadata); err != nil {
			return fmt.Errorf("decode backup PGP key metadata: %w", err)
		}
		if err := keyManager.ValidateBackupKeyMaterial(backupPublic, backupPrivate, backupKeyMetadata); err != nil {
			return fmt.Errorf("validate backup PGP keypair: %w", err)
		}
	}
	if state, hasState := files["security/keyservers.state"]; hasState {
		backupKeyserverState = state
		if keyManager == nil {
			return errors.New("backup contains keyserver state but no security key manager is configured")
		}
		if err := keyManager.ValidateKeyserverState(backupKeyserverState); err != nil {
			return fmt.Errorf("validate backup keyserver state: %w", err)
		}
	}
	for name, data := range files {
		if name == "app_secrets.json" {
			continue
		}
		destination := destinations[name]
		_, mode, _ := restoreDestination(name, opts)
		if isSecretPath(name) {
			mode = 0o600
		}
		if err := installFile(destination, data, mode); err != nil {
			return fmt.Errorf("restore %s: %w", name, err)
		}
	}
	if opts.AppSecretsRestorer != nil && appSecretsJSON != nil {
		ctx := opts.Context
		if ctx == nil {
			ctx = context.Background()
		}
		if err := opts.AppSecretsRestorer(ctx, appSecretsJSON); err != nil {
			return fmt.Errorf("restore application secrets: %w", err)
		}
	}
	if len(backupPublic) > 0 {
		if err := keyManager.RestoreBackupKeyMaterial(backupPublic, backupPrivate, backupKeyMetadata); err != nil {
			return fmt.Errorf("restore validated backup PGP keypair: %w", err)
		}
	}
	if backupKeyserverState != nil {
		if err := keyManager.ImportKeyserverState(backupKeyserverState); err != nil {
			return fmt.Errorf("restore validated keyserver state: %w", err)
		}
	}
	if _, hasState := files["security/keyservers.state"]; hasState && len(opts.KeyserverHosts) > 0 {
		ctx := opts.Context
		if ctx == nil {
			ctx = context.Background()
		}
		if err := keyManager.PublishConfigured(ctx, opts.KeyserverHosts); err != nil {
			return fmt.Errorf("publish restored PGP key to pending keyservers: %w", err)
		}
	}
	for i, name := range deleted {
		if err := os.Remove(deletedDestinations[i]); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("remove deleted backup file %s: %w", name, err)
		}
	}
	return nil
}

func validateIncrementalBaseWithRestoreLimits(filename string, manifest Manifest, password string, limits RestoreLimits) (Manifest, map[string][]byte, error) {
	baseName := manifest.BaseBackup
	if baseName == "" || filepath.Base(baseName) != baseName || !safeArchivePath(baseName) || strings.ContainsAny(baseName, `/\\`) || !strings.HasPrefix(manifest.BaseSHA256, "sha256:") {
		return Manifest{}, nil, errors.New("ERR_BASE_CORRUPT: incremental has invalid base metadata")
	}
	basePath := filepath.Join(filepath.Dir(filename), baseName)
	info, err := os.Lstat(basePath)
	if errors.Is(err, os.ErrNotExist) {
		return Manifest{}, nil, errors.New("ERR_BASE_MISSING: incremental base archive is missing")
	}
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("ERR_BASE_CORRUPT: stat incremental base: %w", err)
	}
	if !info.Mode().IsRegular() {
		return Manifest{}, nil, errors.New("ERR_BASE_CORRUPT: incremental base is not a regular file")
	}
	if info.Size() > limits.MaxArchiveSize {
		return Manifest{}, nil, errors.New("ERR_RESTORE_LIMIT: incremental base exceeds archive size limit")
	}
	baseData, err := os.ReadFile(basePath)
	if errors.Is(err, os.ErrNotExist) {
		return Manifest{}, nil, errors.New("ERR_BASE_MISSING: incremental base archive is missing")
	}
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("ERR_BASE_CORRUPT: read incremental base: %w", err)
	}
	digest := sha256.Sum256(baseData)
	if !hmac.Equal([]byte("sha256:"+hex.EncodeToString(digest[:])), []byte(manifest.BaseSHA256)) {
		return Manifest{}, nil, errors.New("ERR_BASE_CORRUPT: incremental base checksum does not match")
	}
	baseManifest, files, err := readArchiveWithRestoreLimits(basePath, password, limits)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("ERR_BASE_CORRUPT: verify incremental base: %w", err)
	}
	if baseManifest.Type != "full" {
		return Manifest{}, nil, errors.New("ERR_BASE_CORRUPT: incremental base is not a full archive")
	}
	return baseManifest, files, nil
}

func validateRestoredExpansion(files map[string][]byte, manifest Manifest, limits RestoreLimits) error {
	if len(files) > limits.MaxFiles {
		return errors.New("ERR_RESTORE_LIMIT: expanded file count exceeds configured limit")
	}
	var total int64
	for name, data := range files {
		if len(name) > limits.MaxPathLength || int64(len(data)) > limits.MaxExpandedSize-total {
			return errors.New("ERR_RESTORE_LIMIT: expanded content exceeds configured limits")
		}
		total += int64(len(data))
	}
	for _, name := range manifest.Deleted {
		if len(name) > limits.MaxPathLength {
			return errors.New("ERR_RESTORE_LIMIT: deleted path exceeds configured path length")
		}
	}
	return nil
}

func mergeIncrementalWithLimits(base Manifest, baseFiles map[string][]byte, incremental Manifest, changed map[string][]byte, maxBytes int64, maxFiles int) (map[string][]byte, Manifest, error) {
	files := make(map[string][]byte, len(baseFiles)+len(changed))
	for name, data := range baseFiles {
		files[name] = data
	}
	records := make(map[string]FileRecord, len(base.Files)+len(incremental.Files))
	for _, record := range base.Files {
		records[record.Path] = record
	}
	changedPaths := make(map[string]struct{}, len(incremental.Files))
	for _, record := range incremental.Files {
		if !safeArchivePath(record.Path) || record.Path == manifestName {
			return nil, Manifest{}, fmt.Errorf("incremental has unsafe path %q", record.Path)
		}
		data, ok := changed[record.Path]
		if !ok {
			return nil, Manifest{}, fmt.Errorf("incremental is missing changed file %q", record.Path)
		}
		files[record.Path] = data
		records[record.Path] = record
		changedPaths[record.Path] = struct{}{}
	}
	deletedPaths := make(map[string]struct{}, len(incremental.Deleted))
	for _, name := range incremental.Deleted {
		if !safeArchivePath(name) || name == manifestName {
			return nil, Manifest{}, fmt.Errorf("incremental has unsafe deleted path %q", name)
		}
		if _, duplicate := deletedPaths[name]; duplicate {
			return nil, Manifest{}, fmt.Errorf("incremental repeats deleted path %q", name)
		}
		if _, changed := changedPaths[name]; changed {
			return nil, Manifest{}, fmt.Errorf("incremental both changes and deletes %q", name)
		}
		if _, exists := files[name]; !exists {
			return nil, Manifest{}, fmt.Errorf("incremental deletes missing base path %q", name)
		}
		delete(files, name)
		delete(records, name)
		deletedPaths[name] = struct{}{}
	}
	if len(files) > maxFiles {
		return nil, Manifest{}, fmt.Errorf("%w: combined expanded file count exceeds configured limit", errRestoreLimitExceeded)
	}
	combinedSize := int64(0)
	for _, data := range files {
		if int64(len(data)) > maxBytes-combinedSize {
			return nil, Manifest{}, fmt.Errorf("%w: combined expanded size exceeds configured limit", errRestoreLimitExceeded)
		}
		combinedSize += int64(len(data))
	}
	for _, name := range []string{"server.db", "users.db"} {
		if data, ok := files[name]; ok {
			if err := verifySQLiteBytes(data); err != nil {
				return nil, Manifest{}, fmt.Errorf("combined database integrity check failed for %s: %w", name, err)
			}
		}
	}
	mergedTLS := mergeTLSReferences(base.TLSFiles, incremental.TLSFiles, changedPaths, deletedPaths)
	combinedRecords := make([]FileRecord, 0, len(records))
	contents := make([]string, 0, len(records))
	for name, record := range records {
		combinedRecords = append(combinedRecords, record)
		contents = append(contents, name)
	}
	sort.Slice(combinedRecords, func(i, j int) bool { return combinedRecords[i].Path < combinedRecords[j].Path })
	sort.Strings(contents)
	incremental.Files = combinedRecords
	incremental.Contents = contents
	incremental.TLSFiles = mergedTLS
	incremental.Checksum = manifestChecksumFor(incremental)
	return files, incremental, nil
}

func mergeTLSReferences(base, incremental []TLSFileRef, changed, deleted map[string]struct{}) []TLSFileRef {
	merged := make(map[string]TLSFileRef)
	for _, ref := range base {
		if _, replaced := changed[ref.ConfigFile]; replaced {
			continue
		}
		if _, removed := deleted[ref.ConfigFile]; removed {
			continue
		}
		merged[tlsReferenceKey(ref)] = ref
	}
	for _, ref := range incremental {
		merged[tlsReferenceKey(ref)] = ref
	}
	out := make([]TLSFileRef, 0, len(merged))
	for _, ref := range merged {
		out = append(out, ref)
	}
	sort.Slice(out, func(i, j int) bool { return tlsReferenceKey(out[i]) < tlsReferenceKey(out[j]) })
	return out
}

func tlsReferenceKey(ref TLSFileRef) string {
	return ref.ConfigFile + "\x00" + strings.Join(ref.KeyPath, "\x00")
}

func createDailyIncrement(opts Options, currentEntries []archiveEntry, tlsFiles []TLSFileRef, snapshotAt time.Time, basePath string, baseManifest Manifest) (string, error) {
	info, err := os.Stat(basePath)
	if err != nil {
		return "", fmt.Errorf("stat base full: %w", err)
	}
	if info.Size() > maxArchiveBytes {
		return "", errors.New("base full exceeds size limit")
	}
	baseBytes, err := os.ReadFile(basePath)
	if err != nil {
		return "", fmt.Errorf("read base full: %w", err)
	}
	baseHash := sha256.Sum256(baseBytes)
	baseRecords := make(map[string]FileRecord, len(baseManifest.Files))
	for _, record := range baseManifest.Files {
		baseRecords[record.Path] = record
	}
	currentNames := make(map[string]struct{}, len(currentEntries))
	changedEntries := make([]archiveEntry, 0, len(currentEntries))
	for _, entry := range currentEntries {
		currentNames[entry.name] = struct{}{}
		record := entryFileRecord(entry)
		baseRecord, exists := baseRecords[entry.name]
		if !exists || baseRecord.Size != record.Size || baseRecord.MTime != record.MTime || baseRecord.SHA256 != record.SHA256 {
			changedEntries = append(changedEntries, entry)
		}
	}
	deleted := make([]string, 0)
	for name := range baseRecords {
		if _, exists := currentNames[name]; !exists {
			deleted = append(deleted, name)
		}
	}
	sort.Strings(deleted)
	manifest := makeManifest(opts, changedEntries, tlsFiles, snapshotAt, "incremental")
	manifest.BaseBackup = filepath.Base(basePath)
	manifest.BaseSHA256 = "sha256:" + hex.EncodeToString(baseHash[:])
	manifest.Deleted = deleted
	temporary, err := stagedArchivePath(opts.BackupDir, backupExtension(opts.Password))
	if err != nil {
		return "", err
	}
	if _, err := writeArchiveNew(opts, temporary, manifest, changedEntries); err != nil {
		_ = os.Remove(temporary)
		return "", fmt.Errorf("create cumulative daily incremental: %w", err)
	}
	return temporary, nil
}

func entryFileRecord(entry archiveEntry) FileRecord {
	digest := sha256.Sum256(entry.data)
	return FileRecord{
		Path: entry.name, Size: int64(len(entry.data)), MTime: entry.info.ModTime().Unix(),
		Mode: int64(entry.info.Mode().Perm()), SHA256: hex.EncodeToString(digest[:]),
	}
}

func newestFull(directory string) (string, error) {
	entries, err := os.ReadDir(directory)
	if errors.Is(err, os.ErrNotExist) {
		return "", nil
	}
	if err != nil {
		return "", err
	}
	type candidate struct {
		path    string
		date    time.Time
		modTime time.Time
	}
	var candidates []candidate
	prefix := paths.ProjectName + "_backup_"
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) || !strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc") {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return "", fmt.Errorf("inspect backup candidate %s: %w", entry.Name(), err)
		}
		stem := strings.TrimSuffix(entry.Name(), ".tar.gz.enc")
		stem = strings.TrimSuffix(stem, ".tar.gz")
		dateText := strings.TrimPrefix(stem, prefix)
		if !strings.HasPrefix(stem, prefix) || len(dateText) < len("2006-01-02") {
			continue
		}
		date, err := time.Parse("2006-01-02", dateText[:len("2006-01-02")])
		if err != nil {
			continue
		}
		candidates = append(candidates, candidate{path: filepath.Join(directory, entry.Name()), date: date, modTime: info.ModTime()})
	}
	sort.Slice(candidates, func(i, j int) bool {
		if !candidates[i].date.Equal(candidates[j].date) {
			return candidates[i].date.After(candidates[j].date)
		}
		if !candidates[i].modTime.Equal(candidates[j].modTime) {
			return candidates[i].modTime.After(candidates[j].modTime)
		}
		return candidates[i].path < candidates[j].path
	})
	if len(candidates) == 0 {
		return "", nil
	}
	return candidates[0].path, nil
}

// NewestFull returns the newest full backup by its UTC filename timestamp,
// using filesystem modification time only to break timestamp ties.
func NewestFull(directory string) (string, error) {
	return newestFull(directory)
}

func archivePasswordMatches(filename, password string) (bool, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return false, err
	}
	if info.Size() > maxArchiveBytes {
		return false, errors.New("backup candidate exceeds size limit")
	}
	if !info.Mode().IsRegular() {
		return false, errors.New("backup candidate is not a regular file")
	}
	file, err := os.Open(filename)
	if err != nil {
		return false, err
	}
	defer func() { _ = file.Close() }()
	var header [50]byte
	n, readErr := io.ReadFull(file, header[:])
	data := header[:n]
	if !bytes.HasPrefix(data, encryptedMagic) {
		if strings.HasSuffix(filename, ".enc") {
			return false, errors.New("encrypted archive header is corrupt")
		}
		if !bytes.HasPrefix(data, []byte{0x1f, 0x8b}) {
			return false, errors.New("unencrypted archive header is corrupt")
		}
		if password != "" {
			if _, _, err := readArchive(filename, ""); err != nil {
				return false, fmt.Errorf("unencrypted base archive is corrupt: %w", err)
			}
			return false, nil
		}
		return true, nil
	}
	if readErr != nil || n != len(header) {
		return false, errors.New("encrypted archive header is truncated")
	}
	memory := binary.BigEndian.Uint32(data[21:25])
	iterations := binary.BigEndian.Uint32(data[25:29])
	parallelism := data[29]
	if memory < 8*1024 || memory > 1024*1024 || iterations == 0 || iterations > 20 || parallelism == 0 || parallelism > 16 {
		return false, errors.New("encrypted archive header has unsafe Argon2 parameters")
	}
	if _, err := hex.DecodeString(string(data[42:50])); err != nil {
		return false, errors.New("encrypted archive header has invalid key_id")
	}
	if password == "" {
		return false, nil
	}
	key := argon2.IDKey([]byte(password), data[5:21], iterations, memory, parallelism, 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	return hmac.Equal(data[42:50], []byte(hex.EncodeToString(mac.Sum(nil)[:4]))), nil
}

func stagedArchivePath(directory, extension string) (string, error) {
	randomBytes := make([]byte, 12)
	if _, err := rand.Read(randomBytes); err != nil {
		return "", fmt.Errorf("generate temporary backup name: %w", err)
	}
	return filepath.Join(directory, ".tachyonci-stage-"+hex.EncodeToString(randomBytes)+extension), nil
}

func publishArchive(source, target string) error {
	if _, err := os.Lstat(target); errors.Is(err, os.ErrNotExist) {
		return os.Rename(source, target)
	} else if err != nil {
		return err
	}
	oldPath, err := stagedArchivePath(filepath.Dir(target), ".old")
	if err != nil {
		return err
	}
	if err := os.Rename(target, oldPath); err != nil {
		return err
	}
	if err := os.Rename(source, target); err != nil {
		rollbackErr := os.Rename(oldPath, target)
		if rollbackErr != nil {
			return fmt.Errorf("publish archive: %v; restore previous archive: %w", err, rollbackErr)
		}
		return err
	}
	return os.Remove(oldPath)
}

func replaceDailyIncrement(staged, directory, extension string) error {
	return replaceIncremental(staged, directory, paths.ProjectName+"-daily", extension)
}

func replaceIncremental(staged, directory, stem, extension string) error {
	target := filepath.Join(directory, stem+extension)
	if err := publishArchive(staged, target); err != nil {
		return fmt.Errorf("publish daily incremental: %w", err)
	}
	entries, err := os.ReadDir(directory)
	if err != nil {
		return err
	}
	prefix := stem
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == filepath.Base(target) || !strings.HasPrefix(entry.Name(), prefix) || !strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc") {
			continue
		}
		if err := os.Remove(filepath.Join(directory, entry.Name())); err != nil {
			return fmt.Errorf("remove superseded incremental %s: %w", entry.Name(), err)
		}
	}
	return nil
}

type retainedBackup struct {
	path    string
	name    string
	kind    string
	base    string
	date    time.Time
	modTime time.Time
	size    int64
}

// ApplyRetention plans count and size pruning first, protects the bases of all
// retained incrementals, then deletes only after the complete plan is valid.
// Call it only after every newly created archive has passed Verify.
func ApplyRetention(opts Options) ([]string, error) {
	if opts.BackupDir == "" {
		return nil, errors.New("backup directory is required for retention")
	}
	if opts.MaxBackups <= 0 {
		if opts.MaxBackups < 0 || opts.MaxBackups == 0 {
			log.Printf("WARN: max_backups: %d invalid, using default 1", opts.MaxBackups)
		}
		opts.MaxBackups = 1
	}
	if opts.KeepWeekly < 0 {
		log.Printf("WARN: keep_weekly: %d invalid, using default 0", opts.KeepWeekly)
		opts.KeepWeekly = 0
	}
	if opts.KeepMonthly < 0 {
		log.Printf("WARN: keep_monthly: %d invalid, using default 0", opts.KeepMonthly)
		opts.KeepMonthly = 0
	}
	if opts.KeepYearly < 0 {
		log.Printf("WARN: keep_yearly: %d invalid, using default 0", opts.KeepYearly)
		opts.KeepYearly = 0
	}
	if opts.MaxBackups > 7 {
		log.Printf("WARN: max_backups: %d exceeds recommended 7", opts.MaxBackups)
	}
	if opts.KeepWeekly > 8 {
		log.Printf("WARN: keep_weekly: %d exceeds recommended 8", opts.KeepWeekly)
	}
	if opts.KeepMonthly > 12 {
		log.Printf("WARN: keep_monthly: %d exceeds recommended 12", opts.KeepMonthly)
	}
	if opts.KeepYearly > 2 {
		log.Printf("WARN: keep_yearly: %d exceeds recommended 2", opts.KeepYearly)
	}

	files, err := scanRetentionFiles(opts.BackupDir)
	if err != nil {
		return nil, err
	}
	if len(files) == 0 {
		return nil, nil
	}
	keep := make(map[string]bool, len(files))
	var fulls []*retainedBackup
	for _, file := range files {
		if file.kind == "full" || file.kind == "other-incremental" {
			fulls = append(fulls, file)
		} else {
			keep[file.path] = true
		}
	}
	sort.Slice(fulls, func(i, j int) bool {
		if fulls[i].date.Equal(fulls[j].date) {
			return fulls[i].modTime.After(fulls[j].modTime)
		}
		return fulls[i].date.After(fulls[j].date)
	})
	selected := make(map[string]bool, len(fulls))
	selectCategory := func(count int, eligible func(*retainedBackup) bool) {
		for _, file := range fulls {
			if count == 0 {
				return
			}
			if selected[file.path] || !eligible(file) {
				continue
			}
			selected[file.path] = true
			count--
		}
	}
	selectCategory(opts.KeepYearly, func(file *retainedBackup) bool { return file.date.Month() == time.January && file.date.Day() == 1 })
	selectCategory(opts.KeepMonthly, func(file *retainedBackup) bool { return file.date.Day() == 1 })
	selectCategory(opts.KeepWeekly, func(file *retainedBackup) bool { return file.date.Weekday() == time.Sunday })
	selectCategory(opts.MaxBackups, func(*retainedBackup) bool { return true })
	for path := range selected {
		keep[path] = true
	}
	protectIncrementalBases(files, keep)
	for _, path := range opts.ProtectedFiles {
		absolute, absErr := filepath.Abs(path)
		if absErr != nil {
			return nil, fmt.Errorf("resolve protected backup path %q: %w", path, absErr)
		}
		keep[absolute] = true
	}

	deletions := make(map[string]*retainedBackup)
	for _, file := range files {
		if !keep[file.path] {
			deletions[file.path] = file
		}
	}
	capValue, capEnabled, capErr := retentionSizeCap(opts)
	if capErr != nil {
		log.Printf("WARN: max_total_size ignored: %v", capErr)
		capEnabled = false
	}
	if capEnabled {
		total := int64(0)
		for _, file := range files {
			if keep[file.path] {
				total += file.size
			}
		}
		for total > capValue {
			protectedBases := incrementalBaseSet(files, keep)
			candidates := make([]*retainedBackup, 0, len(files))
			for _, file := range files {
				if !keep[file.path] || isProtectedPath(file.path, opts.ProtectedFiles) {
					continue
				}
				if protectedBases[file.name] {
					continue
				}
				candidates = append(candidates, file)
			}
			if len(candidates) == 0 {
				log.Printf("WARN: backup.cap_exceeded_protected_restore_set total_bytes=%d max_total_size=%d", total, capValue)
				break
			}
			sort.Slice(candidates, func(i, j int) bool {
				if candidates[i].date.Equal(candidates[j].date) {
					return candidates[i].modTime.Before(candidates[j].modTime)
				}
				return candidates[i].date.Before(candidates[j].date)
			})
			victim := candidates[0]
			keep[victim.path] = false
			deletions[victim.path] = victim
			total -= victim.size
		}
	}

	ordered := make([]*retainedBackup, 0, len(deletions))
	for _, file := range deletions {
		ordered = append(ordered, file)
	}
	sort.Slice(ordered, func(i, j int) bool {
		if ordered[i].date.Equal(ordered[j].date) {
			return ordered[i].modTime.Before(ordered[j].modTime)
		}
		return ordered[i].date.Before(ordered[j].date)
	})
	deleted := make([]string, 0, len(ordered))
	for _, file := range ordered {
		if err := os.Remove(file.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return deleted, fmt.Errorf("delete expired backup %s: %w", file.name, err)
		}
		deleted = append(deleted, file.name)
	}
	return deleted, nil
}

func protectIncrementalBases(files []*retainedBackup, keep map[string]bool) {
	byName := make(map[string]*retainedBackup, len(files))
	for _, file := range files {
		byName[file.name] = file
	}
	for _, file := range files {
		if keep[file.path] && file.base != "" {
			if base := byName[file.base]; base != nil {
				keep[base.path] = true
			}
		}
	}
}

func incrementalBaseSet(files []*retainedBackup, keep map[string]bool) map[string]bool {
	protected := make(map[string]bool)
	for _, file := range files {
		if keep[file.path] && file.base != "" {
			protected[file.base] = true
		}
	}
	return protected
}

func isProtectedPath(path string, protected []string) bool {
	for _, candidate := range protected {
		absolute, err := filepath.Abs(candidate)
		if err == nil && absolute == path {
			return true
		}
	}
	return false
}

func scanRetentionFiles(directory string) ([]*retainedBackup, error) {
	entries, err := os.ReadDir(directory)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil
		}
		return nil, err
	}
	prefixes := []string{paths.ProjectName + "_backup_", paths.ProjectName + "-"}
	files := make([]*retainedBackup, 0)
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc") {
			continue
		}
		matched := false
		for _, prefix := range prefixes {
			if strings.HasPrefix(entry.Name(), prefix) {
				matched = true
				break
			}
		}
		if !matched {
			continue
		}
		path, err := filepath.Abs(filepath.Join(directory, entry.Name()))
		if err != nil {
			return nil, fmt.Errorf("resolve backup path %s: %w", entry.Name(), err)
		}
		info, err := os.Lstat(path)
		if err != nil {
			return nil, fmt.Errorf("inspect backup %s: %w", entry.Name(), err)
		}
		if !info.Mode().IsRegular() {
			return nil, fmt.Errorf("backup candidate %s is not a regular file", entry.Name())
		}
		file := &retainedBackup{path: path, name: entry.Name(), kind: "full", date: backupFilenameTime(entry.Name(), info.ModTime()), modTime: info.ModTime(), size: info.Size()}
		if strings.HasPrefix(entry.Name(), paths.ProjectName+"-") {
			file.kind = "other-incremental"
			base, incremental, err := incrementalBaseName(path)
			if err != nil {
				return nil, fmt.Errorf("read incremental metadata %s: %w", entry.Name(), err)
			}
			if incremental {
				file.base = base
				if entry.Name() == paths.ProjectName+"-daily.tar.gz" || entry.Name() == paths.ProjectName+"-daily.tar.gz.enc" || entry.Name() == paths.ProjectName+"-hourly.tar.gz" || entry.Name() == paths.ProjectName+"-hourly.tar.gz.enc" {
					file.kind = "incremental"
				}
			}
		}
		files = append(files, file)
	}
	byName := make(map[string]bool, len(files))
	for _, file := range files {
		byName[file.name] = true
	}
	for _, file := range files {
		if file.base != "" && !byName[file.base] {
			return nil, fmt.Errorf("retained incremental %s references missing base %s", file.name, file.base)
		}
	}
	return files, nil
}

func incrementalBaseName(filename string) (string, bool, error) {
	data, err := os.ReadFile(filename)
	if err != nil {
		return "", false, err
	}
	if bytes.HasPrefix(data, encryptedMagic) {
		header, err := parseEncryptedHeader(data)
		if err != nil {
			return "", false, err
		}
		if header.baseBackup == "" && (strings.Contains(filepath.Base(filename), "-daily") || strings.Contains(filepath.Base(filename), "-hourly")) {
			return "", false, errors.New("encrypted incremental is missing cleartext base_backup metadata")
		}
		return header.baseBackup, header.baseBackup != "", nil
	}
	manifest, _, err := readArchive(filename, "")
	if err != nil {
		return "", false, err
	}
	return manifest.BaseBackup, manifest.Type == "incremental", nil
}

// IsIncrementalBase reports whether a retained incremental depends on filename.
// It reads only the unencrypted base reference and fails closed on a corrupt
// incremental so deletion cannot silently make a backup set unrestorable.
func IsIncrementalBase(filename string) (bool, error) {
	dependents, err := IncrementalDependents(filename)
	return len(dependents) > 0, err
}

// IncrementalDependents returns the retained incremental archives that depend
// on filename, failing closed when any candidate archive cannot be inspected.
func IncrementalDependents(filename string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Dir(filename))
	if err != nil {
		return nil, err
	}
	base := filepath.Base(filename)
	var dependents []string
	for _, entry := range entries {
		if entry.IsDir() || entry.Name() == base || (!strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc")) {
			continue
		}
		candidate := filepath.Join(filepath.Dir(filename), entry.Name())
		referenced, incremental, err := incrementalBaseName(candidate)
		if err != nil {
			return nil, fmt.Errorf("inspect backup %s: %w", entry.Name(), err)
		}
		if incremental && referenced == base {
			dependents = append(dependents, entry.Name())
		}
	}
	sort.Strings(dependents)
	return dependents, nil
}

func backupFilenameTime(filename string, fallback time.Time) time.Time {
	name := strings.TrimSuffix(filename, ".tar.gz.enc")
	name = strings.TrimSuffix(name, ".tar.gz")
	prefix := paths.ProjectName + "_backup_"
	if !strings.HasPrefix(name, prefix) {
		return fallback.UTC()
	}
	value := strings.TrimPrefix(name, prefix)
	if len(value) >= len("2006-01-02_150405") {
		if parsed, err := time.Parse("2006-01-02_150405", value[:len("2006-01-02_150405")]); err == nil {
			return parsed.UTC()
		}
	}
	if len(value) >= len("2006-01-02") {
		if parsed, err := time.Parse("2006-01-02", value[:len("2006-01-02")]); err == nil {
			return parsed.UTC()
		}
	}
	return fallback.UTC()
}

func retentionSizeCap(opts Options) (int64, bool, error) {
	value := strings.ToLower(strings.TrimSpace(opts.MaxTotalSize))
	if value == "" {
		value = "10%"
	}
	switch value {
	case "0", "false", "no", "none", "disable", "disabled", "off":
		return 0, false, nil
	}
	if strings.HasSuffix(value, "%") {
		percentage, err := strconv.ParseFloat(strings.TrimSpace(strings.TrimSuffix(value, "%")), 64)
		if err != nil || percentage < 0 || percentage > 100 {
			return 0, false, fmt.Errorf("invalid percentage %q", value)
		}
		if percentage == 0 {
			return 0, false, nil
		}
		if opts.BackupVolumeBytes <= 0 {
			return 0, false, errors.New("percentage requires BackupVolumeBytes from the backup filesystem")
		}
		return int64(float64(opts.BackupVolumeBytes) * percentage / 100), true, nil
	}
	unitStart := 0
	for unitStart < len(value) && (value[unitStart] >= '0' && value[unitStart] <= '9' || value[unitStart] == '.') {
		unitStart++
	}
	if unitStart == 0 {
		return 0, false, fmt.Errorf("invalid size %q", value)
	}
	number, err := strconv.ParseFloat(value[:unitStart], 64)
	if err != nil || number < 0 {
		return 0, false, fmt.Errorf("invalid size %q", value)
	}
	unit := strings.TrimSpace(value[unitStart:])
	multipliers := map[string]float64{
		"": 1, "b": 1,
		"k": 1000, "kb": 1000, "m": 1000 * 1000, "mb": 1000 * 1000,
		"g": 1000 * 1000 * 1000, "gb": 1000 * 1000 * 1000, "t": 1000 * 1000 * 1000 * 1000, "tb": 1000 * 1000 * 1000 * 1000,
		"kib": 1 << 10, "mib": 1 << 20, "gib": 1 << 30, "tib": 1 << 40,
	}
	multiplier, ok := multipliers[unit]
	if !ok || number*multiplier > float64(int64(^uint64(0)>>1)) {
		return 0, false, fmt.Errorf("invalid or oversized size %q", value)
	}
	return int64(number * multiplier), number > 0, nil
}

// ValidateMaxTotalSize validates the configured retention cap without needing
// the live backup volume size.
func ValidateMaxTotalSize(value string) error {
	_, _, err := retentionSizeCap(Options{MaxTotalSize: value, BackupVolumeBytes: 1 << 40})
	return err
}

func collectEntries(opts Options) ([]archiveEntry, []TLSFileRef, error) {
	var entries []archiveEntry
	addFile := func(source, name string, redactToken bool) error {
		info, err := os.Lstat(source)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("inspect %s: %w", source, err)
		}
		if !info.Mode().IsRegular() {
			return fmt.Errorf("%s is not a regular file", source)
		}
		data, err := os.ReadFile(source)
		if err != nil {
			return fmt.Errorf("read %s: %w", source, err)
		}
		if redactToken {
			data, err = redactServerToken(data)
			if err != nil {
				return fmt.Errorf("redact server.token from %s: %w", source, err)
			}
		}
		entries = append(entries, archiveEntry{name: name, data: data, info: info})
		return nil
	}
	addTree := func(root, archiveRoot string) error {
		if _, err := os.Lstat(root); errors.Is(err, os.ErrNotExist) {
			return nil
		} else if err != nil {
			return err
		}
		return filepath.WalkDir(root, func(path string, dirEntry os.DirEntry, walkErr error) error {
			if walkErr != nil {
				if errors.Is(walkErr, os.ErrNotExist) {
					return nil
				}
				return walkErr
			}
			if path == root && !dirEntry.IsDir() {
				return nil
			}
			if dirEntry.Type()&os.ModeSymlink != 0 {
				return nil
			}
			if dirEntry.IsDir() {
				return nil
			}
			rel, err := filepath.Rel(root, path)
			if err != nil {
				return err
			}
			name := filepath.ToSlash(filepath.Join(archiveRoot, rel))
			return addFile(path, name, false)
		})
	}
	serverConfig := filepath.Join(opts.ConfigDir, "server.yml")
	if _, err := os.Stat(serverConfig); err != nil {
		return nil, nil, fmt.Errorf("required configuration file %s: %w", serverConfig, err)
	}
	if err := addFile(serverConfig, "server.yml", false); err != nil {
		return nil, nil, err
	}
	for _, dir := range []string{"server.d", "template"} {
		if err := addTree(filepath.Join(opts.ConfigDir, dir), dir); err != nil {
			return nil, nil, fmt.Errorf("collect %s: %w", dir, err)
		}
	}
	if opts.DataDir != "" {
		if err := addTree(filepath.Join(opts.DataDir, "assets"), "assets"); err != nil {
			return nil, nil, fmt.Errorf("collect branding assets: %w", err)
		}
	}
	if err := addFile(filepath.Join(opts.ConfigDir, "secrets.yml"), "secrets.yml", true); err != nil {
		return nil, nil, err
	}
	if opts.AppSecretsProvider != nil {
		ctx := opts.Context
		if ctx == nil {
			ctx = context.Background()
		}
		secretBytes, err := opts.AppSecretsProvider(ctx)
		if err != nil {
			return nil, nil, fmt.Errorf("export application secrets: %w", err)
		}
		var records []AppSecretRecord
		if err := json.Unmarshal(secretBytes, &records); err != nil {
			return nil, nil, fmt.Errorf("encode application secrets: %w", err)
		}
		entries = append(entries, archiveEntry{name: "app_secrets.json", data: secretBytes, info: backupFileInfo{name: "app_secrets.json", mode: 0o600, size: int64(len(secretBytes))}})
	}
	if opts.SecurityKeyManager != nil {
		publicPath := filepath.Join(opts.ConfigDir, "security", "pgp.pub.asc")
		privatePath := filepath.Join(opts.ConfigDir, "security", "pgp.priv.asc.enc")
		_, publicErr := os.Stat(publicPath)
		_, privateErr := os.Stat(privatePath)
		if (publicErr == nil) != (privateErr == nil) {
			return nil, nil, errors.New("security keypair is incomplete; refusing to create a backup")
		}
		if publicErr != nil && !errors.Is(publicErr, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("inspect security public key: %w", publicErr)
		}
		if privateErr != nil && !errors.Is(privateErr, os.ErrNotExist) {
			return nil, nil, fmt.Errorf("inspect security private key: %w", privateErr)
		}
		if publicErr == nil {
			public, encryptedPrivate, metadata, err := opts.SecurityKeyManager.ExportBackupKeyMaterial()
			if err != nil {
				return nil, nil, fmt.Errorf("export security keypair for backup: %w", err)
			}
			metadata.PublicKey = nil
			metadataBytes, err := json.Marshal(metadata)
			if err != nil {
				return nil, nil, fmt.Errorf("encode security key metadata: %w", err)
			}
			for _, item := range []struct {
				name string
				data []byte
			}{{"pgp.pub.asc", public}, {"pgp.priv.asc.enc", encryptedPrivate}, {"keypair.json", metadataBytes}} {
				info, statErr := os.Stat(filepath.Join(opts.ConfigDir, "security", item.name))
				if statErr != nil {
					info = backupFileInfo{name: item.name, mode: 0o600, size: int64(len(item.data))}
				}
				entries = append(entries, archiveEntry{name: "security/" + item.name, data: item.data, info: info})
			}
		}
		state, err := opts.SecurityKeyManager.ExportKeyserverState()
		if err != nil {
			return nil, nil, fmt.Errorf("export keyserver state for backup: %w", err)
		}
		info, statErr := os.Stat(filepath.Join(opts.ConfigDir, "security", "keyservers.state"))
		if statErr != nil {
			info = backupFileInfo{name: "keyservers.state", mode: 0o600, size: int64(len(state))}
		}
		entries = append(entries, archiveEntry{name: "security/keyservers.state", data: state, info: info})
	}
	for _, name := range []string{"server.db", "users.db"} {
		source := filepath.Join(opts.DatabaseDir, name)
		info, err := os.Lstat(source)
		if errors.Is(err, os.ErrNotExist) {
			continue
		} else if err != nil {
			return nil, nil, fmt.Errorf("inspect database %s: %w", name, err)
		}
		if !info.Mode().IsRegular() {
			return nil, nil, fmt.Errorf("database %s is not a regular file", name)
		}
		snapshot, err := snapshotSQLite(name, opts)
		if err != nil {
			return nil, nil, fmt.Errorf("snapshot database %s: %w", name, err)
		}
		entryCount := len(entries)
		addErr := addFile(snapshot, name, false)
		if addErr == nil && len(entries) > entryCount {
			entries[len(entries)-1].info = info
		}
		removeErr := paths.RemoveRunTempDir(filepath.Dir(snapshot))
		if addErr != nil || removeErr != nil {
			return nil, nil, errors.Join(addErr, removeErr)
		}
	}
	tlsFiles, err := collectTLSReferences(opts, entries, addFile)
	if err != nil {
		return nil, nil, err
	}
	if opts.IncludeSSL {
		if err := addTree(filepath.Join(opts.ConfigDir, "ssl"), "ssl"); err != nil {
			return nil, nil, fmt.Errorf("collect ssl: %w", err)
		}
	}
	if opts.IncludeData {
		if err := addTree(opts.DataDir, "data"); err != nil {
			return nil, nil, fmt.Errorf("collect data: %w", err)
		}
	}
	if opts.Driver != "" && opts.Driver != "sqlite" {
		fmt.Fprintf(os.Stderr, "info: remote database driver %s is not included in the backup\n", opts.Driver)
	}
	sort.Slice(entries, func(i, j int) bool { return entries[i].name < entries[j].name })
	return entries, tlsFiles, nil
}

func snapshotSQLite(name string, opts Options) (target string, returnErr error) {
	if opts.SQLiteSnapshot == nil {
		return "", errors.New("SQLite snapshot callback is required")
	}
	workspace, err := newPrivateWorkspace()
	if err != nil {
		return "", err
	}
	target = filepath.Join(workspace, "snapshot.db")
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	err = opts.SQLiteSnapshot(ctx, name, target)
	if err != nil {
		cleanupErr := paths.RemoveRunTempDir(workspace)
		return "", errors.Join(err, cleanupErr)
	}
	return target, nil
}

func newPrivateWorkspace() (string, error) {
	return paths.NewRunTempDir()
}

func collectTLSReferences(opts Options, entries []archiveEntry, addFile func(string, string, bool) error) ([]TLSFileRef, error) {
	var references []TLSFileRef
	seenEntries := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		seenEntries[entry.name] = struct{}{}
	}
	for _, entry := range entries {
		if entry.name != "server.yml" && entry.name != "secrets.yml" && !strings.HasPrefix(entry.name, "server.d/") && !strings.HasPrefix(entry.name, "yaml.d/") {
			continue
		}
		var document map[string]any
		if err := yaml.Unmarshal(entry.data, &document); err != nil {
			return nil, fmt.Errorf("parse %s while collecting TLS references: %w", entry.name, err)
		}
		var scan func(any, []string) error
		scan = func(value any, keyPath []string) error {
			object, ok := value.(map[string]any)
			if !ok {
				return nil
			}
			for key, child := range object {
				path := append(append([]string(nil), keyPath...), key)
				name, isString := child.(string)
				if isString && isConnectionTLSKey(key) && strings.TrimSpace(name) != "" && !strings.Contains(name, "${") {
					source := resolveConfigPath(name, opts.ConfigDir)
					if _, err := os.Lstat(source); err != nil {
						return fmt.Errorf("referenced TLS file %s is unavailable: %w", source, err)
					}
					archivePath, destination := connectionTLSArchivePath(name, opts)
					if archivePath == "" || destination == "" {
						return fmt.Errorf("resolve TLS file path %q", name)
					}
					if _, exists := seenEntries[archivePath]; !exists {
						if err := addFile(resolveConfigPath(name, opts.ConfigDir), archivePath, false); err != nil {
							return fmt.Errorf("include connection TLS file referenced by %s: %w", entry.name, err)
						}
						seenEntries[archivePath] = struct{}{}
					}
					references = append(references, TLSFileRef{ConfigFile: entry.name, KeyPath: path, Archive: archivePath, Destination: destination})
				}
				if isString && strings.TrimSpace(name) != "" && !strings.Contains(name, "${") && isExternalServerTLSPath(path, name, opts.ConfigDir) {
					archivePath, destination := externalTLSArchivePath(path)
					source := resolveConfigPath(name, opts.ConfigDir)
					if _, err := os.Lstat(source); err != nil {
						return fmt.Errorf("referenced external TLS file %s is unavailable: %w", source, err)
					}
					if _, exists := seenEntries[archivePath]; !exists {
						if err := addFile(resolveConfigPath(name, opts.ConfigDir), archivePath, false); err != nil {
							return fmt.Errorf("include external server TLS file referenced by %s: %w", entry.name, err)
						}
						seenEntries[archivePath] = struct{}{}
					}
					references = append(references, TLSFileRef{ConfigFile: entry.name, KeyPath: path, Archive: archivePath, Destination: destination})
				}
				if err := scan(child, path); err != nil {
					return err
				}
			}
			return nil
		}
		if err := scan(document, nil); err != nil {
			return nil, err
		}
	}
	return references, nil
}

func isConnectionTLSKey(name string) bool {
	switch name {
	case "ssl_ca", "ssl_cert", "ssl_key", "tls_ca", "tls_cert", "tls_key":
		return true
	default:
		return false
	}
}

func isExternalServerTLSPath(keyPath []string, value, configDir string) bool {
	if len(keyPath) != 3 || keyPath[0] != "server" || keyPath[1] != "ssl" || keyPath[2] != "cert" && keyPath[2] != "key" {
		return false
	}
	source := resolveConfigPath(value, configDir)
	sslRoot, err := filepath.Abs(filepath.Join(configDir, "ssl"))
	if err != nil {
		return false
	}
	source, err = filepath.Abs(source)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(sslRoot, source)
	return err == nil && (rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)))
}

func connectionTLSArchivePath(value string, opts Options) (string, string) {
	source := resolveConfigPath(value, opts.ConfigDir)
	absolute, err := filepath.Abs(source)
	if err != nil {
		return "", ""
	}
	digest := sha256.Sum256([]byte(absolute))
	name := fmt.Sprintf("%x-%s", digest[:6], filepath.Base(absolute))
	return "connection-tls/" + name, "ssl/connection/" + name
}

func externalTLSArchivePath(keyPath []string) (string, string) {
	if keyPath[len(keyPath)-1] == "cert" {
		return "ssl-external/server.crt", "ssl/server.crt"
	}
	return "ssl-external/server.key", "ssl/server.key"
}

func resolveConfigPath(value, configDir string) string {
	if filepath.IsAbs(value) {
		return value
	}
	return filepath.Join(configDir, value)
}

func rewriteYAMLPath(data []byte, keyPath []string, value string) ([]byte, error) {
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	current := document
	for _, key := range keyPath[:len(keyPath)-1] {
		next, ok := current[key].(map[string]any)
		if !ok {
			return nil, fmt.Errorf("configuration path %s is missing", strings.Join(keyPath, "."))
		}
		current = next
	}
	current[keyPath[len(keyPath)-1]] = value
	return yaml.Marshal(document)
}

func redactServerToken(data []byte) ([]byte, error) {
	var document map[string]any
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	server, ok := document["server"].(map[string]any)
	if ok {
		if _, exists := server["token"]; exists {
			server["token"] = ""
		}
	}
	return yaml.Marshal(document)
}

func buildTarGzip(entries []archiveEntry, manifest []byte) ([]byte, error) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	archive := tar.NewWriter(gz)
	for _, entry := range entries {
		header := &tar.Header{Name: entry.name, Mode: int64(entry.info.Mode().Perm()), Size: int64(len(entry.data)), ModTime: entry.info.ModTime(), Typeflag: tar.TypeReg, Format: tar.FormatPAX}
		if err := archive.WriteHeader(header); err != nil {
			return nil, fmt.Errorf("write archive header %s: %w", entry.name, err)
		}
		if _, err := archive.Write(entry.data); err != nil {
			return nil, fmt.Errorf("write archive file %s: %w", entry.name, err)
		}
	}
	if err := archive.WriteHeader(&tar.Header{Name: manifestName, Mode: 0o600, Size: int64(len(manifest)), Typeflag: tar.TypeReg, Format: tar.FormatPAX}); err != nil {
		return nil, fmt.Errorf("write manifest header: %w", err)
	}
	if _, err := archive.Write(manifest); err != nil {
		return nil, fmt.Errorf("write manifest: %w", err)
	}
	if err := archive.Close(); err != nil {
		return nil, fmt.Errorf("close tar archive: %w", err)
	}
	if err := gz.Close(); err != nil {
		return nil, fmt.Errorf("close gzip archive: %w", err)
	}
	return buf.Bytes(), nil
}

func manifestChecksum(records []FileRecord) string {
	ordered := append([]FileRecord(nil), records...)
	sort.Slice(ordered, func(i, j int) bool { return ordered[i].Path < ordered[j].Path })
	hash := sha256.New()
	for _, record := range ordered {
		_, _ = fmt.Fprintf(hash, "%s\x00%d\x00%s\n", record.Path, record.Size, record.SHA256)
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func manifestChecksumFor(manifest Manifest) string {
	if manifest.Type != "incremental" {
		return manifestChecksum(manifest.Files)
	}
	hash := sha256.New()
	_, _ = io.WriteString(hash, manifestChecksum(manifest.Files)+"\x00"+manifest.BaseBackup+"\x00"+manifest.BaseSHA256+"\n")
	deleted := append([]string(nil), manifest.Deleted...)
	sort.Strings(deleted)
	for _, name := range deleted {
		_, _ = io.WriteString(hash, name+"\n")
	}
	return "sha256:" + hex.EncodeToString(hash.Sum(nil))
}

func encryptArchive(plaintext []byte, password, baseBackup string) ([]byte, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return nil, fmt.Errorf("generate backup salt: %w", err)
	}
	key := argon2.IDKey([]byte(password), salt, argonIterations, argonMemoryKiB, argonParallelism, 32)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("create backup cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("create backup authenticator: %w", err)
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return nil, fmt.Errorf("generate backup nonce: %w", err)
	}
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	keyID := hex.EncodeToString(mac.Sum(nil)[:4])
	header := make([]byte, 5+16+4+4+1+12+8)
	copy(header[:5], encryptedMagic)
	copy(header[5:21], salt)
	binary.BigEndian.PutUint32(header[21:25], argonMemoryKiB)
	binary.BigEndian.PutUint32(header[25:29], argonIterations)
	header[29] = argonParallelism
	copy(header[30:42], nonce)
	copy(header[42:50], keyID)
	if baseBackup != "" {
		if filepath.Base(baseBackup) != baseBackup || !safeArchivePath(baseBackup) || strings.ContainsAny(baseBackup, `/\\`) || len(baseBackup) > 1024 {
			return nil, errors.New("incremental base filename is invalid")
		}
		header = append(header, incrementalHeaderMagic...)
		length := make([]byte, 2)
		binary.BigEndian.PutUint16(length, uint16(len(baseBackup)))
		header = append(header, length...)
		header = append(header, []byte(baseBackup)...)
	}
	return append(header, aead.Seal(nil, nonce, plaintext, header)...), nil
}

type encryptedArchiveHeader struct {
	salt        []byte
	memory      uint32
	iterations  uint32
	parallelism uint8
	nonce       []byte
	keyID       []byte
	baseBackup  string
	headerSize  int
}

func parseEncryptedHeader(data []byte) (encryptedArchiveHeader, error) {
	const headerSize = 50
	if len(data) < headerSize || !bytes.Equal(data[:5], encryptedMagic) {
		return encryptedArchiveHeader{}, errors.New("invalid encrypted backup header")
	}
	memory := binary.BigEndian.Uint32(data[21:25])
	iterations := binary.BigEndian.Uint32(data[25:29])
	parallelism := data[29]
	if memory < 8*1024 || memory > 1024*1024 || iterations == 0 || iterations > 20 || parallelism == 0 || parallelism > 16 {
		return encryptedArchiveHeader{}, errors.New("encrypted backup has unsafe Argon2 parameters")
	}
	if _, err := hex.DecodeString(string(data[42:50])); err != nil {
		return encryptedArchiveHeader{}, errors.New("encrypted backup has invalid key_id")
	}
	header := encryptedArchiveHeader{
		salt: data[5:21], memory: memory, iterations: iterations, parallelism: parallelism,
		nonce: data[30:42], keyID: data[42:50], headerSize: headerSize,
	}
	if len(data) > headerSize && bytes.HasPrefix(data[headerSize:], incrementalHeaderMagic) {
		const incrementalHeaderBytes = 6
		if len(data) < headerSize+incrementalHeaderBytes {
			return encryptedArchiveHeader{}, errors.New("encrypted incremental header is truncated")
		}
		baseLength := int(binary.BigEndian.Uint16(data[headerSize+4 : headerSize+6]))
		if baseLength == 0 || baseLength > 1024 || len(data) < headerSize+incrementalHeaderBytes+baseLength {
			return encryptedArchiveHeader{}, errors.New("encrypted incremental header has an invalid base filename")
		}
		header.baseBackup = string(data[headerSize+incrementalHeaderBytes : headerSize+incrementalHeaderBytes+baseLength])
		if filepath.Base(header.baseBackup) != header.baseBackup || !safeArchivePath(header.baseBackup) || strings.ContainsAny(header.baseBackup, `/\\`) {
			return encryptedArchiveHeader{}, errors.New("encrypted incremental header has an unsafe base filename")
		}
		header.headerSize += incrementalHeaderBytes + baseLength
	}
	return header, nil
}

func decryptArchive(data []byte, password string) ([]byte, string, error) {
	if password == "" {
		return nil, "", errors.New("encrypted backup requires a password")
	}
	header, err := parseEncryptedHeader(data)
	if err != nil {
		return nil, "", err
	}
	key := argon2.IDKey([]byte(password), header.salt, header.iterations, header.memory, header.parallelism, 32)
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte("key-id"))
	if !hmac.Equal(header.keyID, []byte(hex.EncodeToString(mac.Sum(nil)[:4]))) {
		return nil, "", fmt.Errorf("backup password is incorrect: %w", ErrPasswordMismatch)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, "", fmt.Errorf("create backup cipher: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, "", fmt.Errorf("create backup authenticator: %w", err)
	}
	plaintext, err := aead.Open(nil, header.nonce, data[header.headerSize:], data[:header.headerSize])
	if err != nil {
		return nil, "", err
	}
	return plaintext, header.baseBackup, nil
}

func readArchive(filename, password string) (Manifest, map[string][]byte, error) {
	return readArchiveWithRestoreLimits(filename, password, RestoreLimits{}.withDefaults())
}

func readArchiveWithRestoreLimits(filename, password string, limits RestoreLimits) (Manifest, map[string][]byte, error) {
	info, err := os.Lstat(filename)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("stat backup: %w", err)
	}
	if info.Size() > limits.MaxArchiveSize {
		return Manifest{}, nil, errors.New("ERR_RESTORE_LIMIT: archive exceeds configured size limit")
	}
	if !info.Mode().IsRegular() {
		return Manifest{}, nil, errors.New("backup is not a regular file")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("read backup: %w", err)
	}
	encrypted := bytes.HasPrefix(data, encryptedMagic)
	var headerBase string
	if encrypted {
		data, headerBase, err = decryptArchive(data, password)
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("decrypt backup: %w", err)
		}
	}
	gz, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return Manifest{}, nil, fmt.Errorf("open backup gzip: %w", err)
	}
	defer func() { _ = gz.Close() }()
	archive := tar.NewReader(gz)
	files := make(map[string][]byte)
	var manifest Manifest
	manifestFound := false
	var total int64
	for count := 0; ; count++ {
		header, err := archive.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read backup entry: %w", err)
		}
		if count >= limits.MaxFiles || header.Size < 0 || header.Size > limits.MaxExpandedSize-total || len(header.Name) > limits.MaxPathLength {
			return Manifest{}, nil, errors.New("ERR_RESTORE_LIMIT: archive exceeds configured expansion limits")
		}
		if header.Typeflag != tar.TypeReg {
			return Manifest{}, nil, fmt.Errorf("backup contains unsupported entry type for %s", header.Name)
		}
		if !safeArchivePath(header.Name) {
			return Manifest{}, nil, fmt.Errorf("backup contains unsafe path %q", header.Name)
		}
		if _, duplicate := files[header.Name]; duplicate {
			return Manifest{}, nil, fmt.Errorf("backup contains duplicate path %q", header.Name)
		}
		fileData, err := io.ReadAll(io.LimitReader(archive, header.Size+1))
		if err != nil {
			return Manifest{}, nil, fmt.Errorf("read backup file %s: %w", header.Name, err)
		}
		if int64(len(fileData)) != header.Size {
			return Manifest{}, nil, fmt.Errorf("backup file %s is truncated", header.Name)
		}
		total += int64(len(fileData))
		if header.Name == manifestName {
			if manifestFound {
				return Manifest{}, nil, errors.New("backup contains multiple manifests")
			}
			manifestFound = true
			if err := json.Unmarshal(fileData, &manifest); err != nil {
				return Manifest{}, nil, fmt.Errorf("parse backup manifest: %w", err)
			}
			continue
		}
		files[header.Name] = fileData
	}
	if manifest.Version == "" || manifest.Type == "" || len(manifest.Files) == 0 && manifest.Type == "full" {
		return Manifest{}, nil, errors.New("backup manifest is missing required fields")
	}
	if manifest.Type != "full" && manifest.Type != "incremental" {
		return Manifest{}, nil, fmt.Errorf("backup manifest has unknown type %q", manifest.Type)
	}
	if manifest.Type == "incremental" && (manifest.BaseBackup == "" || !strings.HasPrefix(manifest.BaseSHA256, "sha256:")) {
		return Manifest{}, nil, errors.New("incremental manifest is missing base metadata")
	}
	if encrypted && manifest.Type == "incremental" && headerBase != manifest.BaseBackup {
		return Manifest{}, nil, errors.New("encrypted header base_backup does not match the manifest")
	}
	if encrypted && manifest.Type == "full" && headerBase != "" {
		return Manifest{}, nil, errors.New("full archive unexpectedly contains an incremental base header")
	}
	if len(files) != len(manifest.Files) || manifest.Checksum != manifestChecksumFor(manifest) {
		return Manifest{}, nil, errors.New("backup manifest checksum or file list is invalid")
	}
	seen := make(map[string]struct{}, len(manifest.Files))
	for _, record := range manifest.Files {
		if _, duplicate := seen[record.Path]; duplicate {
			return Manifest{}, nil, fmt.Errorf("backup manifest repeats content path %q", record.Path)
		}
		fileData, exists := files[record.Path]
		if !exists || int64(len(fileData)) != record.Size {
			return Manifest{}, nil, fmt.Errorf("backup content is missing or truncated: %s", record.Path)
		}
		digest := sha256.Sum256(fileData)
		if !hmac.Equal([]byte(hex.EncodeToString(digest[:])), []byte(record.SHA256)) {
			return Manifest{}, nil, fmt.Errorf("backup checksum mismatch for %s", record.Path)
		}
		if record.Path == "server.db" || record.Path == "users.db" {
			if err := verifySQLiteBytes(fileData); err != nil {
				return Manifest{}, nil, fmt.Errorf("database integrity check failed for %s: %w", record.Path, err)
			}
		}
		if !safeArchivePath(record.Path) || record.Path == manifestName {
			return Manifest{}, nil, fmt.Errorf("backup manifest contains unsafe path %q", record.Path)
		}
		seen[record.Path] = struct{}{}
	}
	if len(seen) != len(files) {
		return Manifest{}, nil, errors.New("backup contains files that are not listed in its manifest")
	}
	return manifest, files, nil
}

func verifySQLiteBytes(data []byte) (returnErr error) {
	workspace, err := newPrivateWorkspace()
	if err != nil {
		return err
	}
	defer func() {
		if cleanupErr := paths.RemoveRunTempDir(workspace); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary SQLite verification workspace: %w", cleanupErr))
		}
	}()
	filename := filepath.Join(workspace, "database.db")
	if err := writePrivateFile(filename, data); err != nil {
		return err
	}
	db, err := sql.Open("sqlite", filename)
	if err != nil {
		return err
	}
	defer func() { _ = db.Close() }()
	var result string
	if err := db.QueryRow("PRAGMA quick_check").Scan(&result); err != nil {
		return err
	}
	if result != "ok" {
		return fmt.Errorf("SQLite quick_check returned %q", result)
	}
	return nil
}

func safeArchivePath(name string) bool {
	if name == "" || strings.Contains(name, "\\") || strings.HasPrefix(name, "/") {
		return false
	}
	clean := filepath.ToSlash(filepath.Clean(filepath.FromSlash(name)))
	return clean == name && clean != "." && !strings.HasPrefix(clean, "../")
}

func restoreDestination(name string, opts Options) (string, os.FileMode, error) {
	switch {
	case name == "server.yml":
		return filepath.Join(opts.ConfigDir, name), 0o600, nil
	case name == "server.db", name == "users.db":
		return filepath.Join(opts.DatabaseDir, name), 0o600, nil
	case name == "secrets.yml":
		return filepath.Join(opts.ConfigDir, name), 0o600, nil
	case strings.HasPrefix(name, "security/"):
		if opts.SecurityKeyManager == nil || !validSecurityBackupPath(name) {
			return "", 0, fmt.Errorf("backup contains unrecognized path %q", name)
		}
		return filepath.Join(opts.ConfigDir, filepath.FromSlash(name)), 0o600, nil
	case strings.HasPrefix(name, "ssl-external/"):
		return filepath.Join(opts.ConfigDir, "ssl", filepath.Base(name)), 0o600, nil
	case strings.HasPrefix(name, "connection-tls/"):
		return filepath.Join(opts.ConfigDir, "ssl", "connection", filepath.Base(name)), 0o600, nil
	case strings.HasPrefix(name, "assets/"):
		if opts.DataDir == "" {
			return "", 0, errors.New("backup contains branding assets but data directory is not configured")
		}
		return filepath.Join(opts.DataDir, filepath.FromSlash(name)), 0o600, nil
	case strings.HasPrefix(name, "server.d/"), strings.HasPrefix(name, "yaml.d/"), strings.HasPrefix(name, "template/"), strings.HasPrefix(name, "ssl/"):
		return filepath.Join(opts.ConfigDir, filepath.FromSlash(name)), 0o600, nil
	case strings.HasPrefix(name, "data/"):
		if opts.DataDir == "" {
			return "", 0, errors.New("backup contains data files but data directory is not configured")
		}
		return filepath.Join(opts.DataDir, filepath.FromSlash(strings.TrimPrefix(name, "data/"))), 0o600, nil
	default:
		return "", 0, fmt.Errorf("backup contains unrecognized path %q", name)
	}
}

func isSecretPath(name string) bool {
	return name == "secrets.yml" || name == "app_secrets.json" || strings.HasPrefix(name, "security/") || strings.HasSuffix(name, ".key") || strings.HasSuffix(name, "_key.pem")
}

func validSecurityBackupPath(name string) bool {
	switch name {
	case "security/pgp.pub.asc", "security/pgp.priv.asc.enc", "security/keypair.json", "security/keyservers.state":
		return true
	default:
		return false
	}
}

type backupFileInfo struct {
	name string
	mode os.FileMode
	size int64
}

func (info backupFileInfo) Name() string       { return info.name }
func (info backupFileInfo) Size() int64        { return info.size }
func (info backupFileInfo) Mode() os.FileMode  { return info.mode }
func (info backupFileInfo) ModTime() time.Time { return time.Time{} }
func (info backupFileInfo) IsDir() bool        { return false }
func (info backupFileInfo) Sys() any           { return nil }

func writePrivateFile(filename string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		return err
	}
	return file.Close()
}

func writeNewPrivateFile(filename string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return err
	}
	file, err := os.OpenFile(filename, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		_ = file.Close()
		_ = os.Remove(filename)
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		_ = os.Remove(filename)
		return err
	}
	if err := file.Close(); err != nil {
		_ = os.Remove(filename)
		return err
	}
	return nil
}

func installFile(filename string, data []byte, mode os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(filename), 0o700); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(filename), ".tachyonci-restore-")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(mode.Perm()); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, filename)
}
