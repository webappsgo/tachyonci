package executor

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	projectconfig "github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/security"
)

const (
	trivyDBRepository       = "ghcr.io/aquasecurity/trivy-db:2"
	trivyJavaDBRepository   = "ghcr.io/aquasecurity/trivy-java-db:1"
	trivyDatabaseDirectory  = "db"
	trivyJavaDirectory      = "java-db"
	trivyDBLayerMediaType   = "application/vnd.aquasec.trivy.db.layer.v1.tar+gzip"
	trivyJavaLayerMediaType = "application/vnd.aquasec.trivy.javadb.layer.v1.tar+gzip"
	trivyLayerLimit         = 1 << 30
	trivyExpandedLimit      = 8 << 30
)

type trivyDBMetadata struct {
	Version    int       `json:"Version"`
	UpdatedAt  time.Time `json:"UpdatedAt"`
	NextUpdate time.Time `json:"NextUpdate"`
}

// ScannerDatabaseRefreshHandler refreshes the local Trivy databases for the
// cve_update scheduler task and atomically stages them for isolated builds.
func ScannerDatabaseRefreshHandler(builds projectconfig.BuildExecutionConfig, dataDir string) func(context.Context) error {
	return func(ctx context.Context) error {
		return refreshScannerDatabase(ctx, builds, trivyDBRepository, dataDir)
	}
}

// CVEUpdateHandler refreshes NVD and the mandatory build scanner databases.
// Both data sources share the cve_update scheduler deadline and retry policy.
func CVEUpdateHandler(server projectconfig.ServerSettings, dataDir string) func(context.Context) error {
	return func(ctx context.Context) error {
		var updateErrors []error
		if err := security.UpdateNVDDatabase(ctx, server.Data.CVE.Source, server.Data.CVE.APIKey, dataDir); err != nil {
			updateErrors = append(updateErrors, fmt.Errorf("refresh NVD CVE data: %w", err))
		}
		if err := refreshScannerDatabase(ctx, server.Builds, server.Data.Trivy.Source, dataDir); err != nil {
			updateErrors = append(updateErrors, fmt.Errorf("refresh Trivy scanner databases: %w", err))
		}
		return errors.Join(updateErrors...)
	}
}

type DatasetHealth struct {
	Key    string `json:"key"`
	Status string `json:"status"`
}

// CVEDatasetHealth reports the noncritical freshness of the locally cached
// NVD and optional Trivy datasets for the server health response.
func CVEDatasetHealth(dataDir string, trivyEnabled bool) []DatasetHealth {
	checks := []DatasetHealth{{Key: "cve_nvd", Status: nvdDatasetStatus(filepath.Join(dataDir, "security", "cve"))}}
	if trivyEnabled {
		checks = append(checks, DatasetHealth{Key: "trivy_db", Status: trivyDatasetStatus(filepath.Join(dataDir, "security", "trivy"))})
	}
	return checks
}

func nvdDatasetStatus(directory string) string {
	path := filepath.Join(directory, "nvd.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return "error"
		}
		return "error"
	}
	var records []json.RawMessage
	if json.Unmarshal(data, &records) != nil || len(records) == 0 {
		return "error"
	}
	for _, raw := range records {
		var id struct {
			ID string `json:"id"`
		}
		if json.Unmarshal(raw, &id) != nil || id.ID == "" {
			return "error"
		}
	}
	updated, err := readDatasetMarker(filepath.Join(directory, ".last_updated"))
	if err != nil || time.Since(updated) > 72*time.Hour || time.Until(updated) > 5*time.Minute {
		return "degraded"
	}
	return "ok"
}

func trivyDatasetStatus(directory string) string {
	if err := validateScannerDatabase(directory); err != nil {
		return "error"
	}
	updated, markerErr := readDatasetMarker(filepath.Join(directory, ".last_updated"))
	if markerErr != nil || time.Since(updated) > 72*time.Hour || updated.After(time.Now().Add(5*time.Minute)) {
		return "degraded"
	}
	for _, part := range []string{trivyDatabaseDirectory, trivyJavaDirectory} {
		metadata, err := readValidTrivyMetadata(filepath.Join(directory, part, "metadata.json"))
		if err != nil {
			return "error"
		}
		if time.Since(metadata.UpdatedAt) > 72*time.Hour || metadata.UpdatedAt.After(time.Now().Add(5*time.Minute)) || !time.Now().Before(metadata.NextUpdate) {
			return "degraded"
		}
	}
	return "ok"
}

func readDatasetMarker(path string) (time.Time, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return time.Time{}, err
	}
	return time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
}

func ensureTrivyFreshnessMarker(directory string) error {
	marker := filepath.Join(directory, ".last_updated")
	if _, err := os.Stat(marker); err == nil {
		return nil
	}
	updated := time.Time{}
	for _, part := range []string{trivyDatabaseDirectory, trivyJavaDirectory} {
		metadata, err := readValidTrivyMetadata(filepath.Join(directory, part, "metadata.json"))
		if err != nil {
			return err
		}
		if updated.IsZero() || metadata.UpdatedAt.Before(updated) {
			updated = metadata.UpdatedAt
		}
	}
	return writeDatasetMarker(marker, updated)
}

func writeDatasetMarker(path string, updated time.Time) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".last-updated-")
	if err != nil {
		return fmt.Errorf("create dataset freshness marker: %w", err)
	}
	temporary := file.Name()
	defer func() { _ = os.Remove(temporary) }()
	if err := file.Chmod(0o600); err != nil {
		_ = file.Close()
		return err
	}
	if _, err := file.WriteString(updated.UTC().Format(time.RFC3339) + "\n"); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Sync(); err != nil {
		_ = file.Close()
		return err
	}
	if err := file.Close(); err != nil {
		return err
	}
	if err := os.Rename(temporary, path); err != nil {
		return fmt.Errorf("replace dataset freshness marker: %w", err)
	}
	return nil
}

func refreshScannerDatabase(ctx context.Context, builds projectconfig.BuildExecutionConfig, source, dataDir string) (resultErr error) {
	if source != trivyDBRepository {
		return fmt.Errorf("unsupported configured Trivy database source")
	}
	securityDir := filepath.Join(dataDir, "security", "trivy")
	securityParent := filepath.Dir(securityDir)
	buildsDir := filepath.Join(dataDir, "builds")
	if err := os.MkdirAll(securityParent, 0o700); err != nil {
		return fmt.Errorf("create Trivy data directory: %w", err)
	}
	if err := os.MkdirAll(securityDir, 0o700); err != nil {
		return fmt.Errorf("create Trivy database directory: %w", err)
	}
	if err := os.MkdirAll(buildsDir, 0o700); err != nil {
		return fmt.Errorf("create build scanner database directory: %w", err)
	}
	finalDir := filepath.Join(buildsDir, "db")
	if scannerDBFresh(securityDir) {
		staged, err := stageTrivyDatabases(securityDir, buildsDir)
		if err != nil {
			return err
		}
		defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(staged)) }()
		if err := replaceScannerDatabase(staged, finalDir); err != nil {
			return err
		}
		return ensureTrivyFreshnessMarker(securityDir)
	}
	temporaryDir, err := os.MkdirTemp(securityParent, ".trivy-refresh-")
	if err != nil {
		return fmt.Errorf("create temporary Trivy data directory: %w", err)
	}
	defer func() {
		if cleanupErr := os.RemoveAll(temporaryDir); cleanupErr != nil {
			resultErr = errors.Join(resultErr, fmt.Errorf("remove temporary Trivy database: %w", cleanupErr))
		}
	}()
	if err := os.MkdirAll(filepath.Join(temporaryDir, trivyDatabaseDirectory), 0o700); err != nil {
		return fmt.Errorf("create temporary Trivy database path: %w", err)
	}
	if err := os.MkdirAll(filepath.Join(temporaryDir, trivyJavaDirectory), 0o700); err != nil {
		return fmt.Errorf("create temporary Trivy Java database path: %w", err)
	}
	if err := pullTrivyDatabase(ctx, source, trivyDBLayerMediaType, filepath.Join(temporaryDir, trivyDatabaseDirectory)); err != nil {
		return err
	}
	if err := pullTrivyDatabase(ctx, trivyJavaDBRepository, trivyJavaLayerMediaType, filepath.Join(temporaryDir, trivyJavaDirectory)); err != nil {
		return err
	}
	if err := validateScannerDatabase(temporaryDir); err != nil {
		return err
	}
	if err := replaceScannerDatabase(temporaryDir, securityDir); err != nil {
		return err
	}
	if err := writeDatasetMarker(filepath.Join(securityDir, ".last_updated"), time.Now().UTC()); err != nil {
		return err
	}
	staged, err := stageTrivyDatabases(securityDir, buildsDir)
	if err != nil {
		return err
	}
	defer func() { resultErr = errors.Join(resultErr, os.RemoveAll(staged)) }()
	if err := makeScannerDatabaseReadable(staged); err != nil {
		return err
	}
	return replaceScannerDatabase(staged, finalDir)
}

func stageTrivyDatabases(source, parent string) (string, error) {
	staged, err := os.MkdirTemp(parent, ".build-db-stage-")
	if err != nil {
		return "", fmt.Errorf("create staged build scanner database: %w", err)
	}
	for _, directory := range []string{trivyDatabaseDirectory, trivyJavaDirectory} {
		if err := copyDirectory(filepath.Join(source, directory), filepath.Join(staged, directory)); err != nil {
			_ = os.RemoveAll(staged)
			return "", fmt.Errorf("stage Trivy %s database for builds: %w", directory, err)
		}
	}
	if err := validateScannerDatabase(staged); err != nil {
		_ = os.RemoveAll(staged)
		return "", err
	}
	if err := makeScannerDatabaseReadable(staged); err != nil {
		_ = os.RemoveAll(staged)
		return "", err
	}
	return staged, nil
}

func copyDirectory(source, destination string) error {
	if err := os.MkdirAll(destination, 0o700); err != nil {
		return err
	}
	entries, err := os.ReadDir(source)
	if err != nil {
		return err
	}
	for _, entry := range entries {
		if !entry.Type().IsRegular() {
			return fmt.Errorf("unexpected non-regular Trivy database entry")
		}
		data, err := os.ReadFile(filepath.Join(source, entry.Name()))
		if err != nil {
			return err
		}
		if err := os.WriteFile(filepath.Join(destination, entry.Name()), data, 0o600); err != nil {
			return err
		}
	}
	return nil
}

type ociManifest struct {
	SchemaVersion int `json:"schemaVersion"`
	Layers        []struct {
		MediaType string `json:"mediaType"`
		Digest    string `json:"digest"`
		Size      int64  `json:"size"`
	} `json:"layers"`
}

type ociBearerChallenge struct {
	Realm   string
	Service string
	Scope   string
}

func pullTrivyDatabase(ctx context.Context, repository, expectedMediaType, destination string) error {
	if repository != trivyDBRepository && repository != trivyJavaDBRepository {
		return fmt.Errorf("unsupported Trivy database source")
	}
	client := &http.Client{Timeout: 5 * time.Minute, CheckRedirect: func(request *http.Request, via []*http.Request) error {
		if len(via) >= 5 || request.URL.Scheme != "https" || request.URL.User != nil || request.URL.Port() != "" && request.URL.Port() != "443" || !publicOCIHost(request.Context(), request.URL.Hostname()) {
			return fmt.Errorf("OCI registry redirect was rejected")
		}
		return nil
	}}
	base := "https://ghcr.io/v2/aquasecurity/" + strings.TrimPrefix(repository, "ghcr.io/aquasecurity/")
	manifestURL := base[:strings.LastIndex(base, ":")] + "/manifests/" + base[strings.LastIndex(base, ":")+1:]
	manifestBody, err := ociGET(ctx, client, manifestURL, "application/vnd.oci.image.manifest.v1+json, application/vnd.docker.distribution.manifest.v2+json")
	if err != nil {
		return fmt.Errorf("fetch Trivy database manifest: %w", err)
	}
	var manifest ociManifest
	if err := json.Unmarshal(manifestBody, &manifest); err != nil || manifest.SchemaVersion != 2 || len(manifest.Layers) == 0 {
		return fmt.Errorf("trivy database manifest is invalid")
	}
	var selectedDigest string
	var selectedSize int64
	for index := range manifest.Layers {
		layer := &manifest.Layers[index]
		if layer.MediaType == expectedMediaType {
			if selectedDigest != "" {
				return fmt.Errorf("trivy database manifest contains duplicate database layers")
			}
			selectedDigest, selectedSize = layer.Digest, layer.Size
		}
	}
	if selectedSize <= 0 || selectedSize > trivyLayerLimit || !strings.HasPrefix(selectedDigest, "sha256:") || len(selectedDigest) != len("sha256:")+64 {
		return fmt.Errorf("trivy database manifest lacks the required bounded OCI layer")
	}
	if _, err := hex.DecodeString(strings.TrimPrefix(selectedDigest, "sha256:")); err != nil {
		return fmt.Errorf("trivy database layer digest is invalid")
	}
	blobURL := base[:strings.LastIndex(base, ":")] + "/blobs/" + selectedDigest
	layerFile, err := os.CreateTemp(destination, ".oci-layer-")
	if err != nil {
		return fmt.Errorf("create temporary Trivy layer file: %w", err)
	}
	layerPath := layerFile.Name()
	defer func() { _ = os.Remove(layerPath) }()
	response, err := ociResponse(ctx, client, blobURL, "application/octet-stream")
	if err != nil {
		_ = layerFile.Close()
		return fmt.Errorf("fetch Trivy database layer: %w", err)
	}
	hasher := sha256.New()
	written, copyErr := io.Copy(io.MultiWriter(layerFile, hasher), io.LimitReader(response.Body, selectedSize+1))
	closeBodyErr := response.Body.Close()
	if copyErr != nil || closeBodyErr != nil || written != selectedSize {
		_ = layerFile.Close()
		return fmt.Errorf("read Trivy database layer: %w", errors.Join(copyErr, closeBodyErr))
	}
	if "sha256:"+hex.EncodeToString(hasher.Sum(nil)) != selectedDigest {
		_ = layerFile.Close()
		return fmt.Errorf("trivy database layer digest does not match its manifest")
	}
	if _, err := layerFile.Seek(0, io.SeekStart); err != nil {
		_ = layerFile.Close()
		return err
	}
	err = extractTrivyLayer(layerFile, destination)
	closeFileErr := layerFile.Close()
	if err != nil || closeFileErr != nil {
		return errors.Join(err, closeFileErr)
	}
	return nil
}

func ociResponse(ctx context.Context, client *http.Client, target, accept string) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", accept)
	request.Header.Set("Accept-Encoding", "identity")
	response, err := client.Do(request)
	if err != nil {
		return nil, err
	}
	if response.StatusCode == http.StatusUnauthorized {
		challenge, parseErr := parseOCIChallenge(response.Header.Get("Www-Authenticate"))
		_ = response.Body.Close()
		if parseErr != nil {
			return nil, parseErr
		}
		accessToken, tokenErr := ociBearerToken(ctx, client, challenge)
		if tokenErr != nil {
			return nil, tokenErr
		}
		request, err = http.NewRequestWithContext(ctx, http.MethodGet, target, nil)
		if err != nil {
			return nil, err
		}
		request.Header.Set("Accept", accept)
		request.Header.Set("Accept-Encoding", "identity")
		request.Header.Set("Authorization", "Bearer "+accessToken)
		response, err = client.Do(request)
		if err != nil {
			return nil, err
		}
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		_ = response.Body.Close()
		return nil, fmt.Errorf("registry returned HTTP %d", response.StatusCode)
	}
	return response, nil
}

func ociGET(ctx context.Context, client *http.Client, target, accept string) ([]byte, error) {
	response, err := ociResponse(ctx, client, target, accept)
	if err != nil {
		return nil, err
	}
	defer func() { _ = response.Body.Close() }()
	limit := int64(16 << 20)
	data, err := io.ReadAll(io.LimitReader(response.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("registry response exceeds the configured limit")
	}
	return data, nil
}

func publicOCIHost(ctx context.Context, host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast()
	}
	if strings.EqualFold(host, "localhost") || strings.HasSuffix(strings.ToLower(host), ".localhost") || strings.HasSuffix(strings.ToLower(host), ".local") || strings.HasSuffix(strings.ToLower(host), ".internal") {
		return false
	}
	addresses, err := net.DefaultResolver.LookupNetIP(ctx, "ip", host)
	if err != nil || len(addresses) == 0 {
		return false
	}
	for _, address := range addresses {
		if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() || address.IsUnspecified() || address.IsMulticast() {
			return false
		}
	}
	return true
}

func parseOCIChallenge(header string) (*ociBearerChallenge, error) {
	if !strings.HasPrefix(strings.ToLower(header), "bearer ") {
		return nil, fmt.Errorf("registry requires an unsupported authentication scheme")
	}
	values := map[string]string{}
	for _, part := range strings.Split(strings.TrimSpace(header[len("Bearer "):]), ",") {
		key, value, ok := strings.Cut(strings.TrimSpace(part), "=")
		if !ok {
			continue
		}
		value = strings.Trim(value, "\"")
		values[strings.ToLower(key)] = value
	}
	challenge := &ociBearerChallenge{Realm: values["realm"], Service: values["service"], Scope: values["scope"]}
	if parsed, err := url.Parse(challenge.Realm); err != nil || parsed.Scheme != "https" || !strings.EqualFold(parsed.Host, "ghcr.io") || parsed.User != nil || challenge.Scope == "" {
		return nil, fmt.Errorf("registry bearer challenge is invalid")
	}
	return challenge, nil
}

func ociBearerToken(ctx context.Context, client *http.Client, challenge *ociBearerChallenge) (string, error) {
	target, err := url.Parse(challenge.Realm)
	if err != nil {
		return "", err
	}
	query := target.Query()
	if challenge.Service != "" {
		query.Set("service", challenge.Service)
	}
	query.Set("scope", challenge.Scope)
	target.RawQuery = query.Encode()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return "", err
	}
	response, err := client.Do(request)
	if err != nil {
		return "", err
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return "", fmt.Errorf("registry token service returned HTTP %d", response.StatusCode)
	}
	var body struct {
		Token       string `json:"token"`
		AccessToken string `json:"access_token"`
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(&body); err != nil {
		return "", err
	}
	if body.Token == "" {
		body.Token = body.AccessToken
	}
	if body.Token == "" {
		return "", fmt.Errorf("registry token response is empty")
	}
	return body.Token, nil
}

func extractTrivyLayer(compressed io.Reader, destination string) error {
	reader, err := gzip.NewReader(compressed)
	if err != nil {
		return fmt.Errorf("open Trivy database OCI layer: %w", err)
	}
	defer func() { _ = reader.Close() }()
	tarReader := tar.NewReader(reader)
	seen := map[string]bool{}
	total := int64(0)
	for {
		header, err := tarReader.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read Trivy database OCI layer: %w", err)
		}
		name := filepath.Clean(header.Name)
		if name == "." || strings.HasPrefix(name, "../") || filepath.IsAbs(name) {
			return fmt.Errorf("trivy database layer contains an unsafe path")
		}
		base := filepath.Base(name)
		if header.Typeflag == tar.TypeDir {
			continue
		}
		if header.Typeflag != tar.TypeReg || (base != "trivy.db" && base != "metadata.json") || seen[base] {
			return fmt.Errorf("trivy database layer contains an unexpected entry")
		}
		if header.Size <= 0 || total+header.Size > trivyExpandedLimit {
			return fmt.Errorf("trivy database layer expands beyond its limit")
		}
		mode := os.FileMode(0o600)
		file, err := os.OpenFile(filepath.Join(destination, base), os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
		if err != nil {
			return err
		}
		written, copyErr := io.CopyN(file, tarReader, header.Size)
		closeErr := file.Close()
		if copyErr != nil || closeErr != nil || written != header.Size {
			return fmt.Errorf("extract Trivy database layer entry: %w", errors.Join(copyErr, closeErr))
		}
		seen[base] = true
		total += written
	}
	if !seen["trivy.db"] || !seen["metadata.json"] {
		return fmt.Errorf("trivy database layer is missing required files")
	}
	return nil
}

func makeScannerDatabaseReadable(root string) error {
	if err := filepath.WalkDir(root, func(path string, entry os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		mode := os.FileMode(0o444)
		if entry.IsDir() {
			mode = 0o555
		}
		if err := os.Chmod(path, mode); err != nil {
			return err
		}
		return nil
	}); err != nil {
		return fmt.Errorf("make Trivy database read-only for build containers: %w", err)
	}
	return nil
}

func scannerDBFresh(root string) bool {
	for _, directory := range []string{trivyDatabaseDirectory, trivyJavaDirectory} {
		metadata, err := readValidTrivyMetadata(filepath.Join(root, directory, "metadata.json"))
		if err != nil {
			return false
		}
		if !time.Now().Before(metadata.NextUpdate) {
			return false
		}
	}
	return true
}

func validateScannerDatabase(root string) error {
	for _, directory := range []string{trivyDatabaseDirectory, trivyJavaDirectory} {
		metadata, err := readValidTrivyMetadata(filepath.Join(root, directory, "metadata.json"))
		if err != nil {
			return fmt.Errorf("validate Trivy %s metadata: %w", directory, err)
		}
		if metadata.Version <= 0 {
			return fmt.Errorf("validate Trivy %s metadata: invalid schema version", directory)
		}
		entries, err := os.ReadDir(filepath.Join(root, directory))
		if err != nil {
			return fmt.Errorf("inspect Trivy %s database: %w", directory, err)
		}
		foundDatabase := false
		for _, entry := range entries {
			if entry.Type().IsRegular() && entry.Name() != "metadata.json" {
				info, infoErr := entry.Info()
				if infoErr == nil && info.Size() > 0 {
					foundDatabase = true
				}
			}
		}
		if !foundDatabase {
			return fmt.Errorf("validate Trivy %s database: no non-empty database file", directory)
		}
	}
	return nil
}

func readValidTrivyMetadata(path string) (*trivyDBMetadata, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer func() { _ = file.Close() }()
	var metadata trivyDBMetadata
	if err := json.NewDecoder(io.LimitReader(file, 64<<10)).Decode(&metadata); err != nil {
		return nil, err
	}
	if metadata.UpdatedAt.IsZero() || metadata.NextUpdate.IsZero() || !metadata.NextUpdate.After(metadata.UpdatedAt) {
		return nil, fmt.Errorf("invalid database update window")
	}
	return &metadata, nil
}

func replaceScannerDatabase(staged, destination string) (resultErr error) {
	backup := destination + ".previous"
	if err := os.RemoveAll(backup); err != nil {
		return fmt.Errorf("remove old scanner database backup: %w", err)
	}
	if _, err := os.Stat(destination); err == nil {
		if err := os.Rename(destination, backup); err != nil {
			return fmt.Errorf("stage previous scanner database: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("inspect existing scanner database: %w", err)
	}
	if err := os.Rename(staged, destination); err != nil {
		if _, backupErr := os.Stat(backup); backupErr == nil {
			if restoreErr := os.Rename(backup, destination); restoreErr != nil {
				return errors.Join(fmt.Errorf("replace scanner database: %w", err), fmt.Errorf("restore previous scanner database: %w", restoreErr))
			}
		}
		return fmt.Errorf("replace scanner database: %w", err)
	}
	if err := os.RemoveAll(backup); err != nil {
		resultErr = fmt.Errorf("remove previous scanner database: %w", err)
	}
	return resultErr
}
