package artifact

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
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

	"cloud.google.com/go/storage"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/blob"
	"github.com/Azure/azure-sdk-for-go/sdk/storage/azblob/sas"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/s3"
	"github.com/aws/smithy-go"
	"google.golang.org/api/option"
)

// Storage interface for artifact storage backends
type Storage interface {
	Store(ctx context.Context, path string, data []byte) error
	Retrieve(ctx context.Context, path string) ([]byte, error)
	Delete(ctx context.Context, path string) error
	Exists(ctx context.Context, path string) (bool, error)
	GetURL(ctx context.Context, path string, expiryMinutes int) (string, error)
}

// LocalStorage implements local filesystem storage
type LocalStorage struct {
	basePath string
}

// NewLocalStorage creates a new local storage backend
func NewLocalStorage(basePath string) *LocalStorage {
	return &LocalStorage{basePath: basePath}
}

// ErrPathEscapesBase is returned when an artifact path would resolve outside
// the storage root.
var ErrPathEscapesBase = errors.New("artifact path escapes storage root")

// resolve turns a caller-supplied artifact path into an absolute path inside
// basePath. Artifact paths derive from build configuration and are therefore
// untrusted: filepath.Join alone is not a boundary because it cleans "../"
// segments into a real parent-directory traversal, so the resolved path is
// explicitly re-checked against the root.
func (ls *LocalStorage) resolve(path string) (string, error) {
	if err := validateArtifactName(path); err != nil {
		return "", err
	}
	base, err := filepath.Abs(ls.basePath)
	if err != nil {
		return "", fmt.Errorf("failed to resolve storage root: %w", err)
	}

	relative := filepath.FromSlash(path)
	full := filepath.Join(base, relative)
	if full != base && !strings.HasPrefix(full, base+string(os.PathSeparator)) {
		return "", ErrPathEscapesBase
	}
	current := base
	for _, segment := range strings.Split(relative, string(os.PathSeparator)) {
		current = filepath.Join(current, segment)
		info, statErr := os.Lstat(current)
		if os.IsNotExist(statErr) {
			break
		}
		if statErr != nil {
			return "", fmt.Errorf("inspect artifact path: %w", statErr)
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", ErrPathEscapesBase
		}
	}

	return full, nil
}

// Store stores data to local filesystem
func (ls *LocalStorage) Store(ctx context.Context, path string, data []byte) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fullPath, err := ls.resolve(path)
	if err != nil {
		return err
	}

	// Keep artifact data private to the TachyonCI service account.
	dir := filepath.Dir(fullPath)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("failed to create directory: %w", err)
	}
	base, err := filepath.Abs(ls.basePath)
	if err != nil {
		return fmt.Errorf("resolve artifact storage root: %w", err)
	}
	baseInfo, err := os.Lstat(base)
	if err != nil || !baseInfo.IsDir() || baseInfo.Mode()&os.ModeSymlink != 0 {
		return ErrPathEscapesBase
	}
	for current := dir; ; current = filepath.Dir(current) {
		if err := os.Chmod(current, 0o700); err != nil {
			return fmt.Errorf("secure artifact directory: %w", err)
		}
		if current == base {
			break
		}
		if current == filepath.Dir(current) || (current != base && !strings.HasPrefix(current, base+string(os.PathSeparator))) {
			return ErrPathEscapesBase
		}
	}
	temporary, err := os.CreateTemp(dir, ".tachyonci-artifact-*")
	if err != nil {
		return fmt.Errorf("create temporary artifact: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary artifact: %w", err)
	}
	if _, err := temporary.Write(data); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write artifact: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync artifact: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close artifact: %w", err)
	}
	if err := os.Rename(temporaryPath, fullPath); err != nil {
		return fmt.Errorf("failed to write file: %w", err)
	}

	return nil
}

// Retrieve retrieves data from local filesystem
func (ls *LocalStorage) Retrieve(ctx context.Context, path string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	fullPath, err := ls.resolve(path)
	if err != nil {
		return nil, err
	}

	data, err := os.ReadFile(fullPath)
	if err != nil {
		return nil, fmt.Errorf("failed to read file: %w", err)
	}

	return data, nil
}

// Delete deletes data from local filesystem
func (ls *LocalStorage) Delete(ctx context.Context, path string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	fullPath, err := ls.resolve(path)
	if err != nil {
		return err
	}

	if err := os.Remove(fullPath); err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("failed to delete file: %w", err)
	}

	return nil
}

// Exists checks if a file exists
func (ls *LocalStorage) Exists(ctx context.Context, path string) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	fullPath, err := ls.resolve(path)
	if err != nil {
		return false, err
	}

	_, err = os.Stat(fullPath)
	if err == nil {
		return true, nil
	}
	if os.IsNotExist(err) {
		return false, nil
	}
	return false, err
}

// GetURL returns a local file path (not a URL)
func (ls *LocalStorage) GetURL(ctx context.Context, path string, expiryMinutes int) (string, error) {
	return ls.resolve(path)
}

// CompressData compresses data using gzip
func CompressData(data []byte) ([]byte, error) {
	var buf bytes.Buffer
	gzWriter := gzip.NewWriter(&buf)

	if _, err := gzWriter.Write(data); err != nil {
		return nil, fmt.Errorf("failed to compress: %w", err)
	}

	if err := gzWriter.Close(); err != nil {
		return nil, fmt.Errorf("failed to close compressor: %w", err)
	}

	return buf.Bytes(), nil
}

// DecompressData decompresses gzip data
func DecompressData(data []byte) ([]byte, error) {
	buf := bytes.NewReader(data)
	gzReader, err := gzip.NewReader(buf)
	if err != nil {
		return nil, fmt.Errorf("failed to create decompressor: %w", err)
	}
	defer func() { _ = gzReader.Close() }()

	decompressed, err := io.ReadAll(gzReader)
	if err != nil {
		return nil, fmt.Errorf("failed to decompress: %w", err)
	}

	return decompressed, nil
}

// CalculateHash calculates SHA256 hash of data
func CalculateHash(data []byte) string {
	hash := sha256.Sum256(data)
	return hex.EncodeToString(hash[:])
}

// S3Storage implements AWS S3 object storage.
type S3Storage struct {
	bucket    string
	region    string
	accessKey string
	secretKey string
	endpoint  string
	pathStyle bool
}

// NewS3Storage creates a new S3 storage backend
func NewS3Storage(bucket, region, accessKey, secretKey string) *S3Storage {
	return NewS3StorageWithEndpoint(bucket, region, accessKey, secretKey, "", false)
}

// NewS3StorageWithEndpoint creates an S3 backend with optional compatible
// endpoint support. Custom endpoints are constrained to public HTTPS hosts.
func NewS3StorageWithEndpoint(bucket, region, accessKey, secretKey, endpoint string, pathStyle bool) *S3Storage {
	return &S3Storage{
		bucket:    bucket,
		region:    region,
		accessKey: accessKey,
		secretKey: secretKey,
		endpoint:  endpoint,
		pathStyle: pathStyle,
	}
}

func (s3s *S3Storage) client(ctx context.Context) (*s3.Client, error) {
	if s3s.bucket == "" || s3s.region == "" {
		return nil, errors.New("S3 bucket and region are required")
	}
	options := []func(*awsconfig.LoadOptions) error{}
	if s3s.accessKey != "" || s3s.secretKey != "" {
		if s3s.accessKey == "" || s3s.secretKey == "" {
			return nil, errors.New("both S3 access key and secret key are required")
		}
		options = append(options, awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(s3s.accessKey, s3s.secretKey, "")))
	}
	if s3s.endpoint != "" {
		if err := validateS3Endpoint(s3s.endpoint); err != nil {
			return nil, err
		}
		options = append(options, awsconfig.WithHTTPClient(publicEndpointHTTPClient(s3s.endpoint)))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, append(options, awsconfig.WithRegion(s3s.region))...)
	if err != nil {
		return nil, fmt.Errorf("configure S3 client: %w", err)
	}
	return s3.NewFromConfig(cfg, func(options *s3.Options) {
		if s3s.endpoint != "" {
			options.BaseEndpoint = aws.String(s3s.endpoint)
			options.UsePathStyle = s3s.pathStyle
		}
	}), nil
}

func validateS3Endpoint(value string) error {
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Scheme != "https" || parsed.Hostname() == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" {
		return errors.New("S3-compatible endpoint must be an HTTPS URL without user info, query, or fragment")
	}
	if ip, err := netip.ParseAddr(parsed.Hostname()); err == nil && unsafeStorageIP(ip) {
		return errors.New("S3-compatible endpoint must not target a local or private address")
	}
	return nil
}

func publicEndpointHTTPClient(endpoint string) *http.Client {
	parsed, _ := url.Parse(endpoint)
	allowedHost := strings.ToLower(parsed.Hostname())
	port := parsed.Port()
	if port == "" {
		port = "443"
	}
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAlive: 30 * time.Second}
	transport := &http.Transport{DialContext: func(ctx context.Context, network, address string) (net.Conn, error) {
		host, requestedPort, err := net.SplitHostPort(address)
		if err != nil || strings.ToLower(host) != allowedHost || requestedPort != port {
			return nil, errors.New("S3-compatible endpoint attempted to use an unexpected network destination")
		}
		if ip, err := netip.ParseAddr(host); err == nil {
			if unsafeStorageIP(ip) {
				return nil, errors.New("S3-compatible endpoint resolved to a local or private address")
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(ip.String(), requestedPort))
		}
		addresses, err := net.DefaultResolver.LookupIPAddr(ctx, host)
		if err != nil || len(addresses) == 0 {
			return nil, errors.New("S3-compatible endpoint could not be resolved")
		}
		for _, address := range addresses {
			ip, ok := netip.AddrFromSlice(address.IP)
			if !ok || unsafeStorageIP(ip) {
				return nil, errors.New("S3-compatible endpoint resolved to a local or private address")
			}
		}
		var lastErr error
		for _, address := range addresses {
			connection, err := dialer.DialContext(ctx, network, net.JoinHostPort(address.IP.String(), requestedPort))
			if err == nil {
				return connection, nil
			}
			lastErr = err
		}
		return nil, lastErr
	}}
	return &http.Client{Transport: transport, Timeout: 60 * time.Second}
}

func unsafeStorageIP(ip netip.Addr) bool {
	if !ip.IsValid() {
		return true
	}
	ip = ip.Unmap()
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if ip.Is4() && (netip.MustParsePrefix("100.64.0.0/10").Contains(ip) ||
		ip == netip.MustParseAddr("168.63.129.16") ||
		ip == netip.MustParseAddr("100.100.100.200")) {
		return true
	}
	return ip == netip.MustParseAddr("fd00:ec2::254")
}

func objectPath(path string) (string, error) {
	if err := validateArtifactName(path); err != nil {
		return "", err
	}
	return path, nil
}

func s3NotFound(err error) bool {
	var api smithy.APIError
	return errors.As(err, &api) && (api.ErrorCode() == "NoSuchKey" || api.ErrorCode() == "NotFound" || api.ErrorCode() == "404")
}

// Store stores data in a private S3 object.
func (store *S3Storage) Store(ctx context.Context, path string, data []byte) error {
	key, err := objectPath(path)
	if err != nil {
		return err
	}
	c, err := store.client(ctx)
	if err != nil {
		return err
	}
	_, err = c.PutObject(ctx, &s3.PutObjectInput{Bucket: aws.String(store.bucket), Key: aws.String(key), Body: bytes.NewReader(data)})
	if err != nil {
		return fmt.Errorf("store S3 artifact: %w", err)
	}
	return nil
}

// Retrieve retrieves data from S3.
func (store *S3Storage) Retrieve(ctx context.Context, path string) ([]byte, error) {
	key, err := objectPath(path)
	if err != nil {
		return nil, err
	}
	c, err := store.client(ctx)
	if err != nil {
		return nil, err
	}
	out, err := c.GetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(store.bucket), Key: aws.String(key)})
	if err != nil {
		return nil, fmt.Errorf("retrieve S3 artifact: %w", err)
	}
	defer func() { _ = out.Body.Close() }()
	data, err := io.ReadAll(out.Body)
	if err != nil {
		return nil, fmt.Errorf("read S3 artifact: %w", err)
	}
	return data, nil
}

// Delete deletes data from S3.
func (store *S3Storage) Delete(ctx context.Context, path string) error {
	key, err := objectPath(path)
	if err != nil {
		return err
	}
	c, err := store.client(ctx)
	if err != nil {
		return err
	}
	_, err = c.DeleteObject(ctx, &s3.DeleteObjectInput{Bucket: aws.String(store.bucket), Key: aws.String(key)})
	if err != nil {
		return fmt.Errorf("delete S3 artifact: %w", err)
	}
	return nil
}

// Exists checks if an object exists in S3.
func (store *S3Storage) Exists(ctx context.Context, path string) (bool, error) {
	key, err := objectPath(path)
	if err != nil {
		return false, err
	}
	c, err := store.client(ctx)
	if err != nil {
		return false, err
	}
	_, err = c.HeadObject(ctx, &s3.HeadObjectInput{Bucket: aws.String(store.bucket), Key: aws.String(key)})
	if s3NotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check S3 artifact: %w", err)
	}
	return true, nil
}

// GetURL generates a pre-signed URL for an S3 object.
func (store *S3Storage) GetURL(ctx context.Context, path string, expiryMinutes int) (string, error) {
	key, err := objectPath(path)
	if err != nil {
		return "", err
	}
	d, err := urlExpiry(expiryMinutes)
	if err != nil {
		return "", err
	}
	c, err := store.client(ctx)
	if err != nil {
		return "", err
	}
	request, err := s3.NewPresignClient(c).PresignGetObject(ctx, &s3.GetObjectInput{Bucket: aws.String(store.bucket), Key: aws.String(key)}, func(o *s3.PresignOptions) { o.Expires = d })
	if err != nil {
		return "", fmt.Errorf("sign S3 artifact URL: %w", err)
	}
	return request.URL, nil
}

func urlExpiry(minutes int) (time.Duration, error) {
	if minutes <= 0 || minutes > 7*24*60 {
		return 0, errors.New("URL expiry must be between 1 minute and 7 days")
	}
	return time.Duration(minutes) * time.Minute, nil
}

// GCSStorage implements Google Cloud Storage
type GCSStorage struct {
	bucket      string
	credentials string
}

// NewGCSStorage creates a new GCS storage backend
func NewGCSStorage(bucket, credentials string) *GCSStorage {
	return &GCSStorage{
		bucket:      bucket,
		credentials: credentials,
	}
}

// Store stores data in GCS.
func (gcs *GCSStorage) Store(ctx context.Context, path string, data []byte) error {
	name, err := objectPath(path)
	if err != nil {
		return err
	}
	c, err := gcs.client(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	w := c.Bucket(gcs.bucket).Object(name).NewWriter(ctx)
	if _, err = w.Write(data); err != nil {
		_ = w.Close()
		return fmt.Errorf("write GCS artifact: %w", err)
	}
	if err = w.Close(); err != nil {
		return fmt.Errorf("store GCS artifact: %w", err)
	}
	return nil
}

func (gcs *GCSStorage) client(ctx context.Context) (*storage.Client, error) {
	if gcs.bucket == "" {
		return nil, errors.New("GCS bucket is required")
	}
	if gcs.credentials == "" {
		return storage.NewClient(ctx)
	}
	if strings.HasPrefix(strings.TrimSpace(gcs.credentials), "{") {
		return storage.NewClient(ctx, option.WithAuthCredentialsJSON(option.ServiceAccount, []byte(gcs.credentials)))
	}
	return storage.NewClient(ctx, option.WithAuthCredentialsFile(option.ServiceAccount, gcs.credentials))
}

// Retrieve retrieves data from GCS.
func (gcs *GCSStorage) Retrieve(ctx context.Context, path string) ([]byte, error) {
	name, err := objectPath(path)
	if err != nil {
		return nil, err
	}
	c, err := gcs.client(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = c.Close() }()
	r, err := c.Bucket(gcs.bucket).Object(name).NewReader(ctx)
	if err != nil {
		return nil, fmt.Errorf("open GCS artifact: %w", err)
	}
	defer func() { _ = r.Close() }()
	data, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read GCS artifact: %w", err)
	}
	return data, nil
}

// Delete deletes data from GCS.
func (gcs *GCSStorage) Delete(ctx context.Context, path string) error {
	name, err := objectPath(path)
	if err != nil {
		return err
	}
	c, err := gcs.client(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = c.Close() }()
	err = c.Bucket(gcs.bucket).Object(name).Delete(ctx)
	if errors.Is(err, storage.ErrObjectNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("delete GCS artifact: %w", err)
	}
	return nil
}

// Exists checks if an object exists in GCS.
func (gcs *GCSStorage) Exists(ctx context.Context, path string) (bool, error) {
	name, err := objectPath(path)
	if err != nil {
		return false, err
	}
	c, err := gcs.client(ctx)
	if err != nil {
		return false, err
	}
	defer func() { _ = c.Close() }()
	_, err = c.Bucket(gcs.bucket).Object(name).Attrs(ctx)
	if errors.Is(err, storage.ErrObjectNotExist) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check GCS artifact: %w", err)
	}
	return true, nil
}

// GetURL generates a signed URL for a GCS object.
func (gcs *GCSStorage) GetURL(ctx context.Context, path string, expiryMinutes int) (string, error) {
	name, err := objectPath(path)
	if err != nil {
		return "", err
	}
	d, err := urlExpiry(expiryMinutes)
	if err != nil {
		return "", err
	}
	c, err := gcs.client(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = c.Close() }()
	result, err := c.Bucket(gcs.bucket).SignedURL(name, &storage.SignedURLOptions{Method: "GET", Expires: time.Now().Add(d), Scheme: storage.SigningSchemeV4})
	if err != nil {
		return "", fmt.Errorf("sign GCS artifact URL: %w", err)
	}
	return result, nil
}

// AzureStorage implements Azure Blob Storage
type AzureStorage struct {
	container   string
	accountName string
	accountKey  string
}

// NewAzureStorage creates a new Azure storage backend
func NewAzureStorage(container, accountName, accountKey string) *AzureStorage {
	return &AzureStorage{
		container:   container,
		accountName: accountName,
		accountKey:  accountKey,
	}
}

// Store stores data in Azure Blob Storage.
func (az *AzureStorage) Store(ctx context.Context, path string, data []byte) error {
	name, err := objectPath(path)
	if err != nil {
		return err
	}
	c, err := az.client()
	if err != nil {
		return err
	}
	_, err = c.UploadBuffer(ctx, az.container, name, data, nil)
	if err != nil {
		return fmt.Errorf("store Azure artifact: %w", err)
	}
	return nil
}

func (az *AzureStorage) client() (*azblob.Client, error) {
	if az.container == "" || az.accountName == "" || az.accountKey == "" {
		return nil, errors.New("azure container, account name, and account key are required")
	}
	cred, err := azblob.NewSharedKeyCredential(az.accountName, az.accountKey)
	if err != nil {
		return nil, fmt.Errorf("configure Azure credentials: %w", err)
	}
	return azblob.NewClientWithSharedKeyCredential("https://"+az.accountName+".blob.core.windows.net/", cred, nil)
}

// Retrieve retrieves data from Azure Blob Storage.
func (az *AzureStorage) Retrieve(ctx context.Context, path string) ([]byte, error) {
	name, err := objectPath(path)
	if err != nil {
		return nil, err
	}
	c, err := az.client()
	if err != nil {
		return nil, err
	}
	resp, err := c.DownloadStream(ctx, az.container, name, nil)
	if err != nil {
		return nil, fmt.Errorf("retrieve Azure artifact: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("read Azure artifact: %w", err)
	}
	return data, nil
}

// Delete deletes data from Azure Blob Storage.
func (az *AzureStorage) Delete(ctx context.Context, path string) error {
	name, err := objectPath(path)
	if err != nil {
		return err
	}
	c, err := az.client()
	if err != nil {
		return err
	}
	_, err = c.DeleteBlob(ctx, az.container, name, nil)
	if isAzureNotFound(err) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("delete Azure artifact: %w", err)
	}
	return nil
}

func isAzureNotFound(err error) bool {
	var responseErr *azcore.ResponseError
	return errors.As(err, &responseErr) && (responseErr.StatusCode == 404 || responseErr.ErrorCode == "BlobNotFound" || responseErr.ErrorCode == "ContainerNotFound")
}

// Exists checks if a blob exists in Azure.
func (az *AzureStorage) Exists(ctx context.Context, path string) (bool, error) {
	name, err := objectPath(path)
	if err != nil {
		return false, err
	}
	if _, err := az.client(); err != nil {
		return false, err
	}
	cred, err := azblob.NewSharedKeyCredential(az.accountName, az.accountKey)
	if err != nil {
		return false, err
	}
	blobURL := "https://" + az.accountName + ".blob.core.windows.net/" + url.PathEscape(az.container) + "/" + escapeBlobPath(name)
	b, err := blob.NewClientWithSharedKeyCredential(blobURL, cred, nil)
	if err != nil {
		return false, err
	}
	_, err = b.GetProperties(ctx, nil)
	if isAzureNotFound(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("check Azure artifact: %w", err)
	}
	return true, nil
}

func escapeBlobPath(name string) string {
	parts := strings.Split(name, "/")
	for i := range parts {
		parts[i] = url.PathEscape(parts[i])
	}
	return strings.Join(parts, "/")
}

// GetURL generates a SAS URL for an Azure blob.
func (az *AzureStorage) GetURL(ctx context.Context, path string, expiryMinutes int) (string, error) {
	name, err := objectPath(path)
	if err != nil {
		return "", err
	}
	d, err := urlExpiry(expiryMinutes)
	if err != nil {
		return "", err
	}
	if _, err := az.client(); err != nil {
		return "", err
	}
	cred, err := azblob.NewSharedKeyCredential(az.accountName, az.accountKey)
	if err != nil {
		return "", err
	}
	blobURL := "https://" + az.accountName + ".blob.core.windows.net/" + url.PathEscape(az.container) + "/" + escapeBlobPath(name)
	b, err := blob.NewClientWithSharedKeyCredential(blobURL, cred, nil)
	if err != nil {
		return "", err
	}
	result, err := b.GetSASURL(sas.BlobPermissions{Read: true}, time.Now().Add(d), nil)
	if err != nil {
		return "", fmt.Errorf("sign Azure artifact URL: %w", err)
	}
	return result, nil
}
