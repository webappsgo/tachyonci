package artifact

import (
	"bytes"
	"context"
	"errors"
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"testing"
	"time"
)

func TestLocalStorageLifecycle(t *testing.T) {
	ctx := context.Background()
	storage := NewLocalStorage(t.TempDir())
	if exists, err := storage.Exists(ctx, "nested/artifact.bin"); err != nil || exists {
		t.Fatalf("Exists() for missing object = (%v, %v), want (false, nil)", exists, err)
	}
	want := []byte("artifact contents")
	if err := storage.Store(ctx, "nested/artifact.bin", want); err != nil {
		t.Fatalf("Store() error = %v", err)
	}
	if info, err := os.Stat(filepath.Join(storage.basePath, "nested")); err != nil || info.Mode().Perm() != 0o700 {
		t.Fatalf("artifact directory permissions = %v, %v; want 0700", info, err)
	}
	if info, err := os.Stat(filepath.Join(storage.basePath, "nested", "artifact.bin")); err != nil || info.Mode().Perm() != 0o600 {
		t.Fatalf("artifact file permissions = %v, %v; want 0600", info, err)
	}
	got, err := storage.Retrieve(ctx, "nested/artifact.bin")
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("Retrieve() = (%q, %v), want (%q, nil)", got, err, want)
	}
	if exists, err := storage.Exists(ctx, "nested/artifact.bin"); err != nil || !exists {
		t.Fatalf("Exists() for stored object = (%v, %v), want (true, nil)", exists, err)
	}
	url, err := storage.GetURL(ctx, "nested/artifact.bin", 30)
	if err != nil || url != filepath.Join(storage.basePath, "nested", "artifact.bin") {
		t.Fatalf("GetURL() = (%q, %v)", url, err)
	}
	if err := storage.Delete(ctx, "nested/artifact.bin"); err != nil {
		t.Fatalf("Delete() error = %v", err)
	}
	if err := storage.Delete(ctx, "nested/already-absent"); err != nil {
		t.Fatalf("Delete() for missing object error = %v", err)
	}
	if _, err := storage.Retrieve(ctx, "nested/artifact.bin"); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("Retrieve() after Delete() error = %v, want not-exist", err)
	}
}

func TestUnsafeStorageIPRejectsCGNATAndMetadataAddresses(t *testing.T) {
	for _, value := range []string{
		"100.64.0.1",
		"100.100.100.200",
		"168.63.129.16",
		"169.254.169.254",
		"fd00:ec2::254",
		"8.8.8.8",
		"2606:4700:4700::1111",
	} {
		ip := netip.MustParseAddr(value)
		got := unsafeStorageIP(ip)
		want := value != "8.8.8.8" && value != "2606:4700:4700::1111"
		if got != want {
			t.Errorf("unsafeStorageIP(%s) = %v, want %v", value, got, want)
		}
	}
}

func TestLocalStorageRejectsUnsafeArtifactPaths(t *testing.T) {
	storage := NewLocalStorage(t.TempDir())
	for _, path := range []string{"../outside", "nested/../outside", "/absolute", `C:/outside`, "nested\\outside", "nested/\x00file", ""} {
		if err := storage.Store(context.Background(), path, []byte("secret")); !errors.Is(err, ErrInvalidArtifactName) {
			t.Errorf("Store(%q) error = %v, want ErrInvalidArtifactName", path, err)
		}
	}
	if runtime.GOOS == "windows" {
		return
	}
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("outside"), 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(storage.basePath, "linked")
	if err := os.Symlink(filepath.Dir(outside), link); err != nil {
		t.Fatal(err)
	}
	if err := storage.Store(context.Background(), "linked/outside", []byte("overwritten")); !errors.Is(err, ErrPathEscapesBase) {
		t.Fatalf("Store through a symlink = %v, want ErrPathEscapesBase", err)
	}
	got, err := os.ReadFile(outside)
	if err != nil || string(got) != "outside" {
		t.Fatalf("outside file after symlink attempt = %q, %v; want unchanged", got, err)
	}
}

func TestCompressionAndHash(t *testing.T) {
	input := []byte("repeatable artifact payload")
	compressed, err := CompressData(input)
	if err != nil {
		t.Fatalf("CompressData() error = %v", err)
	}
	got, err := DecompressData(compressed)
	if err != nil || !bytes.Equal(got, input) {
		t.Fatalf("DecompressData() = (%q, %v), want original payload", got, err)
	}
	if _, err := DecompressData([]byte("not gzip")); err == nil {
		t.Fatal("DecompressData() accepted invalid gzip data")
	}
	if got, want := CalculateHash(input), "80571034f3d898d99ea3f5c8ef4642a9b79efa4f0362771e87498bdf86b422b7"; got != want {
		t.Fatalf("CalculateHash() = %q, want %q", got, want)
	}
}

func TestCloudStorageRejectsInvalidPathsBeforeConnecting(t *testing.T) {
	ctx := context.Background()
	backends := []struct {
		name    string
		storage Storage
	}{
		{name: "s3", storage: NewS3Storage("", "", "", "")},
		{name: "gcs", storage: NewGCSStorage("", "")},
		{name: "azure", storage: NewAzureStorage("", "", "")},
	}
	for _, backend := range backends {
		t.Run(backend.name, func(t *testing.T) {
			if err := backend.storage.Store(ctx, "../outside", []byte("secret")); !errors.Is(err, ErrInvalidArtifactName) {
				t.Errorf("Store() error = %v, want ErrInvalidArtifactName", err)
			}
			if _, err := backend.storage.Retrieve(ctx, "../outside"); !errors.Is(err, ErrInvalidArtifactName) {
				t.Errorf("Retrieve() error = %v, want ErrInvalidArtifactName", err)
			}
			if err := backend.storage.Delete(ctx, "../outside"); !errors.Is(err, ErrInvalidArtifactName) {
				t.Errorf("Delete() error = %v, want ErrInvalidArtifactName", err)
			}
			if _, err := backend.storage.Exists(ctx, "../outside"); !errors.Is(err, ErrInvalidArtifactName) {
				t.Errorf("Exists() error = %v, want ErrInvalidArtifactName", err)
			}
			if _, err := backend.storage.GetURL(ctx, "../outside", 15); !errors.Is(err, ErrInvalidArtifactName) {
				t.Errorf("GetURL() error = %v, want ErrInvalidArtifactName", err)
			}
		})
	}
}

func TestCloudStorageRequiresConfiguration(t *testing.T) {
	ctx := context.Background()
	backends := []struct {
		name    string
		storage Storage
	}{
		{name: "s3", storage: NewS3Storage("", "", "", "")},
		{name: "gcs", storage: NewGCSStorage("", "")},
		{name: "azure", storage: NewAzureStorage("", "", "")},
	}
	for _, backend := range backends {
		t.Run(backend.name, func(t *testing.T) {
			if err := backend.storage.Store(ctx, "valid/object", nil); err == nil {
				t.Fatal("Store() succeeded without provider configuration")
			}
			if _, err := backend.storage.GetURL(ctx, "valid/object", 15); err == nil {
				t.Fatal("GetURL() succeeded without provider configuration")
			}
		})
	}
}

func TestCloudStorageURLExpiryBounds(t *testing.T) {
	for _, minutes := range []int{0, -1, 7*24*60 + 1} {
		if _, err := urlExpiry(minutes); err == nil {
			t.Errorf("urlExpiry(%d) succeeded outside supported bounds", minutes)
		}
	}
	if got, err := urlExpiry(60); err != nil || got != time.Hour {
		t.Errorf("urlExpiry(60) = (%s, %v), want (1h, nil)", got, err)
	}
}

func TestGCSRejectsCredentialTypesOtherThanServiceAccounts(t *testing.T) {
	storage := NewGCSStorage("artifacts", `{"type":"external_account"}`)
	if _, err := storage.client(context.Background()); err == nil {
		t.Fatal("GCS client accepted an unsupported credential type")
	}
}
