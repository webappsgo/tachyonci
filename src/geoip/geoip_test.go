package geoip

import (
	"context"
	"errors"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

func TestNewMarksMissingDatabasesUnavailableWithoutFailing(t *testing.T) {
	service, err := New(Options{Directory: t.TempDir()})
	if err != nil {
		t.Fatalf("New() error = %v", err)
	}
	defer func() { _ = service.Close() }()
	for _, database := range []Database{ASN, Country, CityIPv4, CityIPv6} {
		status := service.Status(database)
		if status.Available || !status.Stale || status.Error == "" {
			t.Errorf("status for %s = %+v; want unavailable and stale", database, status)
		}
	}
}

func TestLookupSkipsPrivateAddressesAndReportsUnavailable(t *testing.T) {
	service, err := New(Options{Directory: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = service.Close() }()
	for _, value := range []string{"192.168.1.1", "127.0.0.1", "::1", "fe80::1%eth0"} {
		address := netip.MustParseAddr(value)
		if _, err := service.Lookup(context.Background(), address); !errors.Is(err, ErrPrivateIP) {
			t.Errorf("Lookup(%s) error = %v; want ErrPrivateIP", value, err)
		}
	}
	address := netip.MustParseAddr("8.8.8.8")
	if _, err := service.Lookup(context.Background(), address); !errors.Is(err, ErrUnavailable) {
		t.Fatalf("Lookup() without databases error = %v; want ErrUnavailable", err)
	}
}

func TestInvalidDownloadPreservesInstalledFile(t *testing.T) {
	directory := t.TempDir()
	filename := filepath.Join(directory, databaseSpecs[ASN].file)
	if err := os.WriteFile(filename, []byte("old database bytes"), 0o600); err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		if request.Method != http.MethodGet || !strings.HasSuffix(request.URL.Path, "/iptoasn-asn.mmdb") {
			t.Errorf("unexpected download request: %s %s", request.Method, request.URL)
		}
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader("not an MMDB")), Header: make(http.Header)}, nil
	})}
	now := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	service, err := New(Options{Directory: directory, Client: client, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = service.Close() }()
	if err := service.Update(context.Background(), ASN); err == nil {
		t.Fatal("Update() accepted a non-MMDB response")
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != "old database bytes" {
		t.Fatalf("installed database changed after rejected update: %q", data)
	}
	if service.Status(ASN).Available {
		t.Fatal("invalid prior database was reported as available")
	}
}

func TestApplyRecordDecodesSourceLayouts(t *testing.T) {
	result := Record{}
	applyRecord(&result, Country, map[string]any{"country": map[string]any{"iso_code": "us"}})
	applyRecord(&result, ASN, map[string]any{"autonomous_system_number": uint64(15169), "autonomous_system_organization": "Google LLC"})
	applyRecord(&result, CityIPv4, map[string]any{"city": "Mountain View", "state1": "California", "state2": "Santa Clara", "postcode": "94043", "latitude": 37.4, "longitude": -122.1, "timezone": "America/Los_Angeles"})
	if result.CountryCode != "US" || result.ASN != 15169 || result.ASOrganization != "Google LLC" || result.City != "Mountain View" || result.State1 != "California" || result.State2 != "Santa Clara" || result.Postcode != "94043" || result.Latitude != 37.4 || result.Longitude != -122.1 || result.Timezone != "America/Los_Angeles" {
		t.Fatalf("decoded record = %+v", result)
	}
	legacy := Record{}
	applyRecord(&legacy, Country, map[string]any{"country_code": "ca"})
	if legacy.CountryCode != "CA" {
		t.Fatalf("legacy country code = %q", legacy.CountryCode)
	}
}

func TestStatusSnapshotsUpdateFailuresAndTimestamp(t *testing.T) {
	directory := t.TempDir()
	now := time.Date(2026, time.November, 27, 12, 0, 0, 0, time.UTC)
	client := &http.Client{Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusServiceUnavailable, Body: io.NopCloser(strings.NewReader("unavailable")), Header: make(http.Header)}, nil
	})}
	service, err := New(Options{Directory: directory, Client: client, Now: func() time.Time { return now }})
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = service.Close() }()

	statuses := service.Statuses()
	if len(statuses) != len(databaseSpecs) {
		t.Fatalf("Statuses() returned %d entries, want %d", len(statuses), len(databaseSpecs))
	}
	if status := service.Status(Database("unknown")); status.Error != ErrUnknownDB.Error() {
		t.Fatalf("unknown database status = %+v", status)
	}
	if err := service.UpdateAll(context.Background()); err == nil {
		t.Fatal("UpdateAll() succeeded while all sources returned HTTP 503")
	}
	for database, status := range service.Statuses() {
		if status.Error == "" {
			t.Errorf("failed update status for %s = %+v", database, status)
		}
	}

	updatedAt := now.Add(-time.Hour)
	if err := service.writeUpdatedAt(updatedAt); err != nil {
		t.Fatalf("writeUpdatedAt() error = %v", err)
	}
	if !service.updatedAt.Equal(updatedAt) {
		t.Fatalf("updatedAt = %s, want %s", service.updatedAt, updatedAt)
	}
	data, err := os.ReadFile(filepath.Join(directory, ".last_updated"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != updatedAt.Format(time.RFC3339) {
		t.Fatalf("saved update timestamp = %q", data)
	}

	country, err := service.LookupCountry(context.Background(), netip.MustParseAddr("8.8.8.8"))
	if country != "" || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("LookupCountry() = %q, %v; want unavailable", country, err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := service.LookupCountry(canceled, netip.MustParseAddr("8.8.8.8")); !errors.Is(err, context.Canceled) {
		t.Fatalf("LookupCountry() canceled error = %v", err)
	}
}

func TestValidateMetadataRejectsInvalidDatabaseMetadata(t *testing.T) {
	valid := maxminddb.Metadata{
		DatabaseType: "GeoIP2-ASN",
		IPVersion:    4,
		NodeCount:    1,
		RecordSize:   24,
		BuildEpoch:   uint(time.Now().Unix()),
	}
	if err := validateMetadata(databaseSpecs[ASN], valid); err != nil {
		t.Fatalf("valid metadata rejected: %v", err)
	}
	cases := []struct {
		name string
		edit func(*maxminddb.Metadata)
	}{
		{"wrong database type", func(metadata *maxminddb.Metadata) { metadata.DatabaseType = "GeoIP2-City" }},
		{"invalid IP version", func(metadata *maxminddb.Metadata) { metadata.IPVersion = 5 }},
		{"empty node tree", func(metadata *maxminddb.Metadata) { metadata.NodeCount = 0 }},
		{"invalid record size", func(metadata *maxminddb.Metadata) { metadata.RecordSize = 16 }},
		{"old build epoch", func(metadata *maxminddb.Metadata) { metadata.BuildEpoch = 1 }},
		{"future build epoch", func(metadata *maxminddb.Metadata) { metadata.BuildEpoch = uint(time.Now().Add(48 * time.Hour).Unix()) }},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			metadata := valid
			test.edit(&metadata)
			if err := validateMetadata(databaseSpecs[ASN], metadata); err == nil {
				t.Fatal("validateMetadata() accepted invalid metadata")
			}
		})
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (roundTrip roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) {
	return roundTrip(request)
}
