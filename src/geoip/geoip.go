package geoip

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/oschwald/maxminddb-golang/v2"
)

type Database string

const (
	ASN        Database = "asn"
	Country    Database = "country"
	CityIPv4   Database = "city_ipv4"
	CityIPv6   Database = "city_ipv6"
	maxDBSize           = 512 << 20
	staleAfter          = 21 * 24 * time.Hour
)

var (
	ErrUnavailable = errors.New("GeoIP database unavailable")
	ErrInvalidIP   = errors.New("invalid IP address")
	ErrPrivateIP   = errors.New("private IP address is not looked up")
	ErrUnknownDB   = errors.New("unknown GeoIP database")
)

type databaseSpec struct {
	file     string
	url      string
	dataType string
	version  int
}

var databaseSpecs = map[Database]databaseSpec{
	ASN:      {file: "iptoasn-asn.mmdb", url: "https://github.com/sapics/ip-location-db/releases/download/latest/iptoasn-asn.mmdb", dataType: "asn"},
	Country:  {file: "iptoasn-country.mmdb", url: "https://github.com/sapics/ip-location-db/releases/download/latest/iptoasn-country.mmdb", dataType: "country"},
	CityIPv4: {file: "dbip-city-ipv4.mmdb", url: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv4.mmdb", dataType: "city", version: 4},
	CityIPv6: {file: "dbip-city-ipv6.mmdb", url: "https://github.com/sapics/ip-location-db/releases/download/latest/dbip-city-ipv6.mmdb", dataType: "city", version: 6},
}

type Options struct {
	Directory string
	Client    *http.Client
	Now       func() time.Time
}

type Record struct {
	Address        netip.Addr
	CountryCode    string
	ASN            uint64
	ASOrganization string
	City           string
	State1         string
	State2         string
	Postcode       string
	Latitude       float64
	Longitude      float64
	Timezone       string
}

type DatabaseStatus struct {
	Available bool
	UpdatedAt time.Time
	Stale     bool
	Error     string
}

type DatabaseInfo struct {
	File         string    `json:"file"`
	DatabaseType string    `json:"database_type"`
	BuildEpoch   int64     `json:"build_epoch"`
	Size         int64     `json:"size"`
	Available    bool      `json:"available"`
	UpdatedAt    time.Time `json:"updated_at"`
	Stale        bool      `json:"stale"`
	Error        string    `json:"error,omitempty"`
}

type Service struct {
	directory string
	client    *http.Client
	now       func() time.Time
	mu        sync.RWMutex
	readers   map[Database]*maxminddb.Reader
	status    map[Database]DatabaseStatus
	updatedAt time.Time
}

func New(options Options) (*Service, error) {
	if strings.TrimSpace(options.Directory) == "" {
		return nil, errors.New("GeoIP database directory is required")
	}
	if err := os.MkdirAll(options.Directory, 0o700); err != nil {
		return nil, fmt.Errorf("create GeoIP database directory: %w", err)
	}
	client := options.Client
	if client == nil {
		client = &http.Client{Timeout: 3 * time.Minute}
	}
	now := options.Now
	if now == nil {
		now = time.Now
	}
	service := &Service{directory: options.Directory, client: client, now: now, readers: make(map[Database]*maxminddb.Reader), status: make(map[Database]DatabaseStatus)}
	service.updatedAt = service.readUpdatedAt()
	for database, spec := range databaseSpecs {
		reader, err := service.openDatabase(database, filepath.Join(service.directory, spec.file))
		if err != nil {
			service.status[database] = service.makeStatus(false, err)
			continue
		}
		service.readers[database] = reader
		service.status[database] = service.makeStatus(true, nil)
	}
	return service, nil
}

func (service *Service) Close() error {
	service.mu.Lock()
	defer service.mu.Unlock()
	var closeErrors []error
	for database, reader := range service.readers {
		if err := reader.Close(); err != nil {
			closeErrors = append(closeErrors, fmt.Errorf("close %s database: %w", database, err))
		}
		delete(service.readers, database)
	}
	return errors.Join(closeErrors...)
}

func (service *Service) Status(database Database) DatabaseStatus {
	service.mu.RLock()
	defer service.mu.RUnlock()
	status, ok := service.status[database]
	if !ok {
		return DatabaseStatus{Error: ErrUnknownDB.Error()}
	}
	return status
}

func (service *Service) Statuses() map[Database]DatabaseStatus {
	service.mu.RLock()
	defer service.mu.RUnlock()
	result := make(map[Database]DatabaseStatus, len(service.status))
	for database, status := range service.status {
		result[database] = status
	}
	return result
}

func (service *Service) DatabaseInfo() map[Database]DatabaseInfo {
	service.mu.RLock()
	defer service.mu.RUnlock()
	result := make(map[Database]DatabaseInfo, len(databaseSpecs))
	for database, spec := range databaseSpecs {
		status := service.status[database]
		info := DatabaseInfo{File: spec.file, DatabaseType: spec.dataType, Available: status.Available, UpdatedAt: status.UpdatedAt, Stale: status.Stale, Error: status.Error}
		if reader := service.readers[database]; reader != nil {
			info.BuildEpoch = int64(reader.Metadata.BuildEpoch)
		}
		if fileInfo, err := os.Stat(filepath.Join(service.directory, spec.file)); err == nil {
			info.Size = fileInfo.Size()
		}
		result[database] = info
	}
	return result
}

func (service *Service) UpdateAll(ctx context.Context) error {
	var updateErrors []error
	for _, database := range []Database{ASN, Country, CityIPv4, CityIPv6} {
		if err := service.Update(ctx, database); err != nil {
			updateErrors = append(updateErrors, err)
		}
	}
	if len(updateErrors) > 0 {
		return errors.Join(updateErrors...)
	}
	if err := service.writeUpdatedAt(service.now()); err != nil {
		return fmt.Errorf("write GeoIP update timestamp: %w", err)
	}
	return nil
}

func (service *Service) Update(ctx context.Context, database Database) error {
	spec, ok := databaseSpecs[database]
	if !ok {
		return ErrUnknownDB
	}
	service.mu.Lock()
	defer service.mu.Unlock()
	target := filepath.Join(service.directory, spec.file)
	file, err := os.CreateTemp(service.directory, ".geoip-*.mmdb")
	if err != nil {
		return service.recordUpdateFailure(database, fmt.Errorf("create temporary database: %w", err))
	}
	temporaryPath := file.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, spec.url, nil)
	if err != nil {
		_ = file.Close()
		return service.recordUpdateFailure(database, fmt.Errorf("create download request: %w", err))
	}
	response, err := service.client.Do(request)
	if err != nil {
		_ = file.Close()
		return service.recordUpdateFailure(database, fmt.Errorf("download %s database: %w", database, err))
	}
	if response.Request != nil && response.Request.URL.Scheme != "https" {
		_ = response.Body.Close()
		_ = file.Close()
		return service.recordUpdateFailure(database, fmt.Errorf("download %s database redirected to an insecure URL", database))
	}
	if response.StatusCode != http.StatusOK {
		_ = response.Body.Close()
		_ = file.Close()
		return service.recordUpdateFailure(database, fmt.Errorf("download %s database: HTTP %d", database, response.StatusCode))
	}
	written, copyErr := io.Copy(file, io.LimitReader(response.Body, maxDBSize+1))
	closeBodyErr := response.Body.Close()
	syncErr := file.Sync()
	closeFileErr := file.Close()
	if copyErr != nil || closeBodyErr != nil || syncErr != nil || closeFileErr != nil {
		return service.recordUpdateFailure(database, errors.Join(copyErr, closeBodyErr, syncErr, closeFileErr))
	}
	if written == 0 || written > maxDBSize {
		return service.recordUpdateFailure(database, fmt.Errorf("downloaded %s database size %d is outside the accepted range", database, written))
	}
	candidate, err := service.openDatabase(database, temporaryPath)
	if err != nil {
		return service.recordUpdateFailure(database, fmt.Errorf("validate downloaded %s database: %w", database, err))
	}
	if err := candidate.Close(); err != nil {
		return service.recordUpdateFailure(database, fmt.Errorf("close validated %s database: %w", database, err))
	}
	if err := replaceFile(temporaryPath, target); err != nil {
		return service.recordUpdateFailure(database, fmt.Errorf("install %s database: %w", database, err))
	}
	reader, err := service.openDatabase(database, target)
	if err != nil {
		return service.recordUpdateFailure(database, fmt.Errorf("open installed %s database: %w", database, err))
	}
	if previous := service.readers[database]; previous != nil {
		_ = previous.Close()
	}
	service.readers[database] = reader
	service.status[database] = service.makeStatus(true, nil)
	return nil
}

func (service *Service) Lookup(ctx context.Context, address netip.Addr) (Record, error) {
	if err := ctx.Err(); err != nil {
		return Record{}, err
	}
	address = address.WithZone("").Unmap()
	if !address.IsValid() {
		return Record{}, ErrInvalidIP
	}
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return Record{}, ErrPrivateIP
	}
	service.mu.RLock()
	defer service.mu.RUnlock()
	result := Record{Address: address}
	var lookupErrors []error
	lookups := []Database{Country, ASN, CityIPv4}
	if address.Is6() {
		lookups[2] = CityIPv6
	}
	available := false
	for _, database := range lookups {
		reader := service.readers[database]
		if reader == nil {
			continue
		}
		available = true
		var decoded map[string]any
		if err := reader.Lookup(address).Decode(&decoded); err != nil {
			lookupErrors = append(lookupErrors, fmt.Errorf("lookup %s database: %w", database, err))
			continue
		}
		applyRecord(&result, database, decoded)
	}
	if err := ctx.Err(); err != nil {
		return result, err
	}
	if !available {
		lookupErrors = append(lookupErrors, ErrUnavailable)
	}
	return result, errors.Join(lookupErrors...)
}

func (service *Service) LookupCountry(ctx context.Context, address netip.Addr) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	address = address.WithZone("").Unmap()
	if !address.IsValid() {
		return "", ErrInvalidIP
	}
	if !address.IsGlobalUnicast() || address.IsPrivate() || address.IsLoopback() || address.IsLinkLocalUnicast() {
		return "", ErrPrivateIP
	}
	service.mu.RLock()
	reader := service.readers[Country]
	if reader == nil {
		service.mu.RUnlock()
		return "", ErrUnavailable
	}
	var decoded map[string]any
	err := reader.Lookup(address).Decode(&decoded)
	service.mu.RUnlock()
	if err != nil {
		return "", fmt.Errorf("lookup country database: %w", err)
	}
	result := Record{}
	applyRecord(&result, Country, decoded)
	return result.CountryCode, nil
}

func (service *Service) openDatabase(database Database, filename string) (*maxminddb.Reader, error) {
	spec, ok := databaseSpecs[database]
	if !ok {
		return nil, ErrUnknownDB
	}
	reader, err := maxminddb.Open(filename)
	if err != nil {
		return nil, err
	}
	if err := validateMetadata(spec, reader.Metadata); err != nil {
		_ = reader.Close()
		return nil, err
	}
	if err := reader.Verify(); err != nil {
		_ = reader.Close()
		return nil, fmt.Errorf("verify MMDB contents: %w", err)
	}
	if err := validateSampleLookup(reader); err != nil {
		_ = reader.Close()
		return nil, err
	}
	return reader, nil
}

func validateMetadata(spec databaseSpec, metadata maxminddb.Metadata) error {
	if !strings.Contains(strings.ToLower(metadata.DatabaseType), spec.dataType) {
		return fmt.Errorf("unexpected MMDB database_type %q", metadata.DatabaseType)
	}
	if metadata.IPVersion != 4 && metadata.IPVersion != 6 {
		return fmt.Errorf("invalid MMDB IP version %d", metadata.IPVersion)
	}
	if spec.version != 0 && int(metadata.IPVersion) != spec.version {
		return fmt.Errorf("MMDB IP version %d does not match expected version %d", metadata.IPVersion, spec.version)
	}
	if metadata.NodeCount == 0 || metadata.NodeCount > 1<<32 {
		return fmt.Errorf("invalid MMDB node count %d", metadata.NodeCount)
	}
	if metadata.RecordSize != 24 && metadata.RecordSize != 28 && metadata.RecordSize != 32 {
		return fmt.Errorf("invalid MMDB record size %d", metadata.RecordSize)
	}
	if metadata.BuildEpoch < 946684800 || metadata.BuildEpoch > uint(time.Now().Add(24*time.Hour).Unix()) {
		return fmt.Errorf("invalid MMDB build epoch %d", metadata.BuildEpoch)
	}
	return nil
}

func validateSampleLookup(reader *maxminddb.Reader) error {
	address := netip.MustParseAddr("8.8.8.8")
	if reader.Metadata.IPVersion == 6 {
		address = netip.MustParseAddr("2001:4860:4860::8888")
	}
	var record map[string]any
	if err := reader.Lookup(address).Decode(&record); err != nil {
		return fmt.Errorf("sample IP lookup failed: %w", err)
	}
	if len(record) == 0 {
		return errors.New("sample IP lookup returned no record")
	}
	return nil
}

func applyRecord(result *Record, database Database, decoded map[string]any) {
	if decoded == nil {
		return
	}
	switch database {
	case Country:
		if country, ok := decoded["country"].(map[string]any); ok {
			result.CountryCode = strings.ToUpper(stringValue(country["iso_code"]))
		}
		if result.CountryCode == "" {
			result.CountryCode = strings.ToUpper(stringValue(decoded["country_code"]))
		}
	case ASN:
		result.ASN, _ = strconv.ParseUint(stringValue(decoded["autonomous_system_number"]), 10, 64)
		result.ASOrganization = stringValue(decoded["autonomous_system_organization"])
	case CityIPv4, CityIPv6:
		result.City = stringValue(decoded["city"])
		result.State1 = stringValue(decoded["state1"])
		result.State2 = stringValue(decoded["state2"])
		result.Postcode = stringValue(decoded["postcode"])
		result.Latitude, _ = numberValue(decoded["latitude"])
		result.Longitude, _ = numberValue(decoded["longitude"])
		result.Timezone = stringValue(decoded["timezone"])
	}
}

func stringValue(value any) string {
	if value == nil {
		return ""
	}
	return fmt.Sprint(value)
}

func numberValue(value any) (float64, error) {
	if number, ok := value.(float64); ok {
		return number, nil
	}
	return strconv.ParseFloat(stringValue(value), 64)
}

func (service *Service) makeStatus(available bool, err error) DatabaseStatus {
	status := DatabaseStatus{Available: available, UpdatedAt: service.updatedAt}
	status.Stale = status.UpdatedAt.IsZero() || service.now().Sub(status.UpdatedAt) > staleAfter
	if err != nil {
		status.Error = err.Error()
	}
	return status
}

func (service *Service) recordUpdateFailure(database Database, err error) error {
	service.status[database] = service.makeStatus(service.readers[database] != nil, err)
	return err
}

func (service *Service) readUpdatedAt() time.Time {
	data, err := os.ReadFile(filepath.Join(service.directory, ".last_updated"))
	if err != nil {
		return time.Time{}
	}
	updatedAt, err := time.Parse(time.RFC3339, strings.TrimSpace(string(data)))
	if err != nil {
		return time.Time{}
	}
	return updatedAt
}

func (service *Service) writeUpdatedAt(updatedAt time.Time) error {
	service.mu.Lock()
	defer service.mu.Unlock()
	file, err := os.CreateTemp(service.directory, ".updated-*")
	if err != nil {
		return err
	}
	name := file.Name()
	defer func() { _ = os.Remove(name) }()
	if _, err := io.WriteString(file, updatedAt.UTC().Format(time.RFC3339)+"\n"); err != nil {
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
	if err := replaceFile(name, filepath.Join(service.directory, ".last_updated")); err != nil {
		return err
	}
	service.updatedAt = updatedAt.UTC()
	for database, reader := range service.readers {
		service.status[database] = service.makeStatus(reader != nil, nil)
	}
	return nil
}
