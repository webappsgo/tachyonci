package security

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
)

const (
	nvdPageSize      = 2000
	nvdMaxWindow     = 120 * 24 * time.Hour
	nvdPageTimeout   = 5 * time.Minute
	nvdResponseLimit = 64 << 20
	nvdDatabaseName  = "nvd.json"
	nvdUpdatedMarker = ".last_updated"
	nvdRateWindow    = 30 * time.Second
	nvdPublicRateMax = 5
	nvdKeyedRateMax  = 50
)

type nvdPage struct {
	ResultsPerPage  int `json:"resultsPerPage"`
	StartIndex      int `json:"startIndex"`
	TotalResults    int `json:"totalResults"`
	Vulnerabilities []struct {
		CVE json.RawMessage `json:"cve"`
	} `json:"vulnerabilities"`
}

type nvdRecordID struct {
	ID string `json:"id"`
}

// UpdateNVDDatabase downloads, validates, and atomically replaces the NVD CVE
// data set. The API key is never included in an error or log message.
func UpdateNVDDatabase(ctx context.Context, source, apiKey, dataDir string) error {
	endpoint, err := url.Parse(strings.TrimSpace(source))
	if err != nil || endpoint.Scheme != "https" || endpoint.Host == "" || endpoint.User != nil || endpoint.Fragment != "" {
		return errors.New("NVD source must be an HTTPS URL without credentials or a fragment")
	}
	directory := filepath.Join(dataDir, "security", "cve")
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create NVD data directory: %w", err)
	}
	databasePath := filepath.Join(directory, nvdDatabaseName)
	markerPath := filepath.Join(directory, nvdUpdatedMarker)
	known, lastUpdated, err := loadNVDState(databasePath, markerPath)
	if err != nil {
		return err
	}
	client := &http.Client{Timeout: nvdPageTimeout}
	rateInterval := nvdRateWindow / nvdPublicRateMax
	if strings.TrimSpace(apiKey) != "" {
		rateInterval = nvdRateWindow / nvdKeyedRateMax
	}
	limiter := &nvdRateLimiter{interval: rateInterval}
	updatedAt := time.Now().UTC()
	if lastUpdated.IsZero() {
		if err := fetchNVDWindow(ctx, client, limiter, endpoint, apiKey, nil, nil, known); err != nil {
			return err
		}
	} else {
		windowStart := lastUpdated.UTC()
		for windowStart.Before(updatedAt) {
			windowEnd := windowStart.Add(nvdMaxWindow)
			if windowEnd.After(updatedAt) {
				windowEnd = updatedAt
			}
			if err := fetchNVDWindow(ctx, client, limiter, endpoint, apiKey, &windowStart, &windowEnd, known); err != nil {
				return err
			}
			windowStart = windowEnd
		}
	}
	if err := writeNVDState(databasePath, markerPath, known, updatedAt); err != nil {
		return err
	}
	return nil
}

func loadNVDState(databasePath, markerPath string) (map[string]json.RawMessage, time.Time, error) {
	known := make(map[string]json.RawMessage)
	data, err := os.ReadFile(databasePath)
	if err != nil && !os.IsNotExist(err) {
		return nil, time.Time{}, fmt.Errorf("read NVD database: %w", err)
	}
	if err == nil {
		var records []json.RawMessage
		if err := json.Unmarshal(data, &records); err != nil {
			return nil, time.Time{}, fmt.Errorf("validate existing NVD database: %w", err)
		}
		for _, record := range records {
			var id nvdRecordID
			if err := json.Unmarshal(record, &id); err != nil || id.ID == "" {
				return nil, time.Time{}, errors.New("existing NVD database contains a record without a CVE ID")
			}
			known[id.ID] = record
		}
	} else {
		// A marker without its database cannot prove that an incremental fetch
		// is complete. Treat this as the first download and rebuild the dataset.
		return known, time.Time{}, nil
	}
	marker, err := os.ReadFile(markerPath)
	if os.IsNotExist(err) {
		return known, time.Time{}, nil
	}
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("read NVD freshness marker: %w", err)
	}
	lastUpdated, err := time.Parse(time.RFC3339, strings.TrimSpace(string(marker)))
	if err != nil {
		return nil, time.Time{}, fmt.Errorf("parse NVD freshness marker: %w", err)
	}
	return known, lastUpdated.UTC(), nil
}

type nvdRateLimiter struct {
	interval time.Duration
	last     time.Time
}

func (l *nvdRateLimiter) wait(ctx context.Context) error {
	if l.last.IsZero() {
		l.last = time.Now()
		return nil
	}
	delay := l.interval - time.Since(l.last)
	if delay <= 0 {
		l.last = time.Now()
		return nil
	}
	timer := time.NewTimer(delay)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		l.last = time.Now()
		return nil
	}
}

func fetchNVDWindow(ctx context.Context, client *http.Client, limiter *nvdRateLimiter, endpoint *url.URL, apiKey string, start, end *time.Time, known map[string]json.RawMessage) error {
	for index := 0; ; {
		if err := limiter.wait(ctx); err != nil {
			return fmt.Errorf("wait for NVD rate limit: %w", err)
		}
		requestURL := *endpoint
		query := requestURL.Query()
		query.Set("resultsPerPage", strconv.Itoa(nvdPageSize))
		query.Set("startIndex", strconv.Itoa(index))
		if start != nil && end != nil {
			query.Set("lastModStartDate", start.UTC().Format("2006-01-02T15:04:05.000Z"))
			query.Set("lastModEndDate", end.UTC().Format("2006-01-02T15:04:05.000Z"))
		}
		requestURL.RawQuery = query.Encode()
		pageCtx, cancel := context.WithTimeout(ctx, nvdPageTimeout)
		request, err := http.NewRequestWithContext(pageCtx, http.MethodGet, requestURL.String(), nil)
		if err != nil {
			cancel()
			return fmt.Errorf("create NVD request: %w", err)
		}
		request.Header.Set("Accept", "application/json")
		if apiKey != "" {
			request.Header.Set("apiKey", apiKey)
		}
		response, requestErr := client.Do(request)
		if requestErr != nil {
			cancel()
			return fmt.Errorf("request NVD page at index %d: %w", index, requestErr)
		}
		body, readErr := io.ReadAll(io.LimitReader(response.Body, nvdResponseLimit+1))
		closeErr := response.Body.Close()
		cancel()
		if readErr != nil || closeErr != nil {
			return fmt.Errorf("read NVD page at index %d: %w", index, errors.Join(readErr, closeErr))
		}
		if int64(len(body)) > nvdResponseLimit {
			return fmt.Errorf("NVD page at index %d exceeds the response limit", index)
		}
		if response.StatusCode < 200 || response.StatusCode >= 300 {
			return fmt.Errorf("NVD page at index %d returned HTTP %d", index, response.StatusCode)
		}
		var page nvdPage
		if err := json.Unmarshal(body, &page); err != nil {
			return fmt.Errorf("parse NVD page at index %d: %w", index, err)
		}
		if page.StartIndex != index || page.ResultsPerPage < 0 || page.ResultsPerPage > nvdPageSize || page.TotalResults < 0 {
			return fmt.Errorf("NVD page at index %d has inconsistent pagination metadata", index)
		}
		remaining := page.TotalResults - index
		if remaining < 0 {
			return fmt.Errorf("NVD page at index %d exceeds the reported result count", index)
		}
		expected := nvdPageSize
		if remaining < expected {
			expected = remaining
		}
		if page.TotalResults > 0 && page.ResultsPerPage == 0 {
			return fmt.Errorf("NVD page at index %d has an invalid page size", index)
		}
		if len(page.Vulnerabilities) != expected {
			return fmt.Errorf("NVD page at index %d is short: received %d of %d records", index, len(page.Vulnerabilities), expected)
		}
		for _, item := range page.Vulnerabilities {
			var recordID nvdRecordID
			if err := json.Unmarshal(item.CVE, &recordID); err != nil || recordID.ID == "" {
				return fmt.Errorf("NVD page at index %d contains a record without a CVE ID", index)
			}
			known[recordID.ID] = append(json.RawMessage(nil), item.CVE...)
		}
		index += len(page.Vulnerabilities)
		if index >= page.TotalResults {
			return nil
		}
		if len(page.Vulnerabilities) == 0 {
			return fmt.Errorf("NVD pagination made no progress at index %d", index)
		}
	}
}

func writeNVDState(databasePath, markerPath string, records map[string]json.RawMessage, updatedAt time.Time) error {
	directory := filepath.Dir(databasePath)
	temporary, err := os.CreateTemp(directory, ".nvd-*.json")
	if err != nil {
		return fmt.Errorf("create temporary NVD database: %w", err)
	}
	temporaryPath := temporary.Name()
	defer func() { _ = os.Remove(temporaryPath) }()
	if err := temporary.Chmod(0o600); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("secure temporary NVD database: %w", err)
	}
	ids := make([]string, 0, len(records))
	for id := range records {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if _, err := io.WriteString(temporary, "["); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("write temporary NVD database: %w", err)
	}
	for index, id := range ids {
		if index > 0 {
			if _, err := io.WriteString(temporary, ","); err != nil {
				_ = temporary.Close()
				return fmt.Errorf("write temporary NVD database: %w", err)
			}
		}
		if _, err := temporary.Write(records[id]); err != nil {
			_ = temporary.Close()
			return fmt.Errorf("write temporary NVD database: %w", err)
		}
	}
	if _, err := io.WriteString(temporary, "]\n"); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("finish temporary NVD database: %w", err)
	}
	if err := temporary.Sync(); err != nil {
		_ = temporary.Close()
		return fmt.Errorf("sync temporary NVD database: %w", err)
	}
	if err := temporary.Close(); err != nil {
		return fmt.Errorf("close temporary NVD database: %w", err)
	}
	if err := os.Rename(temporaryPath, databasePath); err != nil {
		return fmt.Errorf("replace NVD database: %w", err)
	}
	markerTemporary, err := os.CreateTemp(directory, ".nvd-updated-*")
	if err != nil {
		return fmt.Errorf("create NVD freshness marker: %w", err)
	}
	markerPathTemporary := markerTemporary.Name()
	defer func() { _ = os.Remove(markerPathTemporary) }()
	if err := markerTemporary.Chmod(0o600); err != nil {
		_ = markerTemporary.Close()
		return fmt.Errorf("secure NVD freshness marker: %w", err)
	}
	if _, err := markerTemporary.WriteString(updatedAt.UTC().Format(time.RFC3339) + "\n"); err != nil {
		_ = markerTemporary.Close()
		return fmt.Errorf("write NVD freshness marker: %w", err)
	}
	if err := markerTemporary.Sync(); err != nil {
		_ = markerTemporary.Close()
		return fmt.Errorf("sync NVD freshness marker: %w", err)
	}
	if err := markerTemporary.Close(); err != nil {
		return fmt.Errorf("close NVD freshness marker: %w", err)
	}
	if err := os.Rename(markerPathTemporary, markerPath); err != nil {
		return fmt.Errorf("replace NVD freshness marker: %w", err)
	}
	return nil
}
