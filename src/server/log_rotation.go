package server

import (
	"compress/gzip"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

type ConfiguredFileWriter struct {
	mu      sync.Mutex
	dir     string
	name    string
	policy  config.LogKindConfig
	pending []byte
}

var configuredLogRotationMu sync.Mutex

// RotateConfiguredLog evaluates a configured log's schedule and retention policy.
func RotateConfiguredLog(dir, name string, policy config.LogKindConfig, now time.Time) error {
	configuredLogRotationMu.Lock()
	defer configuredLogRotationMu.Unlock()
	if !policy.Enabled {
		return nil
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	path := filepath.Join(dir, name)
	info, err := os.Stat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	periodPath := filepath.Join(dir, "."+name+".period")
	lastPeriod := ""
	if period, readErr := os.ReadFile(periodPath); readErr == nil {
		lastPeriod = strings.TrimSpace(string(period))
	} else if !os.IsNotExist(readErr) {
		return readErr
	} else if info != nil {
		lastPeriod = logPeriod(policy.Rotate, info.ModTime())
	}
	if info != nil && shouldRotateLog(info, 0, policy.Rotate, now, lastPeriod) {
		archive := path + "." + now.UTC().Format("20060102T150405.000000000")
		if err := os.Rename(path, archive); err != nil {
			return err
		}
		if policy.Compress {
			if err := compressLog(archive); err != nil {
				return err
			}
		}
	}
	if err := pruneLogs(dir, name, policy.Keep, now); err != nil {
		return err
	}
	if currentPeriod := logPeriod(policy.Rotate, now); currentPeriod != "" {
		return os.WriteFile(periodPath, []byte(currentPeriod+"\n"), 0o640)
	}
	return nil
}

func NewConfiguredFileWriter(dir, name string, policy config.LogKindConfig) (*ConfiguredFileWriter, error) {
	if !policy.Enabled {
		return nil, fmt.Errorf("log output %s is disabled", name)
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, err
	}
	return &ConfiguredFileWriter{dir: dir, name: name, policy: policy}, nil
}

func (w *ConfiguredFileWriter) Write(data []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	inputSize := len(data)
	w.pending = append(w.pending, data...)
	for {
		index := -1
		for i, char := range w.pending {
			if char == '\n' {
				index = i
				break
			}
		}
		if index < 0 {
			return inputSize, nil
		}
		line := string(w.pending[:index+1])
		w.pending = w.pending[index+1:]
		line = asciiLogLine(line, w.policy.Format)
		if err := appendConfiguredLogLine(w.dir, w.name, line, w.policy); err != nil {
			return 0, err
		}
	}
}

func (w *ConfiguredFileWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.pending) == 0 {
		return nil
	}
	line := asciiLogLine(string(w.pending), w.policy.Format)
	w.pending = nil
	return appendConfiguredLogLine(w.dir, w.name, line, w.policy)
}

func asciiLogLine(line, format string) string {
	var result strings.Builder
	for _, char := range line {
		if char >= 0x20 && char <= 0x7e || char == '\n' {
			result.WriteRune(char)
		} else if char > 0x7e && format == "json" && char <= 0xffff {
			_, _ = fmt.Fprintf(&result, "\\u%04x", char)
		} else if char > 0x7e && format == "json" {
			value := char - 0x10000
			_, _ = fmt.Fprintf(&result, "\\u%04x\\u%04x", 0xd800+(value>>10), 0xdc00+(value&0x3ff))
		} else if char < 0x20 {
			result.WriteByte('?')
		} else {
			result.WriteByte('?')
		}
	}
	return result.String()
}

func appendConfiguredLogLine(dir, name, line string, policy config.LogKindConfig) error {
	configuredLogRotationMu.Lock()
	defer configuredLogRotationMu.Unlock()
	path := filepath.Join(dir, name)
	periodPath := filepath.Join(dir, "."+name+".period")
	info, err := os.Stat(path)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	now := time.Now()
	lastPeriod := ""
	if period, readErr := os.ReadFile(periodPath); readErr == nil {
		lastPeriod = strings.TrimSpace(string(period))
	} else if !os.IsNotExist(readErr) {
		return readErr
	} else if info != nil {
		lastPeriod = logPeriod(policy.Rotate, info.ModTime())
	}
	if info != nil && shouldRotateLog(info, len(line), policy.Rotate, now, lastPeriod) {
		archive := path + "." + now.UTC().Format("20060102T150405.000000000")
		if err := os.Rename(path, archive); err != nil {
			return err
		}
		if policy.Compress {
			if err := compressLog(archive); err != nil {
				return err
			}
		}
		if err := pruneLogs(dir, name, policy.Keep, now); err != nil {
			return err
		}
	}
	if err := appendLogLine(dir, name, line); err != nil {
		return err
	}
	if currentPeriod := logPeriod(policy.Rotate, now); currentPeriod != "" {
		if err := os.WriteFile(periodPath, []byte(currentPeriod+"\n"), 0o640); err != nil {
			return err
		}
	}
	return nil
}

func shouldRotateLog(info os.FileInfo, incoming int, policy string, now time.Time, lastPeriod string) bool {
	parts := strings.Split(strings.ToLower(strings.TrimSpace(policy)), ",")
	for _, part := range parts {
		part = strings.TrimSpace(part)
		switch part {
		case "daily", "weekly", "monthly", "yearly":
			if lastPeriod != "" && lastPeriod != logPeriod(part, now) {
				return true
			}
		default:
			if threshold := parseLogSizeBytes(part); threshold > 0 && info.Size()+int64(incoming) > threshold {
				return true
			}
		}
	}
	return false
}

func logPeriod(policy string, moment time.Time) string {
	for _, part := range strings.Split(strings.ToLower(strings.TrimSpace(policy)), ",") {
		switch strings.TrimSpace(part) {
		case "daily":
			return moment.UTC().Format("2006-01-02")
		case "weekly":
			year, week := moment.UTC().ISOWeek()
			return fmt.Sprintf("%04d-%02d", year, week)
		case "monthly":
			return moment.UTC().Format("2006-01")
		case "yearly":
			return fmt.Sprint(moment.UTC().Year())
		}
	}
	return ""
}

func parseLogSizeBytes(policy string) int64 {
	policy = strings.ToUpper(strings.TrimSpace(policy))
	var multiplier int64
	if strings.HasSuffix(policy, "GB") {
		multiplier, policy = 1024*1024*1024, strings.TrimSuffix(policy, "GB")
	} else if strings.HasSuffix(policy, "MB") {
		multiplier, policy = 1024*1024, strings.TrimSuffix(policy, "MB")
	} else {
		return 0
	}
	n, err := strconv.ParseInt(policy, 10, 64)
	if err != nil || n < 1 || n > int64(^uint64(0)>>1)/multiplier {
		return 0
	}
	return n * multiplier
}

func compressLog(path string) error {
	source, err := os.Open(path)
	if err != nil {
		return err
	}
	target, err := os.OpenFile(path+".gz", os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o640)
	if err != nil {
		_ = source.Close()
		return err
	}
	writer := gzip.NewWriter(target)
	_, copyErr := io.Copy(writer, source)
	closeGzipErr := writer.Close()
	closeTargetErr := target.Close()
	closeSourceErr := source.Close()
	if copyErr != nil || closeGzipErr != nil || closeTargetErr != nil || closeSourceErr != nil {
		_ = os.Remove(path + ".gz")
		return fmt.Errorf("compress rotated log: %w", firstLogError(copyErr, closeGzipErr, closeTargetErr, closeSourceErr))
	}
	return os.Remove(path)
}

func pruneLogs(dir, name, retention string, now time.Time) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	prefix := name + "."
	var archives []os.FileInfo
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasPrefix(entry.Name(), prefix) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		archives = append(archives, info)
	}
	sort.Slice(archives, func(i, j int) bool { return archives[i].ModTime().After(archives[j].ModTime()) })
	retention = strings.ToLower(strings.TrimSpace(retention))
	if retention == "forever" {
		return nil
	}
	if strings.HasPrefix(retention, "weekly:") || strings.HasPrefix(retention, "monthly:") {
		return pruneLogsByPeriod(dir, archives, retention)
	}
	if retention == "none" {
		return removeLogArchives(dir, archives)
	}
	if count, err := strconv.Atoi(retention); err == nil {
		if count < 0 {
			return fmt.Errorf("invalid log retention %q", retention)
		}
		if count < len(archives) {
			return removeLogArchives(dir, archives[count:])
		}
		return nil
	}
	duration, err := logRetentionDuration(retention)
	if err != nil {
		return err
	}
	for _, archive := range archives {
		if now.Sub(archive.ModTime()) > duration {
			if err := os.Remove(filepath.Join(dir, archive.Name())); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func pruneLogsByPeriod(dir string, archives []os.FileInfo, retention string) error {
	parts := strings.SplitN(retention, ":", 2)
	count, err := strconv.Atoi(parts[1])
	if err != nil || count < 1 {
		return fmt.Errorf("invalid log retention %q", retention)
	}
	periods := make(map[string]struct{})
	keep := make(map[string]struct{})
	for _, archive := range archives {
		period := archive.ModTime().UTC().Format("2006-01")
		if parts[0] == "weekly" {
			year, week := archive.ModTime().UTC().ISOWeek()
			period = fmt.Sprintf("%04d-%02d", year, week)
		}
		if _, found := periods[period]; !found {
			if len(periods) < count {
				keep[period] = struct{}{}
			}
			periods[period] = struct{}{}
		}
	}
	for _, archive := range archives {
		period := archive.ModTime().UTC().Format("2006-01")
		if parts[0] == "weekly" {
			year, week := archive.ModTime().UTC().ISOWeek()
			period = fmt.Sprintf("%04d-%02d", year, week)
		}
		if _, found := keep[period]; !found {
			if err := os.Remove(filepath.Join(dir, archive.Name())); err != nil && !os.IsNotExist(err) {
				return err
			}
		}
	}
	return nil
}

func logRetentionDuration(policy string) (time.Duration, error) {
	if len(policy) < 2 {
		return 0, fmt.Errorf("invalid log retention %q", policy)
	}
	n, err := strconv.Atoi(policy[:len(policy)-1])
	if err != nil || n < 1 {
		return 0, fmt.Errorf("invalid log retention %q", policy)
	}
	switch policy[len(policy)-1] {
	case 'd':
		return time.Duration(n) * 24 * time.Hour, nil
	case 'w':
		return time.Duration(n) * 7 * 24 * time.Hour, nil
	case 'm':
		return time.Duration(n) * 30 * 24 * time.Hour, nil
	default:
		return 0, fmt.Errorf("invalid log retention %q", policy)
	}
}

func removeLogArchives(dir string, archives []os.FileInfo) error {
	for _, archive := range archives {
		if err := os.Remove(filepath.Join(dir, archive.Name())); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	return nil
}

func firstLogError(errors ...error) error {
	for _, err := range errors {
		if err != nil {
			return err
		}
	}
	return nil
}
