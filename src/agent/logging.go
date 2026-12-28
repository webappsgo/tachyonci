package main

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"

	"github.com/webappsgo/tachyonci/src/paths"
)

var agentLogCloser io.Closer

func closeAgentLog() {
	if agentLogCloser == nil {
		return
	}
	_ = agentLogCloser.Close()
	agentLogCloser = nil
}

func parseAgentLogLevel(level string) (slog.Level, error) {
	switch strings.ToLower(strings.TrimSpace(level)) {
	case "", "info":
		return slog.LevelInfo, nil
	case "debug":
		return slog.LevelDebug, nil
	case "warn":
		return slog.LevelWarn, nil
	case "error":
		return slog.LevelError, nil
	default:
		return 0, fmt.Errorf("unsupported agent log level %q", level)
	}
}

func configureAgentLog(cfg LoggingConfig, override string) error {
	if override != "" {
		_ = os.Setenv("LOG_DIR", override)
	}
	name := cfg.File
	if name == "" {
		name = filepath.Join(paths.LogDir(), "agent.log")
	}
	if err := os.MkdirAll(filepath.Dir(name), 0o750); err != nil {
		return err
	}
	writer := &rotatingLogWriter{path: name, maxSize: parseLogSize(cfg.MaxSize), maxFiles: cfg.MaxFiles}
	if _, err := writer.open(); err != nil {
		return err
	}
	if err := configureLogOutput(writer, strings.ToLower(cfg.Level)); err != nil {
		if closeErr := writer.Close(); closeErr != nil {
			return errors.Join(err, fmt.Errorf("close agent log after configuration failure: %w", closeErr))
		}
		return err
	}
	return nil
}

type rotatingLogWriter struct {
	mu       sync.Mutex
	path     string
	maxSize  int64
	maxFiles int
	file     *os.File
	size     int64
}

func (w *rotatingLogWriter) open() (*os.File, error) {
	if w.file != nil {
		return w.file, nil
	}
	file, err := os.OpenFile(w.path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o640)
	if err != nil {
		return nil, err
	}
	info, _ := file.Stat()
	w.file, w.size = file, 0
	if info != nil {
		w.size = info.Size()
	}
	return file, nil
}

func (w *rotatingLogWriter) rotate() error {
	if w.file != nil {
		_ = w.file.Close()
		w.file = nil
	}
	if w.maxFiles < 1 {
		_ = os.Remove(w.path)
		w.size = 0
		return nil
	}
	_ = os.Remove(fmt.Sprintf("%s.%d", w.path, w.maxFiles))
	for index := w.maxFiles - 1; index >= 1; index-- {
		_ = os.Rename(fmt.Sprintf("%s.%d", w.path, index), fmt.Sprintf("%s.%d", w.path, index+1))
	}
	if err := os.Rename(w.path, w.path+".1"); err != nil && !os.IsNotExist(err) {
		return err
	}
	w.size = 0
	return nil
}

func (w *rotatingLogWriter) Write(content []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.maxSize > 0 && w.size+int64(len(content)) > w.maxSize {
		if err := w.rotate(); err != nil {
			return 0, err
		}
	}
	file, err := w.open()
	if err != nil {
		return 0, err
	}
	n, err := file.Write(content)
	w.size += int64(n)
	return n, err
}

func (w *rotatingLogWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.file == nil {
		return nil
	}
	err := w.file.Close()
	w.file = nil
	return err
}

func parseLogSize(value string) int64 {
	value = strings.TrimSpace(strings.ToUpper(value))
	multiplier := int64(1)
	if strings.HasSuffix(value, "KB") {
		multiplier, value = 1024, strings.TrimSuffix(value, "KB")
	} else if strings.HasSuffix(value, "MB") {
		multiplier, value = 1024*1024, strings.TrimSuffix(value, "MB")
	} else if strings.HasSuffix(value, "GB") {
		multiplier, value = 1024*1024*1024, strings.TrimSuffix(value, "GB")
	}
	n, _ := strconv.ParseInt(strings.TrimSpace(value), 10, 64)
	if n <= 0 {
		return 10 * 1024 * 1024
	}
	return n * multiplier
}
