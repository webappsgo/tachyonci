package server

import (
	"bytes"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
)

type runtimeLogWriter struct {
	logger  *requestLogger
	kind    string
	mu      sync.Mutex
	pending []byte
}

func newRuntimeLogWriter(logger *requestLogger, kind string) *runtimeLogWriter {
	return &runtimeLogWriter{logger: logger, kind: kind}
}

func (w *runtimeLogWriter) Write(data []byte) (int, error) {
	if w == nil || w.logger == nil {
		return len(data), nil
	}
	inputSize := len(data)
	w.mu.Lock()
	w.pending = append(w.pending, data...)
	for {
		index := bytes.IndexByte(w.pending, '\n')
		if index < 0 {
			w.mu.Unlock()
			return inputSize, nil
		}
		line := string(w.pending[:index])
		w.pending = w.pending[index+1:]
		if err := w.writeLine(line); err != nil {
			w.mu.Unlock()
			return 0, err
		}
	}
}

func (w *runtimeLogWriter) writeLine(message string) error {
	logger := w.logger
	logger.configMu.RLock()
	var settings config.LogKindConfig
	syslog := logger.syslog
	configured := logger.configured
	switch w.kind {
	case "debug":
		settings = logger.debug
	default:
		settings = logger.server
	}
	logger.configMu.RUnlock()
	if !configured {
		settings.Enabled, settings.Format = true, "text"
	}
	if w.kind == "debug" && !settings.Enabled {
		return nil
	}
	line := formatRuntimeLogLine(w.kind, settings.Format, message, time.Now().UTC())
	var err error
	if settings.Enabled {
		name := "server.log"
		if w.kind == "debug" {
			name = "debug.log"
		}
		logger.mu.Lock()
		err = appendConfiguredLogLine(logger.dir, name, line, settings)
		logger.mu.Unlock()
	}
	if err == nil {
		logger.forwardSyslog(w.kind, line, syslog)
	}
	return err
}

func formatRuntimeLogLine(kind, format, message string, now time.Time) string {
	message = strings.TrimRight(message, "\r\n")
	if format == "json" {
		level := "INFO"
		if kind == "debug" {
			level = "DEBUG"
		} else if strings.Contains(strings.ToUpper(message), "ERROR") {
			level = "ERROR"
		} else if strings.Contains(strings.ToUpper(message), "WARN") {
			level = "WARN"
		}
		line, err := jsonLog(map[string]any{"time": now.Format(time.RFC3339Nano), "level": level, "msg": logASCII(message)})
		if err == nil {
			return line
		}
	}
	level := "INFO"
	if kind == "debug" {
		level = "DEBUG"
	} else if strings.Contains(strings.ToUpper(message), "ERROR") {
		level = "ERROR"
	} else if strings.Contains(strings.ToUpper(message), "WARN") {
		level = "WARN"
	}
	return fmt.Sprintf("%s [%s] %s\n", now.Format(time.RFC3339), level, logASCII(message))
}

func (s *Server) Debugf(format string, values ...any) {
	if s == nil || s.requestLogger == nil {
		return
	}
	_ = s.requestLogger.writeDebug(fmt.Sprintf(format, values...))
}
