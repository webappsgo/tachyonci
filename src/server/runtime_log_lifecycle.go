package server

import (
	"log"
	"log/slog"
)

func (s *Server) installRuntimeLogging() {
	if s == nil || s.requestLogger == nil {
		return
	}
	s.runtimeLoggingMu.Lock()
	defer s.runtimeLoggingMu.Unlock()
	if s.runtimeLogOutput != nil {
		return
	}
	output := newRuntimeLogWriter(s.requestLogger, "server")
	s.previousLogOutput = log.Writer()
	s.previousSlogLogger = slog.Default()
	s.runtimeLogOutput = output
	s.runtimeSlogLogger = slog.New(slog.NewTextHandler(output, nil))
	log.SetOutput(output)
	slog.SetDefault(s.runtimeSlogLogger)
}

func (s *Server) restoreRuntimeLogging() {
	if s == nil {
		return
	}
	s.runtimeLoggingMu.Lock()
	defer s.runtimeLoggingMu.Unlock()
	if s.runtimeLogOutput == nil {
		return
	}
	if log.Writer() == s.runtimeLogOutput && s.previousLogOutput != nil {
		log.SetOutput(s.previousLogOutput)
	}
	if slog.Default() == s.runtimeSlogLogger && s.previousSlogLogger != nil {
		slog.SetDefault(s.previousSlogLogger)
	}
	s.runtimeLogOutput = nil
	s.runtimeSlogLogger = nil
	s.previousLogOutput = nil
	s.previousSlogLogger = nil
}
