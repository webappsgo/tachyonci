package server

import (
	"context"

	"github.com/webappsgo/tachyonci/src/config"
)

func (s *Server) initializeURLResolver() {
	s.refreshURLResolver()
}

func (s *Server) refreshURLResolver() {
	if s == nil || s.config == nil {
		return
	}
	settings := s.config.Server
	settings.URLDomains = append([]string(nil), settings.URLDomains...)
	s.urlResolverConfig.Store(&settings)
	s.refreshLearnedOrigins(context.Background())
}

func (s *Server) resolvedURLSettings() config.ServerSettings {
	if s == nil || s.config == nil {
		return config.ServerSettings{}
	}
	if settings := s.urlResolverConfig.Load(); settings != nil {
		return *settings
	}
	settings := s.config.Server
	settings.URLDomains = append([]string(nil), settings.URLDomains...)
	return settings
}
