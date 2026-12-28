package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"time"

	"github.com/webappsgo/tachyonci/src/blocklist"
)

func (s *Server) configuredBlocklistSources() []blocklist.Source {
	if s == nil || s.config == nil {
		return nil
	}
	sources := []blocklist.Source{{ID: blocklist.BuiltinID, Type: "ip", URL: blocklist.BuiltinURL, Enabled: true}}
	sources = append(sources, s.config.Server.Blocklists.ExtraSources...)
	return sources
}

func (s *Server) ScheduledBlocklistUpdate(ctx context.Context) error {
	if s == nil || s.config == nil || !s.config.Server.Blocklists.Enabled || !s.config.Server.Blocklists.AutoUpdate {
		return nil
	}
	if s.blocklistManager == nil {
		return errors.New("blocklist service is unavailable")
	}
	var failures []error
	for _, source := range s.configuredBlocklistSources() {
		if !source.Enabled {
			continue
		}
		if err := s.blocklistManager.Update(ctx, source); err != nil {
			log.Printf("WARN: blocklist %s update failed; previous copy remains active: %v", source.ID, err)
			failures = append(failures, fmt.Errorf("%s: %w", source.ID, err))
		}
	}
	return errors.Join(failures...)
}

func (s *Server) startBlocklistUpdateIfNeeded() {
	if s == nil || s.ctx == nil || s.blocklistManager == nil || s.config == nil || !s.config.Server.Blocklists.Enabled || !s.config.Server.Blocklists.AutoUpdate {
		return
	}
	statuses := make(map[string]blocklist.Status)
	for _, status := range s.blocklistManager.Statuses() {
		statuses[status.ID] = status
	}
	for _, source := range s.configuredBlocklistSources() {
		status, ok := statuses[source.ID]
		if source.Enabled && (!ok || status.Health == "error" || status.Health == "degraded") {
			s.startBackgroundTask(func() {
				ctx, cancel := context.WithTimeout(s.ctx, time.Minute)
				defer cancel()
				if err := s.ScheduledBlocklistUpdate(ctx); err != nil {
					log.Printf("WARN: initial blocklist update failed; previous copies remain active: %v", err)
				}
			})
			return
		}
	}
}
