package server

import (
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
)

func (s *Server) setMaintenanceInfo(reason string, since time.Time) {
	if since.IsZero() {
		since = time.Now().UTC()
	}
	s.maintenanceInfoMu.Lock()
	s.maintenanceReason = reason
	s.maintenanceSince = since.UTC()
	s.maintenanceInfoMu.Unlock()
}

func (s *Server) clearMaintenanceInfo() {
	s.maintenanceInfoMu.Lock()
	s.maintenanceReason = ""
	s.maintenanceSince = time.Time{}
	s.maintenanceInfoMu.Unlock()
}

func (s *Server) healthMaintenance(language string) *HealthMaintenanceInfo {
	s.maintenanceInfoMu.RLock()
	reason, since := s.maintenanceReason, s.maintenanceSince
	s.maintenanceInfoMu.RUnlock()
	if reason == "" {
		reason = "backup_restore"
	}
	if since.IsZero() {
		since = time.Now().UTC()
	}
	messageKey := "health_page.maintenance_backup_restore"
	return &HealthMaintenanceInfo{
		Reason: reason, Message: i18n.TranslateFormat(language, messageKey, nil), Since: since,
		SelfHealing: HealthSelfHealingInfo{LastAttempt: nil, NextAttempt: nil},
	}
}
