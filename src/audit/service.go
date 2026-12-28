package audit

import (
	"context"
	"fmt"
	"log"
	"strings"
	"sync"
	"time"
)

type Service struct {
	repo      Repository
	enabled   bool
	retention time.Duration
	ledger    *FileLedger
	forwardMu sync.RWMutex
	forward   func(*AuditEvent)
}

type Config struct {
	Enabled   bool
	Retention time.Duration
	Ledger    *FileLedger
	Forward   func(*AuditEvent)
}

func NewService(repo Repository, config *Config) *Service {
	if config == nil {
		config = &Config{
			Enabled:   true,
			Retention: 90 * 24 * time.Hour, // 90 days default
		}
	}

	return &Service{
		repo:      repo,
		enabled:   config.Enabled,
		retention: config.Retention,
		ledger:    config.Ledger,
		forward:   config.Forward,
	}
}

func (s *Service) Log(ctx context.Context, event *AuditEvent) error {
	if !s.enabled {
		return nil
	}
	if event == nil {
		return fmt.Errorf("audit event is nil")
	}
	if event.ActorType == "" {
		switch {
		case event.UserID > 0:
			event.ActorType = "user"
		case event.Username == "anonymous":
			event.ActorType = "anonymous"
		case isSystemActor(event.Username), event.Username == "":
			event.ActorType = "system"
		default:
			event.ActorType = "admin"
		}
	}
	if event.ActorID == "" {
		if event.UserID > 0 {
			event.ActorID = fmt.Sprint(event.UserID)
		} else if event.ActorType == "admin" {
			event.ActorID = event.Username
		}
	}
	event.ActorID = maskAuditEmails(event.ActorID)
	event.Username = maskAuditEmails(event.Username)
	event.Details = maskAuditEmails(event.Details)
	event.Error = maskAuditEmails(event.Error)
	if event.Category == "" {
		event.Category = classifyCategory(event.Action)
	}
	if event.Severity == "" {
		if event.Success {
			event.Severity = "info"
		} else {
			event.Severity = "warn"
		}
	}
	if s.ledger != nil {
		if err := s.ledger.Append(event); err != nil {
			return err
		}
		s.forwardSyslog(event)
		if issue := s.ledger.ClaimChainIssue(); issue != nil && event.Action != "security.audit_chain_broken" {
			chainEvent := &AuditEvent{
				Timestamp: time.Now().UTC(), Action: "security.audit_chain_broken", Category: "security", Severity: "critical",
				Resource: "audit_log", Details: fmt.Sprintf("reason=%s file=%s line=%d", issue.Reason, issue.File, issue.Line), Success: false,
			}
			if err := s.ledger.Append(chainEvent); err != nil {
				return err
			}
			s.mirrorEvent(ctx, chainEvent)
		}
		s.mirrorEvent(ctx, event)
		return nil
	}

	return s.repo.Log(ctx, event)
}

func (s *Service) SetForwarder(forward func(*AuditEvent)) {
	s.forwardMu.Lock()
	s.forward = forward
	s.forwardMu.Unlock()
}

func (s *Service) forwardSyslog(event *AuditEvent) {
	s.forwardMu.RLock()
	forward := s.forward
	s.forwardMu.RUnlock()
	if forward != nil {
		forward(event)
	}
}

func appendAuditID(details, id string) string {
	if id == "" {
		return details
	}
	if details == "" {
		return "audit_id=" + id
	}
	return details + " audit_id=" + id
}

func auditIDFromDetails(details string) string {
	var auditID string
	for _, field := range strings.Fields(details) {
		if value, found := strings.CutPrefix(field, "audit_id="); found {
			auditID = value
		}
	}
	return auditID
}

func (s *Service) mirrorEvent(ctx context.Context, event *AuditEvent) {
	if s.repo == nil {
		return
	}
	event.Details = appendAuditID(event.Details, event.AuditID)
	if err := s.repo.Log(ctx, event); err == nil {
		return
	} else {
		log.Printf("audit mirror failed event=%s: %v", event.Action, err)
		if s.ledger == nil || event.Action == "audit.mirror_failed" {
			return
		}
		mirrorFailure := &AuditEvent{
			Timestamp: time.Now().UTC(), Action: "audit.mirror_failed", Category: "security", Severity: "error",
			ActorType: "system", Resource: "audit_log", Details: fmt.Sprintf("event=%s error=%s", event.Action, maskAuditEmails(err.Error())), Success: false,
		}
		if appendErr := s.ledger.Append(mirrorFailure); appendErr != nil {
			log.Printf("record audit mirror failure: %v", appendErr)
			return
		}
		mirrorFailure.Details = appendAuditID(mirrorFailure.Details, mirrorFailure.AuditID)
		if mirrorErr := s.repo.Log(ctx, mirrorFailure); mirrorErr != nil {
			log.Printf("audit mirror failed event=audit.mirror_failed: %v", mirrorErr)
		}
	}
}

func classifyCategory(action string) string {
	switch {
	case strings.Contains(action, "login"), strings.Contains(action, "logout"), action == "user.register":
		return "authentication"
	case strings.HasPrefix(action, "settings."), strings.HasPrefix(action, "admin.settings"):
		return "configuration"
	case strings.HasPrefix(action, "security."):
		return "security"
	case strings.HasPrefix(action, "admin."):
		return "admin"
	case strings.HasPrefix(action, "user."):
		return "user"
	case strings.HasPrefix(action, "org."):
		return "org"
	case strings.HasPrefix(action, "project."):
		return "project"
	case strings.HasPrefix(action, "build."):
		return "build"
	case strings.HasPrefix(action, "credential."):
		return "credential"
	case strings.HasPrefix(action, "node."):
		return "node"
	case strings.HasPrefix(action, "backup."):
		return "backup"
	default:
		return "other"
	}
}

func (s *Service) LogAction(ctx context.Context, userID int64, username, action, resource string, resourceID int64, details string, success bool, err error) error {
	event := &AuditEvent{
		Timestamp:  time.Now(),
		UserID:     userID,
		Username:   username,
		Action:     action,
		Resource:   resource,
		ResourceID: resourceID,
		Details:    details,
		Success:    success,
	}

	if err != nil {
		event.Error = err.Error()
	}

	return s.Log(ctx, event)
}

func (s *Service) Query(ctx context.Context, filter *AuditFilter) ([]AuditEvent, error) {
	if !s.enabled {
		return nil, fmt.Errorf("audit logging is disabled")
	}

	return s.repo.Query(ctx, filter)
}

func (s *Service) Count(ctx context.Context, filter *AuditFilter) (int64, error) {
	if !s.enabled {
		return 0, fmt.Errorf("audit logging is disabled")
	}

	return s.repo.Count(ctx, filter)
}

func (s *Service) Cleanup(ctx context.Context) (int64, error) {
	if !s.enabled {
		return 0, nil
	}

	olderThan := time.Now().Add(-s.retention)
	count, err := s.repo.Cleanup(ctx, olderThan)
	if err != nil {
		return 0, err
	}

	if count > 0 {
		log.Printf("Cleaned up %d audit log entries older than %s", count, olderThan.Format(time.RFC3339))
	}

	return count, nil
}

// Rotate applies the audit ledger's configured daily rotation policy.
func (s *Service) Rotate(ctx context.Context, now time.Time) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.ledger == nil {
		return nil
	}
	if err := s.ledger.Rotate(now); err != nil {
		return err
	}
	if issue := s.ledger.ClaimChainIssue(); issue != nil {
		return s.Log(ctx, &AuditEvent{
			Timestamp: now.UTC(), Action: "security.audit_chain_broken", Category: "security", Severity: "critical",
			Resource: "audit_log", Details: fmt.Sprintf("reason=%s file=%s line=%d", issue.Reason, issue.File, issue.Line), Success: false,
		})
	}
	return nil
}

func (s *Service) IsEnabled() bool {
	return s.enabled
}

func (s *Service) Close() error {
	if s.ledger == nil {
		return nil
	}
	return s.ledger.Close()
}

func (s *Service) SetEnabled(enabled bool) {
	s.enabled = enabled
}

func (s *Service) GetRetention() time.Duration {
	return s.retention
}

func (s *Service) SetRetention(retention time.Duration) {
	s.retention = retention
}
