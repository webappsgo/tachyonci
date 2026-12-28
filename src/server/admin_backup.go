package server

import (
	"context"
	"errors"
	"fmt"
	"log"
	"mime"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/securitykey"
)

func (s *Server) registerAdminBackupRoutes(api string) {
	base := api + "/server/" + s.config.Server.AdminPath + "/backup"
	handler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminBackupAPI))
	for _, route := range []struct{ method, path, summary string }{
		{http.MethodGet, base, "List server backups"},
		{http.MethodPost, base, "Create a server backup"},
		{http.MethodPost, base + "/restore", "Restore a server backup"},
		{http.MethodGet, base + "/settings", "Read server backup settings"},
		{http.MethodPatch, base + "/settings", "Update server backup settings"},
		{http.MethodPost, base + "/test", "Verify a server backup archive"},
		{http.MethodDelete, base + "/{id}", "Delete a server backup"},
		{http.MethodGet, base + "/{id}", "Read server backup details"},
		{http.MethodGet, base + "/{id}/download", "Download a server backup"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: http.HandlerFunc(handler.ServeHTTP),
		})
	}
}

func (s *Server) handleAdminBackupAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/backup"
	switch {
	case (r.URL.Path == base || r.URL.Path == base+"/") && r.Method == http.MethodGet:
		files, err := s.listAdminBackups()
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.backup_operation_failed")
			return
		}
		apiresponse.Success(w, files)
	case (r.URL.Path == base || r.URL.Path == base+"/") && r.Method == http.MethodPost:
		var request struct {
			Password string `json:"password"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		filename, err := s.createAdminBackup(r.Context(), request.Password)
		if err != nil {
			s.auditAdminBackup(r, "backup.failed", "", false)
			if notifyErr := s.NotifyAdministrators(r.Context(), "backup_failed", i18n.T(requestPageLanguage(r), "admin_notification_preferences.event_backup_failed"), err.Error(), "/server/"+s.config.Server.AdminPath+"/backup", "backup_failed", map[string]string{"error": err.Error()}); notifyErr != nil {
				log.Printf("manual backup failure notification failed: %v", notifyErr)
			}
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.backup_operation_failed")
			return
		}
		s.auditAdminBackup(r, "backup.created", filename, true)
		if info, statErr := os.Stat(filename); statErr == nil {
			if notifyErr := s.NotifyAdministrators(r.Context(), "backup_complete", i18n.T(requestPageLanguage(r), "admin_notification_preferences.event_backup_complete"), filepath.Base(filename), "/server/"+s.config.Server.AdminPath+"/backup", "backup_complete", map[string]string{"filename": filepath.Base(filename), "size": fmt.Sprintf("%d bytes", info.Size())}); notifyErr != nil {
				log.Printf("manual backup completion notification failed: %v", notifyErr)
			}
		}
		apiresponse.Write(w, http.StatusCreated, map[string]string{"filename": filename, "status": "verified"})
	case r.URL.Path == base+"/settings" && r.Method == http.MethodGet:
		apiresponse.Success(w, map[string]any{"settings": s.adminBackupPageSettings()})
	case r.URL.Path == base+"/settings" && r.Method == http.MethodPatch:
		var request backupSettingsPatch
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		if request.Backup != nil && request.Backup.Encryption != nil && request.Backup.Encryption.Enabled != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.backup_encryption_setting_read_only")
			return
		}
		settings := s.config.Server.Backup
		imports := s.config.Server.Import
		if imports == (config.ImportConfig{}) {
			imports = config.DefaultImportConfig()
		}
		if s.scheduler != nil {
			if task, ok := s.scheduler.State("backup_daily"); ok {
				settings.Schedule = task.Schedule
			}
		}
		if err := request.apply(&settings, &imports); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.backup_settings_invalid")
			return
		}
		previousSchedule := settings.Schedule
		previousDaily, previousHourly := s.config.Server.Backup.Enabled, s.config.Server.Backup.Enabled && s.config.Server.Backup.HourlyEnabled
		if request.Backup != nil && request.Backup.Schedule != nil {
			if len(strings.Fields(*request.Backup.Schedule)) != 5 {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.backup_schedule_invalid")
				return
			}
			if s.scheduler != nil {
				schedule := *request.Backup.Schedule
				if err := s.scheduler.UpdateTask(r.Context(), "backup_daily", &schedule, nil); err != nil {
					apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.backup_schedule_invalid")
					return
				}
			}
		}
		if s.scheduler != nil {
			daily, hourly := settings.Enabled, settings.Enabled && settings.HourlyEnabled
			if err := s.scheduler.UpdateTask(r.Context(), "backup_daily", nil, &daily); err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.backup_settings_invalid")
				return
			}
			if err := s.scheduler.UpdateTask(r.Context(), "backup_hourly", nil, &hourly); err != nil {
				_ = s.scheduler.UpdateTask(r.Context(), "backup_daily", nil, &previousDaily)
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.backup_settings_invalid")
				return
			}
		}
		if err := config.SetBackupPageSettings(settings, imports); err != nil {
			if s.scheduler != nil {
				if previousSchedule != "" && previousSchedule != settings.Schedule {
					_ = s.scheduler.UpdateTask(r.Context(), "backup_daily", &previousSchedule, nil)
				}
				_ = s.scheduler.UpdateTask(r.Context(), "backup_daily", nil, &previousDaily)
				_ = s.scheduler.UpdateTask(r.Context(), "backup_hourly", nil, &previousHourly)
			}
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.backup_settings_invalid")
			return
		}
		if s.scheduler != nil {
			if task, ok := s.scheduler.State("backup_daily"); ok {
				settings.Schedule = task.Schedule
			}
		}
		s.config.Server.Backup = settings
		s.config.Server.Import = imports
		apiresponse.Success(w, map[string]any{"settings": s.adminBackupPageSettings()})
	case r.URL.Path == base+"/settings":
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	case strings.HasPrefix(r.URL.Path, base+"/") && strings.HasSuffix(r.URL.Path, "/download"):
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		filename := strings.TrimSuffix(strings.TrimPrefix(r.URL.Path, base+"/"), "/download")
		s.downloadAdminBackup(w, r, filename)
	case strings.HasSuffix(r.URL.Path, "/backup/test"):
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		var request struct {
			BackupFile string `json:"backup_file"`
			Password   string `json:"password"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		files, err := backup.SelectVerificationSet(paths.BackupDir(), request.BackupFile)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.backup_verification_failed")
			return
		}
		encrypted := false
		for _, filename := range files {
			if strings.HasSuffix(filename, ".tar.gz.enc") {
				encrypted = true
				break
			}
		}
		if encrypted && request.Password == "" {
			apiresponse.ErrorKey(w, r, "VALIDATION_FAILED", "errors.encrypted_backup_password_required")
			return
		}
		results, err := backup.VerifySet(paths.BackupDir(), request.BackupFile, request.Password, s.adminBackupVerificationOptions())
		warnings := make([]string, 0)
		for _, result := range results {
			warnings = append(warnings, result.Warnings...)
		}
		if err != nil {
			s.auditAdminBackup(r, "backup.verification_failed", request.BackupFile, false)
			apiresponse.ErrorWithStatusDetails(w, http.StatusBadRequest, "BAD_REQUEST", i18n.T(requestPageLanguage(r), "errors.backup_verification_failed"), map[string]any{"results": results, "warnings": warnings})
			return
		}
		s.auditAdminBackup(r, "backup.tested", request.BackupFile, true)
		apiresponse.Success(w, map[string]any{"status": "verified", "results": results, "warnings": warnings})
	case r.URL.Path == base+"/restore":
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", http.MethodPost)
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		var request struct {
			BackupFile              string `json:"backup_file"`
			Password                string `json:"password"`
			ScheduledBackupPassword string `json:"scheduled_backup_password"`
			Confirm                 string `json:"confirm"`
			AcknowledgeVersion      string `json:"acknowledge_version"`
		}
		if !decodeLifecycleJSON(w, r, &request) {
			return
		}
		if !validBackupFilename(request.BackupFile) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.backup_file_required")
			return
		}
		if request.Confirm != "RESTORE" {
			apiresponse.ErrorKey(w, r, "VALIDATION_FAILED", "admin.backup_page.error_restore_confirmation")
			return
		}
		encrypted := strings.HasSuffix(request.BackupFile, ".tar.gz.enc")
		if encrypted && request.Password == "" {
			apiresponse.ErrorKey(w, r, "VALIDATION_FAILED", "errors.encrypted_backup_password_required")
			return
		}
		if encrypted && (request.ScheduledBackupPassword == "" || strings.TrimSpace(request.ScheduledBackupPassword) != request.ScheduledBackupPassword) {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusBadRequest, "SCHEDULED_BACKUP_PASSWORD_REQUIRED", "errors.scheduled_backup_password_required")
			return
		}
		warnings, appVersion, err := s.verifyAdminBackupWithWarnings(request.BackupFile, request.Password)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.backup_verification_failed")
			return
		}
		if len(warnings) > 0 && request.AcknowledgeVersion != appVersion {
			apiresponse.ErrorWithStatusDetails(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "acknowledge_version must match the backup app_version", map[string]any{"field": "acknowledge_version", "warnings": warnings})
			return
		}
		account := admin.FromContext(r.Context())
		if account == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
			return
		}
		scheduledPassword := ""
		if encrypted {
			scheduledPassword = request.ScheduledBackupPassword
		}
		started, err := s.queueAdminBackupRestore(request.BackupFile, request.Password, scheduledPassword, int64(account.ID), account.Username)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.backup_restore_unavailable")
			return
		}
		apiresponse.Write(w, http.StatusAccepted, map[string]string{"status": "restore accepted", "restart": "pending"})
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		close(started)
	case strings.HasPrefix(r.URL.Path, base+"/"):
		filename := strings.TrimPrefix(r.URL.Path, base+"/")
		if !validBackupFilename(filename) {
			http.NotFound(w, r)
			return
		}
		switch r.Method {
		case http.MethodGet:
			file, err := s.adminBackupInfo(filename)
			if err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.backup_file_not_found")
				return
			}
			apiresponse.Success(w, file)
		case http.MethodDelete:
			path := filepath.Join(paths.BackupDir(), filename)
			info, err := os.Lstat(path)
			if err != nil || !info.Mode().IsRegular() {
				apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.backup_file_not_found")
				return
			}
			dependents, err := backup.IncrementalDependents(path)
			if err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.backup_operation_failed")
				return
			}
			if len(dependents) > 0 {
				account := admin.FromContext(r.Context())
				actor := "unknown"
				if account != nil {
					actor = account.Username
				}
				details := fmt.Sprintf("backup_id=%q dependent_incremental_ids=%q actor=%q reason=%q", filename, strings.Join(dependents, ","), actor, "retained incremental depends on this base")
				s.auditAdminBackupDetails(r, "backup.delete_rejected", details, false)
				apiresponse.ErrorForStatusKey(w, r, http.StatusConflict, "errors.backup_base_in_use")
				return
			}
			if err := os.Remove(path); err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.backup_delete_failed")
				return
			}
			s.auditAdminBackup(r, "backup.deleted", filename, true)
			apiresponse.Write(w, http.StatusNoContent, nil)
		default:
			w.Header().Set("Allow", "GET, DELETE")
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}
	default:
		if r.URL.Path == base || r.URL.Path == base+"/" {
			w.Header().Set("Allow", "GET, POST")
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		http.NotFound(w, r)
	}
}

func (s *Server) queueAdminBackupRestore(filename, password, scheduledPassword string, actorID int64, actorName string) (chan struct{}, error) {
	if s.backupRestoreChannel == nil {
		return nil, errors.New("online restore is unavailable in this server")
	}
	if !s.maintenance.CompareAndSwap(false, true) {
		return nil, errors.New("another lifecycle operation is already in progress")
	}
	s.setMaintenanceInfo("backup_restore", time.Now().UTC())
	started := make(chan struct{})
	restore := BackupRestoreRequest{
		BackupFile: filename, Password: password, ScheduledBackupPassword: scheduledPassword,
		ActorID: actorID, ActorName: actorName, Started: started,
	}
	select {
	case s.backupRestoreChannel <- restore:
		return started, nil
	default:
		s.maintenance.Store(false)
		s.clearMaintenanceInfo()
		return nil, errors.New("another lifecycle operation is already in progress")
	}
}

type adminBackupInfo struct {
	Filename  string    `json:"filename"`
	Size      int64     `json:"size"`
	Modified  time.Time `json:"modified_at"`
	Encrypted bool      `json:"encrypted"`
}

type backupSettingsPatch struct {
	Backup *struct {
		Enabled       *bool   `json:"enabled"`
		HourlyEnabled *bool   `json:"hourly_enabled"`
		Schedule      *string `json:"schedule"`
		Retention     *struct {
			MaxBackups   *int    `json:"max_backups"`
			KeepWeekly   *int    `json:"keep_weekly"`
			KeepMonthly  *int    `json:"keep_monthly"`
			KeepYearly   *int    `json:"keep_yearly"`
			MaxTotalSize *string `json:"max_total_size"`
		} `json:"retention"`
		Encryption *struct {
			Enabled *bool `json:"enabled"`
		} `json:"encryption"`
	} `json:"backup"`
	Import *struct {
		MaxArchiveSize  *string `json:"max_archive_size"`
		MaxExpandedSize *string `json:"max_expanded_size"`
		MaxFiles        *int    `json:"max_files"`
		MaxFileSize     *string `json:"max_file_size"`
		MaxRatio        *int    `json:"max_ratio"`
	} `json:"import"`
}

func (patch backupSettingsPatch) apply(settings *config.BackupConfig, imports *config.ImportConfig) error {
	if patch.Backup != nil {
		b := patch.Backup
		if b.Enabled != nil {
			settings.Enabled = *b.Enabled
		}
		if b.HourlyEnabled != nil {
			settings.HourlyEnabled = *b.HourlyEnabled
		}
		if b.Schedule != nil {
			settings.Schedule = strings.TrimSpace(*b.Schedule)
		}
		if b.Retention != nil {
			r := b.Retention
			if r.MaxBackups != nil {
				settings.Retention.MaxBackups = *r.MaxBackups
			}
			if r.KeepWeekly != nil {
				settings.Retention.KeepWeekly = *r.KeepWeekly
			}
			if r.KeepMonthly != nil {
				settings.Retention.KeepMonthly = *r.KeepMonthly
			}
			if r.KeepYearly != nil {
				settings.Retention.KeepYearly = *r.KeepYearly
			}
			if r.MaxTotalSize != nil {
				settings.Retention.MaxTotalSize = strings.TrimSpace(*r.MaxTotalSize)
			}
		}
	}
	if patch.Import != nil {
		i := patch.Import
		if i.MaxArchiveSize != nil {
			imports.MaxArchiveSize = strings.TrimSpace(*i.MaxArchiveSize)
		}
		if i.MaxExpandedSize != nil {
			imports.MaxExpandedSize = strings.TrimSpace(*i.MaxExpandedSize)
		}
		if i.MaxFiles != nil {
			imports.MaxFiles = *i.MaxFiles
		}
		if i.MaxFileSize != nil {
			imports.MaxFileSize = strings.TrimSpace(*i.MaxFileSize)
		}
		if i.MaxRatio != nil {
			imports.MaxRatio = *i.MaxRatio
		}
	}
	return nil
}

type backupSettingsResponse struct {
	Backup struct {
		Enabled       bool                         `json:"enabled"`
		HourlyEnabled bool                         `json:"hourly_enabled"`
		Schedule      string                       `json:"schedule"`
		Retention     config.BackupRetentionConfig `json:"retention"`
		Encryption    struct {
			Enabled bool `json:"enabled"`
		} `json:"encryption"`
	} `json:"backup"`
	Import config.ImportConfig `json:"import"`
}

func (s *Server) adminBackupPageSettings() backupSettingsResponse {
	b := s.config.Server.Backup
	imports := s.config.Server.Import
	if imports == (config.ImportConfig{}) {
		imports = config.DefaultImportConfig()
	}
	result := backupSettingsResponse{Import: imports}
	result.Backup.Enabled = b.Enabled
	result.Backup.HourlyEnabled = b.HourlyEnabled
	result.Backup.Schedule = b.Schedule
	if s.scheduler != nil {
		if task, ok := s.scheduler.State("backup_daily"); ok {
			result.Backup.Schedule = task.Schedule
		}
	}
	result.Backup.Retention = b.Retention
	result.Backup.Encryption.Enabled = b.Password != ""
	return result
}

func backupRetentionNeedsConfirmation(retention config.BackupRetentionConfig) bool {
	return retention.MaxBackups > 7 || retention.KeepWeekly > 8 || retention.KeepMonthly > 12 || retention.KeepYearly > 2
}

func (s *Server) saveAdminBackupSettings(ctx context.Context, settings config.BackupConfig, imports config.ImportConfig) error {
	if len(strings.Fields(settings.Schedule)) != 5 {
		return fmt.Errorf("backup.schedule must be a five-field cron expression")
	}
	previous := s.config.Server.Backup
	previousDaily := previous.Enabled
	previousHourly := previous.Enabled && previous.HourlyEnabled
	previousSchedule := previous.Schedule
	if s.scheduler != nil {
		if task, ok := s.scheduler.State("backup_daily"); ok {
			previousSchedule = task.Schedule
		}
		if settings.Schedule != previousSchedule {
			if err := s.scheduler.UpdateTask(ctx, "backup_daily", &settings.Schedule, nil); err != nil {
				return fmt.Errorf("backup.schedule is invalid: %w", err)
			}
		}
		dailyEnabled := settings.Enabled
		hourlyEnabled := settings.Enabled && settings.HourlyEnabled
		if err := s.scheduler.UpdateTask(ctx, "backup_daily", nil, &dailyEnabled); err != nil {
			if previousSchedule != settings.Schedule {
				_ = s.scheduler.UpdateTask(ctx, "backup_daily", &previousSchedule, nil)
			}
			return fmt.Errorf("persist daily backup task state: %w", err)
		}
		if err := s.scheduler.UpdateTask(ctx, "backup_hourly", nil, &hourlyEnabled); err != nil {
			_ = s.scheduler.UpdateTask(ctx, "backup_daily", nil, &previousDaily)
			_ = s.scheduler.UpdateTask(ctx, "backup_hourly", nil, &previousHourly)
			if previousSchedule != settings.Schedule {
				_ = s.scheduler.UpdateTask(ctx, "backup_daily", &previousSchedule, nil)
			}
			return fmt.Errorf("persist hourly backup task state: %w", err)
		}
	}
	if err := config.SetBackupPageSettings(settings, imports); err != nil {
		if s.scheduler != nil {
			_ = s.scheduler.UpdateTask(ctx, "backup_daily", nil, &previousDaily)
			_ = s.scheduler.UpdateTask(ctx, "backup_hourly", nil, &previousHourly)
			if previousSchedule != settings.Schedule {
				_ = s.scheduler.UpdateTask(ctx, "backup_daily", &previousSchedule, nil)
			}
		}
		return err
	}
	s.config.Server.Backup = settings
	s.config.Server.Import = imports
	return nil
}

func validBackupFilename(filename string) bool {
	return filename != "" && filepath.Base(filename) == filename && !strings.ContainsAny(filename, "/\\") &&
		(strings.HasSuffix(filename, ".tar.gz") || strings.HasSuffix(filename, ".tar.gz.enc"))
}

func (s *Server) handleAdminBackupDeletePage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	filename := r.PathValue("id")
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if err := r.ParseForm(); err != nil {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.request_invalid")
		return
	}
	if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	if !validBackupFilename(filename) || r.FormValue("confirm") != filename {
		localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
		return
	}
	if _, err := s.adminBackupInfo(filename); err != nil {
		localizedHTTPError(w, r, http.StatusNotFound, "errors.backup_file_not_found")
		return
	}
	path := filepath.Join(paths.BackupDir(), filename)
	dependents, err := backup.IncrementalDependents(path)
	if err != nil {
		localizedHTTPError(w, r, http.StatusConflict, "errors.backup_operation_failed")
		return
	}
	if len(dependents) > 0 {
		details := fmt.Sprintf("backup_id=%q dependent_incremental_ids=%q actor=%q reason=%q", filename, strings.Join(dependents, ","), account.Username, "retained incremental depends on this base")
		s.auditAdminBackupDetails(r, "backup.delete_rejected", details, false)
		localizedHTTPError(w, r, http.StatusConflict, "errors.backup_base_in_use")
		return
	}
	if err := os.Remove(path); err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.backup_delete_failed")
		return
	}
	s.auditAdminBackup(r, "backup.deleted", filename, true)
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/backup?saved=deleted", http.StatusSeeOther)
}

func (s *Server) adminBackupInfo(filename string) (adminBackupInfo, error) {
	if !validBackupFilename(filename) {
		return adminBackupInfo{}, os.ErrNotExist
	}
	info, err := os.Lstat(filepath.Join(paths.BackupDir(), filename))
	if err != nil {
		return adminBackupInfo{}, err
	}
	if !info.Mode().IsRegular() {
		return adminBackupInfo{}, os.ErrNotExist
	}
	return adminBackupInfo{Filename: filename, Size: info.Size(), Modified: info.ModTime().UTC(), Encrypted: strings.HasSuffix(filename, ".enc")}, nil
}

func (s *Server) listAdminBackups() ([]adminBackupInfo, error) {
	entries, err := os.ReadDir(paths.BackupDir())
	if os.IsNotExist(err) {
		return []adminBackupInfo{}, nil
	}
	if err != nil {
		return nil, err
	}
	files := make([]adminBackupInfo, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || !validBackupFilename(entry.Name()) {
			continue
		}
		file, err := s.adminBackupInfo(entry.Name())
		if err != nil {
			continue
		}
		files = append(files, file)
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Modified.After(files[j].Modified) })
	return files, nil
}

func (s *Server) downloadAdminBackup(w http.ResponseWriter, r *http.Request, filename string) {
	file, err := s.adminBackupInfo(filename)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	path := filepath.Join(paths.BackupDir(), filename)
	archive, err := os.Open(path)
	if err != nil {
		http.NotFound(w, r)
		return
	}
	defer func() { _ = archive.Close() }()
	info, err := archive.Stat()
	if err != nil || !info.Mode().IsRegular() {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/gzip")
	w.Header().Set("Content-Disposition", mime.FormatMediaType("attachment", map[string]string{"filename": file.Filename}))
	http.ServeContent(w, r, file.Filename, info.ModTime(), archive)
}

func (s *Server) auditAdminBackup(r *http.Request, action, filename string, success bool) {
	details := "verified=" + strconv.FormatBool(success)
	if filename != "" {
		details += " filename=" + filepath.Base(filename)
	}
	s.auditAdminBackupDetails(r, action, details, success)
}

func (s *Server) auditAdminBackupDetails(r *http.Request, action, details string, success bool) {
	if s.auditService == nil {
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		return
	}
	if err := s.auditService.LogAction(r.Context(), int64(account.ID), account.Username, action, "backup", 0, details, success, nil); err != nil {
		log.Printf("audit backup operation: %v", err)
	}
}

func (s *Server) createAdminBackup(ctx context.Context, password string) (string, error) {
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if password == "" {
		password = s.config.Server.Backup.Password
	}
	compliance := s.complianceService != nil && s.complianceService.GetConfig().Enabled
	if compliance && password == "" {
		return "", errors.New("compliance mode requires an encrypted backup password")
	}
	if s.config.Server.Backup.EncryptionEnabled && password == "" {
		return "", errors.New("backup encryption is enabled but no password was supplied")
	}
	volumeBytes, err := backup.VolumeBytes(paths.BackupDir())
	if err != nil {
		return "", err
	}
	retention := s.config.Server.Backup.Retention
	options := backup.Options{
		ConfigDir: paths.ConfigDir(), DataDir: paths.DataDir(), DatabaseDir: paths.DatabaseDir(),
		BackupDir: paths.BackupDir(), AppVersion: config.Version(), Driver: s.config.Database.Type,
		Password: password, IncludeSSL: true, IncludeData: true,
		MaxBackups: retention.MaxBackups, KeepWeekly: retention.KeepWeekly,
		KeepMonthly: retention.KeepMonthly, KeepYearly: retention.KeepYearly,
		MaxTotalSize: retention.MaxTotalSize, BackupVolumeBytes: volumeBytes, Context: ctx,
		SecurityKeyManager: s.securityKeyManager, KeyserverHosts: s.config.Server.Security.Keyservers,
		Audit: s.RecordBackupAudit,
	}
	if s.db != nil && s.db.SQLiteStoresAvailable() {
		options.SQLiteSnapshot = s.db.SnapshotSQLite
	}
	if s.db != nil {
		options.AppSecretsProvider = s.db.ExportAppSecretsJSON
	}
	filename, err := backup.Create(options)
	if err != nil {
		return "", err
	}
	return filepath.Base(filename), nil
}

func (s *Server) verifyAdminBackupWithWarnings(filename, password string) ([]string, string, error) {
	if filename == "" || filepath.Base(filename) != filename || strings.ContainsAny(filename, "/\\") {
		return nil, "", errors.New("invalid backup filename")
	}
	if !strings.HasSuffix(filename, ".tar.gz") && !strings.HasSuffix(filename, ".tar.gz.enc") {
		return nil, "", errors.New("unsupported backup file type")
	}
	path := filepath.Join(paths.BackupDir(), filename)
	info, err := os.Lstat(path)
	if err != nil {
		return nil, "", errors.New("backup file is unavailable")
	}
	if !info.Mode().IsRegular() {
		return nil, "", errors.New("backup file is not a regular file")
	}
	return backup.VerifyWithOptionsAndWarnings(path, password, s.adminBackupVerificationOptions())
}

func (s *Server) adminBackupVerificationOptions() backup.Options {
	limits := s.config.Server.Restore
	return backup.Options{
		AppVersion: config.Version(),
		RestoreLimits: backup.RestoreLimits{
			MaxArchiveSize: limits.MaxArchiveSize, MaxExpandedSize: limits.MaxExpandedSize,
			MaxFiles: limits.MaxFiles, MaxPathLength: limits.MaxPathLength,
		},
		SecurityKeyManagerFactory: func(appSecrets []backup.AppSecretRecord) (*securitykey.Manager, error) {
			for _, secret := range appSecrets {
				if secret.Name == "installation_secret" {
					return securitykey.NewManagerFromEncodedSecret(paths.ConfigDir(), secret.Value)
				}
			}
			return nil, errors.New("backup application secrets are missing installation_secret")
		},
	}
}
