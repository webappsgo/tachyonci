package server

import (
	"database/sql"
	"net/http"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
)

type AdminDataRequestRow struct {
	ID         string
	Kind       string
	SubjectRef string
	Status     string
	ErrorCode  string
	CreatedAt  time.Time
	UpdatedAt  time.Time
	FinishedAt time.Time
	FileSize   int64
}

func (s *Server) handleAdminDataRequestsPage(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if r.Method != http.MethodGet {
		http.Error(w, "Method not allowed", http.StatusMethodNotAllowed)
		return
	}
	lang := i18n.Normalize(requestPageLanguage(r))
	data := AdminSectionPageData{
		PageData:                 PageData{Title: i18n.T(lang, "admin.data_requests.title"), Active: "data-requests"},
		Description:              i18n.T(lang, "admin.data_requests.description"),
		AdminDataRequestsSection: true,
	}
	query, err := resolveServerSQL("SELECT id, kind, subject_ref, status, COALESCE(error_code, ''), created_at, updated_at, finished_at, file_size FROM privacy_requests ORDER BY updated_at DESC, id DESC", s.db.GetType())
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to load data requests", err)
		return
	}
	err = s.db.Read(r.Context(), func(read database.ReadQuerier) error {
		rows, err := read.Query(query)
		if err != nil {
			return err
		}
		defer func() { _ = rows.Close() }()
		for rows.Next() {
			var row AdminDataRequestRow
			var finishedAt, fileSize sql.NullInt64
			var createdAt, updatedAt int64
			if err := rows.Scan(&row.ID, &row.Kind, &row.SubjectRef, &row.Status, &row.ErrorCode, &createdAt, &updatedAt, &finishedAt, &fileSize); err != nil {
				return err
			}
			row.CreatedAt = time.Unix(createdAt, 0).UTC()
			row.UpdatedAt = time.Unix(updatedAt, 0).UTC()
			if finishedAt.Valid {
				row.FinishedAt = time.Unix(finishedAt.Int64, 0).UTC()
			}
			if fileSize.Valid {
				row.FileSize = fileSize.Int64
			}
			data.DataRequests = append(data.DataRequests, row)
		}
		return rows.Err()
	})
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to load data requests", err)
		return
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}
