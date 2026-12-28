package securityreport

import (
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/securitykey"
)

func newSecurityReportTestDatabase(t *testing.T) *database.Database {
	t.Helper()
	db, err := database.New(context.Background(), config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatalf("open security report test database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func TestSubmitEncryptsReportAndContactBeforePersistence(t *testing.T) {
	db := newSecurityReportTestDatabase(t)
	ctx := context.Background()
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	service, err := NewService(NewSQLRepositoryWithDatabase(db), key)
	if err != nil {
		t.Fatal(err)
	}
	submission := Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "authentication", Severity: "high",
		Summary: "Account boundary issue", Reproduction: "Step one", Impact: "Account data exposed",
		DisclosureAgreed: true, CreditPreference: "anonymous", DisclosureDays: 90,
	}
	trackingID, statusToken, err := service.Submit(ctx, 123, submission, RequestMetadata{Timestamp: time.Date(2026, 11, 26, 12, 0, 0, 0, time.UTC), UserAgent: "researcher-agent/1", Language: "fr"})
	if err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	if len(trackingID) != 20 || !strings.HasPrefix(trackingID, "sec_") || len(statusToken) != 64 {
		t.Fatalf("tracking id/token shape = %q / %q", trackingID, statusToken)
	}
	var bodyEncrypted, contactEncrypted []byte
	var bodyAlgorithm, creditPreference, tokenHash, researcherLanguage string
	if err := db.QueryRow(ctx, `SELECT body_enc, body_alg, contact_enc, credit_pref, token_hash, researcher_language FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&bodyEncrypted, &bodyAlgorithm, &contactEncrypted, &creditPreference, &tokenHash, &researcherLanguage); err != nil {
		t.Fatal(err)
	}
	if bodyAlgorithm != "aes-256-gcm" || creditPreference != "anon" || researcherLanguage != "fr" {
		t.Fatalf("stored algorithm/preference/language = %q / %q / %q", bodyAlgorithm, creditPreference, researcherLanguage)
	}
	if strings.Contains(string(bodyEncrypted), "Account boundary issue") || strings.Contains(string(contactEncrypted), "researcher@example.test") {
		t.Fatal("plaintext report or contact was persisted")
	}
	hash := sha256.Sum256([]byte(statusToken))
	if tokenHash != hex.EncodeToString(hash[:]) {
		t.Fatal("stored status token is not a SHA-256 digest")
	}
	var storedBody map[string]any
	plainBody, err := service.decrypt("security_reports.body", bodyEncrypted)
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(plainBody, &storedBody); err != nil {
		t.Fatal(err)
	}
	if storedBody["summary"] != submission.Summary || storedBody["request_user_agent"] != "researcher-agent/1" {
		t.Fatalf("decrypted report metadata = %#v", storedBody)
	}
	view, err := service.Get(ctx, trackingID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if view.Submission.Summary != submission.Summary || view.Email != submission.Email || view.Status != "received" || view.ResearcherLanguage != "fr" {
		t.Fatalf("decrypted report view = %#v", view)
	}
	views, err := service.List(ctx)
	if err != nil {
		t.Fatalf("List() error = %v", err)
	}
	if len(views) != 1 || views[0].TrackingID != trackingID {
		t.Fatalf("List() returned %#v", views)
	}
}

func TestSubmitUsesProjectPGPForBodyAndAESForContact(t *testing.T) {
	db := newSecurityReportTestDatabase(t)
	ctx := context.Background()
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	service, err := NewService(NewSQLRepositoryWithDatabase(db), key)
	if err != nil {
		t.Fatal(err)
	}
	manager, err := securitykey.NewManager(t.TempDir(), []byte("0123456789abcdef0123456789abcdef"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := manager.Generate("TachyonCI Security <security@example.test>"); err != nil {
		t.Fatal(err)
	}
	service.SetProjectKeyProvider(manager)
	submission := Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "authentication", Severity: "high",
		Summary: "PGP protected report", Reproduction: "Step one", Impact: "Account data exposed",
		DisclosureAgreed: true, CreditPreference: "anonymous", DisclosureDays: 90,
	}
	trackingID, _, err := service.Submit(context.Background(), 123, submission, RequestMetadata{Timestamp: time.Now().UTC()})
	if err != nil {
		t.Fatalf("Submit() error = %v", err)
	}
	var body, contact []byte
	var algorithm string
	if err := db.QueryRow(ctx, `SELECT body_enc, body_alg, contact_enc FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&body, &algorithm, &contact); err != nil {
		t.Fatal(err)
	}
	if algorithm != "pgp" || strings.Contains(string(body), submission.Summary) || strings.Contains(string(contact), submission.Email) {
		t.Fatalf("stored algorithms or ciphertext are invalid: algorithm=%q", algorithm)
	}
	view, err := service.Get(ctx, trackingID)
	if err != nil {
		t.Fatalf("Get() error = %v", err)
	}
	if view.Submission.Summary != submission.Summary || view.Email != submission.Email {
		t.Fatalf("decrypted report view = %#v", view)
	}
}

func TestResearcherStatusTokenIsSingleUsePerDayAndExpiresAfterClosure(t *testing.T) {
	db := newSecurityReportTestDatabase(t)
	ctx := context.Background()
	key := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	service, err := NewService(NewSQLRepositoryWithDatabase(db), key)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Truncate(24 * time.Hour).Add(12 * time.Hour)
	trackingID, token, err := service.Submit(ctx, 123, Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "api", Severity: "high",
		Summary: "Issue", Reproduction: "Steps", Impact: "Impact", CreditPreference: "no", DisclosureAgreed: true,
	}, RequestMetadata{Timestamp: now})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := service.ResearcherStatus(context.Background(), trackingID, token, now); err != nil {
		t.Fatalf("first status read: %v", err)
	}
	var tokenLastUsed sql.NullString
	if err := db.QueryRow(ctx, `SELECT token_last_used FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&tokenLastUsed); err != nil {
		t.Fatal(err)
	}
	if !tokenLastUsed.Valid || !strings.HasPrefix(tokenLastUsed.String, now.Format("2006-01-02")) {
		t.Fatalf("stored token_last_used = %q, want %s", tokenLastUsed.String, now.Format("2006-01-02"))
	}
	if _, err := service.ResearcherStatus(context.Background(), trackingID, token, now.Add(time.Hour)); err == nil {
		var normalizedDate string
		if queryErr := db.QueryRow(ctx, `SELECT date(token_last_used) FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&normalizedDate); queryErr != nil {
			t.Fatalf("status token was accepted twice in one UTC day; inspect stored date: %v", queryErr)
		}
		t.Fatalf("status token was accepted twice in one UTC day; stored date = %q, day = %q", normalizedDate, now.Format("2006-01-02"))
	}
	if _, err := service.ResearcherStatus(context.Background(), trackingID, token, now.Add(24*time.Hour)); err != nil {
		t.Fatalf("status token was rejected on the next UTC day: %v", err)
	}
	if _, err := service.Update(ctx, trackingID, ReportUpdate{Status: "disclosed", Severity: "high"}); err != nil {
		t.Fatal(err)
	}
	closedAt := time.Now().UTC()
	if _, err := service.ResearcherStatus(context.Background(), trackingID, token, closedAt.Add(29*24*time.Hour)); err != nil {
		t.Fatalf("status token expired before 30 days after closure: %v", err)
	}
	if _, err := service.ResearcherStatus(context.Background(), trackingID, token, closedAt.Add(31*24*time.Hour)); err == nil {
		t.Fatal("status token remained valid 30 days after closure")
	}
}

func TestSubmissionValidationRejectsMissingRequiredAgreement(t *testing.T) {
	valid := Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "api", Severity: "medium",
		Summary: "Issue", Reproduction: "Steps", Impact: "Impact", CreditPreference: "no", DisclosureAgreed: true,
	}
	tests := []struct {
		name   string
		mutate func(*Submission)
	}{
		{name: "missing agreement", mutate: func(value *Submission) { value.DisclosureAgreed = false }},
		{name: "missing handle", mutate: func(value *Submission) { value.CreditPreference, value.CreditHandle = "handle", "" }},
		{name: "invalid severity", mutate: func(value *Submission) { value.Severity = "urgent" }},
		{name: "invalid email", mutate: func(value *Submission) { value.Email = "not-an-email" }},
		{name: "too long summary", mutate: func(value *Submission) { value.Summary = strings.Repeat("x", 201) }},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			input := valid
			test.mutate(&input)
			if _, _, _, err := validateSubmission(input); err == nil {
				t.Fatal("validateSubmission() error = nil")
			}
		})
	}
}

func TestSQLRepositoryResolvesOwnedTablesAndPlaceholders(t *testing.T) {
	for _, test := range []struct{ dialect, want string }{
		{"sqlite", "SELECT tracking_id FROM security_reports WHERE tracking_id = ?"},
		{"postgres", "SELECT tracking_id FROM srv_security_reports WHERE tracking_id = $1"},
		{"mssql", "SELECT tracking_id FROM dbo.srv_security_reports WHERE tracking_id = @p1"},
	} {
		t.Run(test.dialect, func(t *testing.T) {
			repository := &SQLRepository{dbType: test.dialect}
			got, err := repository.resolve("SELECT tracking_id FROM security_reports WHERE tracking_id = ?")
			if err != nil {
				t.Fatalf("resolve() error = %v", err)
			}
			if got != test.want {
				t.Errorf("resolve() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSQLRepositoryFormatsDisclosureDatesByDialect(t *testing.T) {
	for _, test := range []struct{ dialect, want string }{
		{"sqlite", "CAST(disclosed_on AS TEXT)"},
		{"postgres", "TO_CHAR(disclosed_on, 'YYYY-MM-DD')"},
		{"mysql", "DATE_FORMAT(disclosed_on, '%Y-%m-%d')"},
		{"mssql", "CONVERT(VARCHAR(10), disclosed_on, 23)"},
	} {
		t.Run(test.dialect, func(t *testing.T) {
			repository := &SQLRepository{dbType: test.dialect}
			if got := repository.dateAsISO("disclosed_on"); got != test.want {
				t.Errorf("dateAsISO() = %q, want %q", got, test.want)
			}
		})
	}
}

func TestSQLRepositoryUsesSQLServerBitAndInsertSyntax(t *testing.T) {
	repository := &SQLRepository{dbType: "mssql"}
	if got := repository.trueLiteral(); got != "1" {
		t.Errorf("SQL Server true literal = %q, want 1", got)
	}
	query, err := repository.resolve(`IF NOT EXISTS (SELECT 1 FROM security_thanks WHERE tracking_id = ?) INSERT INTO security_thanks (tracking_id, credit) VALUES (?, ?)`)
	if err != nil {
		t.Fatalf("resolve() error = %v", err)
	}
	want := `IF NOT EXISTS (SELECT 1 FROM dbo.srv_security_thanks WHERE tracking_id = @p1) INSERT INTO dbo.srv_security_thanks (tracking_id, credit) VALUES (@p2, @p3)`
	if query != want {
		t.Errorf("resolved insert = %q, want %q", query, want)
	}
}

func TestReencryptAtRestProcessesBatchesAndSkipsAlreadyCurrentRows(t *testing.T) {
	db := newSecurityReportTestDatabase(t)
	ctx := context.Background()
	oldKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	newKey := base64.StdEncoding.EncodeToString([]byte("abcdef0123456789abcdef0123456789"))
	repository := NewSQLRepositoryWithDatabase(db)
	oldService, err := NewService(repository, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	newService, err := NewService(repository, newKey)
	if err != nil {
		t.Fatal(err)
	}
	for index := 0; index < 101; index++ {
		id := fmt.Sprintf("sec_%03d", index)
		body, err := oldService.encrypt("security_reports.body", []byte("report "+id))
		if err != nil {
			t.Fatal(err)
		}
		contact, err := oldService.encrypt("security_reports.contact", []byte("researcher "+id))
		if err != nil {
			t.Fatal(err)
		}
		algorithm := "aes-256-gcm"
		if index == 1 {
			body, err = newService.encrypt("security_reports.body", []byte("report "+id))
			if err != nil {
				t.Fatal(err)
			}
			contact, err = newService.encrypt("security_reports.contact", []byte("researcher "+id))
			if err != nil {
				t.Fatal(err)
			}
		}
		if index == 2 {
			body = []byte("pgp-ciphertext")
			algorithm = "pgp"
		}
		if _, err := db.Exec(ctx, `INSERT INTO security_reports (tracking_id, id_window, severity, component, body_enc, body_alg, token_hash, contact_enc) VALUES (?, ?, ?, ?, ?, ?, ?, ?)`, id, index, "medium", "test", body, algorithm, strings.Repeat("0", 64), contact); err != nil {
			t.Fatal(err)
		}
	}
	if err := oldService.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
		t.Fatalf("ReencryptAtRest() error = %v", err)
	}
	if err := oldService.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
		t.Fatalf("idempotent ReencryptAtRest() error = %v", err)
	}
	rows, err := db.Query(ctx, `SELECT tracking_id, body_enc, body_alg, contact_enc FROM security_reports ORDER BY tracking_id`)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := rows.Close(); err != nil {
			t.Errorf("close security report rows: %v", err)
		}
	})
	count := 0
	for rows.Next() {
		var id, algorithm string
		var body, contact []byte
		if err := rows.Scan(&id, &body, &algorithm, &contact); err != nil {
			t.Fatal(err)
		}
		count++
		if algorithm == "aes-256-gcm" {
			plaintext, err := newService.decrypt("security_reports.body", body)
			if err != nil || string(plaintext) != "report "+id {
				t.Fatalf("body %s after rotation = %q, %v", id, plaintext, err)
			}
		} else if algorithm != "pgp" || string(body) != "pgp-ciphertext" {
			t.Fatalf("PGP body %s was changed: %q (%s)", id, body, algorithm)
		}
		plaintext, err := newService.decrypt("security_reports.contact", contact)
		if err != nil || string(plaintext) != "researcher "+id {
			t.Fatalf("contact %s after rotation = %q, %v", id, plaintext, err)
		}
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	if count != 101 {
		t.Fatalf("rotated %d security reports, want 101", count)
	}
}

func TestSecurityReportWritesUseOwningSQLiteStore(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{
		Type: "sqlite", DSN: filepath.Join(t.TempDir(), "server.db"), MaxConns: 2, MaxIdleConn: 1,
	})
	if err != nil {
		t.Fatalf("open split SQLite database: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })
	repository := NewSQLRepositoryWithDatabase(db)
	oldKey := base64.StdEncoding.EncodeToString([]byte("0123456789abcdef0123456789abcdef"))
	newKey := base64.StdEncoding.EncodeToString([]byte("abcdef0123456789abcdef0123456789"))
	service, err := NewService(repository, oldKey)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	trackingID, token, err := service.Submit(ctx, 123, Submission{
		Name: "Researcher", Email: "researcher@example.test", Component: "api", Severity: "high",
		Summary: "SQLite store write routing", Reproduction: "Step one", Impact: "Data exposure",
		CreditPreference: "no", DisclosureAgreed: true,
	}, RequestMetadata{Timestamp: now})
	if err != nil {
		t.Fatalf("submit security report: %v", err)
	}
	if oldStatus, err := service.Update(ctx, trackingID, ReportUpdate{Status: "triaged", Severity: "high"}); err != nil || oldStatus != "received" {
		t.Fatalf("update through owning store: old status %q, error %v", oldStatus, err)
	}
	status, err := service.ResearcherStatus(ctx, trackingID, token, now)
	if err != nil || status.Status != "triaged" {
		t.Fatalf("consume status token through owning store: status %#v, error %v", status, err)
	}
	if err := service.ReencryptAtRest(ctx, oldKey, newKey); err != nil {
		t.Fatalf("re-encrypt reports through owning store: %v", err)
	}
	newService, err := NewService(repository, newKey)
	if err != nil {
		t.Fatal(err)
	}
	var body, contact []byte
	if err := db.Read(ctx, func(queryer database.ReadQuerier) error {
		return queryer.QueryRow(`SELECT body_enc, contact_enc FROM security_reports WHERE tracking_id = ?`, trackingID).Scan(&body, &contact)
	}); err != nil {
		t.Fatalf("read rotated report from owning store: %v", err)
	}
	if _, err := newService.decrypt("security_reports.body", body); err != nil {
		t.Fatalf("decrypt rotated report body with new key: %v", err)
	}
	if _, err := newService.decrypt("security_reports.contact", contact); err != nil {
		t.Fatalf("decrypt rotated report contact with new key: %v", err)
	}
}
