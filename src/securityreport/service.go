package securityreport

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/mail"
	"net/url"
	"os"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/database"
)

type ProjectKeyProvider interface {
	PublicKey() ([]byte, error)
	DecryptPrivateKey() ([]byte, error)
}

type Submission struct {
	Name             string `json:"name"`
	Email            string `json:"email"`
	ResearcherGPG    string `json:"researcher_gpg"`
	Component        string `json:"component"`
	Endpoint         string `json:"endpoint"`
	Severity         string `json:"severity"`
	Summary          string `json:"summary"`
	Reproduction     string `json:"reproduction"`
	Impact           string `json:"impact"`
	SuggestedFix     string `json:"suggested_fix"`
	CVERequested     bool   `json:"cve_requested"`
	DisclosureDays   int    `json:"disclosure_days"`
	CreditPreference string `json:"credit_preference"`
	CreditHandle     string `json:"credit_handle"`
	DisclosureAgreed bool   `json:"disclosure_agreed"`
}

type RequestMetadata struct {
	UserAgent string
	Language  string
	Version   string
	CommitID  string
	Timestamp time.Time
}

type Repository interface {
	Create(context.Context, EncryptedReport) error
	List(context.Context) ([]EncryptedReport, error)
	Get(context.Context, string) (EncryptedReport, error)
	ListThanks(context.Context) ([]ThankYou, error)
	Update(context.Context, string, ReportUpdate) (string, error)
	ConsumeStatusToken(context.Context, string, string, time.Time) (ResearcherStatus, error)
	RotateStatusToken(context.Context, string, string) error
}

type ReportUpdate struct {
	Status            string `json:"status"`
	Severity          string `json:"severity"`
	ResearcherComment string `json:"researcher_comment"`
	DisclosureDate    string `json:"disclosure_date"`
}

type ThankYou struct {
	Credit   string `json:"credit"`
	Date     string `json:"date"`
	Year     string `json:"-"`
	Severity string `json:"severity"`
}

type AdminThankYou struct {
	TrackingID string    `json:"tracking_id"`
	Credit     string    `json:"credit"`
	Handle     string    `json:"handle"`
	Visible    bool      `json:"visible"`
	Date       time.Time `json:"date"`
	Severity   string    `json:"severity"`
}

type ThankYouUpdate struct {
	Credit  string
	Handle  string
	Visible bool
}

type adminThanksRepository interface {
	ListAdminThanks(context.Context, string) ([]AdminThankYou, error)
	UpdateThanks(context.Context, string, ThankYouUpdate) error
}

type ResearcherStatus struct {
	Status            string
	ResearcherComment string
	DisclosureDate    string
}

type EncryptedReport struct {
	TrackingID         string
	IDWindow           int64
	Severity           string
	Component          string
	BodyEncrypted      []byte
	BodyAlgorithm      string
	ResearcherLanguage string
	ContactEncrypted   []byte
	CreditPreference   string
	CreditName         *string
	CVERequested       bool
	TokenHash          string
	CreatedAt          time.Time
	Status             string
	ResearcherComment  string
	DisclosureDate     string
	UpdatedAt          time.Time
}

type ReportView struct {
	TrackingID         string
	Status             string
	Severity           string
	Component          string
	Submission         Submission
	Email              string
	ResearcherGPG      string
	ResearcherLanguage string
	Version            string
	CommitID           string
	UserAgent          string
	CreatedAt          time.Time
	UpdatedAt          time.Time
	ResearcherComment  string
	DisclosureDate     string
}

type ReportSummary struct {
	TrackingID string    `json:"tracking_id"`
	Status     string    `json:"status"`
	Severity   string    `json:"severity"`
	Component  string    `json:"component"`
	CreatedAt  time.Time `json:"created_at"`
	UpdatedAt  time.Time `json:"updated_at"`
}

type reportSummaryRepository interface {
	ListSummaries(context.Context) ([]ReportSummary, error)
}

type reportBody struct {
	Submission
	Version   string    `json:"app_version"`
	CommitID  string    `json:"commit_hash"`
	Timestamp time.Time `json:"timestamp"`
	UserAgent string    `json:"request_user_agent"`
}

type reportContact struct {
	Email         string `json:"email"`
	ResearcherGPG string `json:"researcher_gpg"`
}

type Service struct {
	repository   Repository
	aead         cipher.AEAD
	previousAEAD cipher.AEAD
	projectKey   ProjectKeyProvider
}

// SetEncryptionKeys keeps reads available during the configured grace period.
func (s *Service) SetEncryptionKeys(current, previous string) error {
	active, err := NewService(s.repository, current)
	if err != nil {
		return err
	}
	prior, err := NewService(s.repository, previous)
	if err != nil {
		return err
	}
	s.aead = active.aead
	s.previousAEAD = prior.aead
	return nil
}

// ReencryptAtRest rewrites AES report bodies and all contact records in batches.
func (s *Service) ReencryptAtRest(ctx context.Context, oldKey, newKey string) error {
	repository, ok := s.repository.(*SQLRepository)
	if !ok {
		return errors.New("security report re-encryption requires SQL storage")
	}
	oldService, err := NewService(s.repository, oldKey)
	if err != nil {
		return err
	}
	newService, err := NewService(s.repository, newKey)
	if err != nil {
		return err
	}
	type row struct {
		id        string
		body      []byte
		algorithm string
		contact   []byte
	}
	cursor := ""
	for {
		selectQuery, err := repository.resolve(`SELECT tracking_id, body_enc, body_alg, contact_enc FROM security_reports WHERE tracking_id > ? ORDER BY tracking_id LIMIT 100`)
		if err != nil {
			return err
		}
		batch := make([]row, 0, 100)
		readBatch := func(queryer database.ReadQuerier) error {
			rows, err := queryer.Query(selectQuery, cursor)
			if err != nil {
				return err
			}
			defer func() { _ = rows.Close() }()
			for rows.Next() {
				var item row
				if err := rows.Scan(&item.id, &item.body, &item.algorithm, &item.contact); err != nil {
					return err
				}
				batch = append(batch, item)
			}
			return rows.Err()
		}
		if repository.ownerDB == nil {
			return errors.New("security report database is unavailable")
		}
		err = repository.ownerDB.Read(ctx, readBatch)
		if err != nil {
			return err
		}
		if len(batch) == 0 {
			return nil
		}
		err = repository.writeTable(ctx, "security_reports", func(tx *sql.Tx) error {
			for _, item := range batch {
				if item.algorithm == "aes-256-gcm" {
					plaintext, err := oldService.decrypt("security_reports.body", item.body)
					if err != nil {
						if _, currentErr := newService.decrypt("security_reports.body", item.body); currentErr != nil {
							return fmt.Errorf("decrypt report %s during key rotation: %w", item.id, err)
						}
					} else {
						encrypted, err := newService.encrypt("security_reports.body", plaintext)
						if err != nil {
							return err
						}
						query, err := repository.resolve(`UPDATE security_reports SET body_enc = ? WHERE tracking_id = ? AND body_alg = 'aes-256-gcm'`)
						if err != nil {
							return err
						}
						if _, err := tx.ExecContext(ctx, query, encrypted, item.id); err != nil {
							return err
						}
					}
				}
				if len(item.contact) > 0 {
					plaintext, err := oldService.decrypt("security_reports.contact", item.contact)
					if err != nil {
						if _, currentErr := newService.decrypt("security_reports.contact", item.contact); currentErr != nil {
							return fmt.Errorf("decrypt report contact %s during key rotation: %w", item.id, err)
						}
					} else {
						encrypted, err := newService.encrypt("security_reports.contact", plaintext)
						if err != nil {
							return err
						}
						query, err := repository.resolve(`UPDATE security_reports SET contact_enc = ? WHERE tracking_id = ?`)
						if err != nil {
							return err
						}
						if _, err := tx.ExecContext(ctx, query, encrypted, item.id); err != nil {
							return err
						}
					}
				}
			}
			return nil
		})
		if err != nil {
			return err
		}
		cursor = batch[len(batch)-1].id
	}
}

// RotateProjectPGPKey re-encrypts every retained PGP report and commits the
// replacement fingerprint in the same server-store transaction.
func (s *Service) RotateProjectPGPKey(ctx context.Context, db *database.Database, oldPrivate, newPrivate, encryptedPrivate, newPublic []byte, fingerprint string, createdAt, expiresAt, rotatedAt time.Time) error {
	repository, ok := s.repository.(*SQLRepository)
	if !ok || db == nil || len(encryptedPrivate) == 0 {
		return errors.New("PGP report rotation requires the SQL repository and primary database")
	}
	var oldEntities openpgp.EntityList
	var err error
	if len(oldPrivate) > 0 {
		oldEntities, err = openpgp.ReadArmoredKeyRing(bytes.NewReader(oldPrivate))
		if err != nil || len(oldEntities) != 1 {
			return errors.New("active private key is invalid")
		}
	}
	newEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(newPrivate))
	if err != nil || len(newEntities) != 1 {
		return errors.New("staged private key is invalid")
	}
	publicEntities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(newPublic))
	if err != nil || len(publicEntities) != 1 {
		return errors.New("staged public key is invalid")
	}
	return db.WriteForTable(ctx, "security_reports", func(tx *sql.Tx) error {
		query, err := repository.resolve(`SELECT tracking_id, body_enc FROM security_reports WHERE body_alg = 'pgp'`)
		if err != nil {
			return err
		}
		rows, err := tx.QueryContext(ctx, query)
		if err != nil {
			return err
		}
		type encryptedBody struct {
			trackingID string
			ciphertext []byte
		}
		var bodies []encryptedBody
		for rows.Next() {
			var body encryptedBody
			if err := rows.Scan(&body.trackingID, &body.ciphertext); err != nil {
				_ = rows.Close()
				return err
			}
			bodies = append(bodies, body)
		}
		if err := rows.Err(); err != nil {
			_ = rows.Close()
			return err
		}
		if err := rows.Close(); err != nil {
			return err
		}
		for _, body := range bodies {
			if len(oldEntities) == 0 {
				return errors.New("existing PGP reports require the active private key before import")
			}
			message, err := openpgp.ReadMessage(bytes.NewReader(body.ciphertext), oldEntities, nil, nil)
			if err != nil {
				return fmt.Errorf("open PGP report %s: %w", body.trackingID, err)
			}
			plaintext, err := io.ReadAll(message.UnverifiedBody)
			if err != nil {
				return fmt.Errorf("decrypt PGP report %s: %w", body.trackingID, err)
			}
			var ciphertext bytes.Buffer
			writer, err := openpgp.Encrypt(&ciphertext, publicEntities, nil, nil, nil)
			if err != nil {
				return fmt.Errorf("initialize PGP report encryption: %w", err)
			}
			if _, err := writer.Write(plaintext); err != nil {
				_ = writer.Close()
				return fmt.Errorf("encrypt PGP report %s: %w", body.trackingID, err)
			}
			if err := writer.Close(); err != nil {
				return fmt.Errorf("finish PGP report %s: %w", body.trackingID, err)
			}
			update, err := repository.resolve(`UPDATE security_reports SET body_enc = ? WHERE tracking_id = ? AND body_alg = 'pgp'`)
			if err != nil {
				return err
			}
			if _, err := tx.ExecContext(ctx, update, ciphertext.Bytes(), body.trackingID); err != nil {
				return fmt.Errorf("update PGP report %s: %w", body.trackingID, err)
			}
		}
		metadata, err := repository.resolve(`INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at, last_rotated_at, revoked) VALUES (1, ?, ?, ?, ?, FALSE) ON CONFLICT (id) DO UPDATE SET fingerprint = excluded.fingerprint, created_at = excluded.created_at, expires_at = excluded.expires_at, last_rotated_at = excluded.last_rotated_at, revoked = FALSE`)
		if err != nil {
			return err
		}
		if strings.Contains(strings.ToLower(db.GetType()), "mysql") {
			metadata, err = repository.resolve(`INSERT INTO security_pgp_key_metadata (id, fingerprint, created_at, expires_at, last_rotated_at, revoked) VALUES (1, ?, ?, ?, ?, FALSE) ON DUPLICATE KEY UPDATE fingerprint = VALUES(fingerprint), created_at = VALUES(created_at), expires_at = VALUES(expires_at), last_rotated_at = VALUES(last_rotated_at), revoked = FALSE`)
			if err != nil {
				return err
			}
		}
		_, err = tx.ExecContext(ctx, metadata, fingerprint, createdAt.UTC().Format(time.RFC3339Nano), expiresAt.UTC().Format(time.RFC3339Nano), rotatedAt.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
		if db.Dialect() != "sqlite" {
			if err := db.SetAppSecretValuesTx(ctx, tx, map[string]string{
				"pgp_priv_enc": base64.StdEncoding.EncodeToString(encryptedPrivate),
				"pgp_pub":      string(newPublic),
			}); err != nil {
				return fmt.Errorf("synchronize rotated PGP keypair to cluster secrets: %w", err)
			}
		}
		return nil
	})
}

func (s *Service) SetProjectKeyProvider(provider ProjectKeyProvider) {
	s.projectKey = provider
}

func NewService(repository Repository, base64Key string) (*Service, error) {
	key, err := base64.StdEncoding.DecodeString(strings.TrimSpace(base64Key))
	if err != nil {
		return nil, fmt.Errorf("decode security encryption key: %w", err)
	}
	if len(key) != 32 {
		return nil, fmt.Errorf("security encryption key must contain 32 bytes")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, fmt.Errorf("initialize security encryption: %w", err)
	}
	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("initialize security encryption: %w", err)
	}
	return &Service{repository: repository, aead: aead}, nil
}

func (s *Service) Submit(ctx context.Context, idWindow int64, submission Submission, metadata RequestMetadata) (string, string, error) {
	if s == nil || s.repository == nil || s.aead == nil {
		return "", "", fmt.Errorf("security report storage is unavailable")
	}
	cleaned, creditPref, creditName, err := validateSubmission(submission)
	if err != nil {
		return "", "", err
	}
	if metadata.Timestamp.IsZero() {
		metadata.Timestamp = time.Now().UTC()
	}
	metadata.Language = i18n.Normalize(metadata.Language)
	body, err := json.Marshal(struct {
		Submission
		Version   string    `json:"app_version"`
		CommitID  string    `json:"commit_hash"`
		Timestamp time.Time `json:"timestamp"`
		UserAgent string    `json:"request_user_agent"`
	}{Submission: cleaned, Version: metadata.Version, CommitID: metadata.CommitID, Timestamp: metadata.Timestamp.UTC(), UserAgent: metadata.UserAgent})
	if err != nil {
		return "", "", fmt.Errorf("encode security report: %w", err)
	}
	contact, err := json.Marshal(struct {
		Email         string `json:"email"`
		ResearcherGPG string `json:"researcher_gpg"`
	}{Email: cleaned.Email, ResearcherGPG: cleaned.ResearcherGPG})
	if err != nil {
		return "", "", fmt.Errorf("encode security report contact: %w", err)
	}
	bodyEncrypted, bodyAlgorithm, err := s.encryptReportBody(body)
	if err != nil {
		return "", "", fmt.Errorf("encrypt security report: %w", err)
	}
	contactEncrypted, err := s.encrypt("security_reports.contact", contact)
	if err != nil {
		return "", "", fmt.Errorf("encrypt security report contact: %w", err)
	}

	trackingRandom := make([]byte, 8)
	statusToken := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, trackingRandom); err != nil {
		return "", "", fmt.Errorf("generate security report tracking id: %w", err)
	}
	if _, err := io.ReadFull(rand.Reader, statusToken); err != nil {
		return "", "", fmt.Errorf("generate security report status token: %w", err)
	}
	trackingID := "sec_" + hex.EncodeToString(trackingRandom)
	statusTokenValue := hex.EncodeToString(statusToken)
	tokenHashBytes := sha256.Sum256([]byte(statusTokenValue))
	tokenHash := hex.EncodeToString(tokenHashBytes[:])
	report := EncryptedReport{
		TrackingID: trackingID, IDWindow: idWindow, Severity: cleaned.Severity, Component: cleaned.Component,
		BodyEncrypted: bodyEncrypted, BodyAlgorithm: bodyAlgorithm, ContactEncrypted: contactEncrypted,
		ResearcherLanguage: metadata.Language,
		CreditPreference:   creditPref, CreditName: creditName, CVERequested: cleaned.CVERequested,
		TokenHash: tokenHash, CreatedAt: metadata.Timestamp.UTC(),
	}
	if err := s.repository.Create(ctx, report); err != nil {
		return "", "", fmt.Errorf("store encrypted security report: %w", err)
	}
	return trackingID, statusTokenValue, nil
}

func (s *Service) encryptReportBody(plaintext []byte) ([]byte, string, error) {
	if s.projectKey != nil {
		publicKey, err := s.projectKey.PublicKey()
		if err == nil {
			entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(publicKey))
			if err != nil || len(entities) != 1 {
				return nil, "", fmt.Errorf("read project security public key")
			}
			var ciphertext bytes.Buffer
			writer, err := openpgp.Encrypt(&ciphertext, entities, nil, nil, nil)
			if err != nil {
				return nil, "", fmt.Errorf("initialize report PGP encryption: %w", err)
			}
			if _, err := writer.Write(plaintext); err != nil {
				_ = writer.Close()
				return nil, "", fmt.Errorf("encrypt report body with PGP: %w", err)
			}
			if err := writer.Close(); err != nil {
				return nil, "", fmt.Errorf("finish report PGP encryption: %w", err)
			}
			return ciphertext.Bytes(), "pgp", nil
		}
		if !errors.Is(err, os.ErrNotExist) {
			return nil, "", fmt.Errorf("load project security public key: %w", err)
		}
	}
	ciphertext, err := s.encrypt("security_reports.body", plaintext)
	return ciphertext, "aes-256-gcm", err
}

func ValidateSubmission(submission Submission) (Submission, error) {
	cleaned, _, _, err := validateSubmission(submission)
	return cleaned, err
}

func (s *Service) encrypt(purpose string, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, s.aead.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	return s.aead.Seal(nonce, nonce, plaintext, []byte(purpose)), nil
}

func (s *Service) decrypt(purpose string, value []byte) ([]byte, error) {
	if len(value) < s.aead.NonceSize() {
		return nil, fmt.Errorf("encrypted value is too short")
	}
	nonce, ciphertext := value[:s.aead.NonceSize()], value[s.aead.NonceSize():]
	plaintext, err := s.aead.Open(nil, nonce, ciphertext, []byte(purpose))
	if err == nil || s.previousAEAD == nil {
		return plaintext, err
	}
	return s.previousAEAD.Open(nil, nonce, ciphertext, []byte(purpose))
}

func (s *Service) List(ctx context.Context) ([]ReportView, error) {
	stored, err := s.repository.List(ctx)
	if err != nil {
		return nil, err
	}
	views := make([]ReportView, 0, len(stored))
	for _, report := range stored {
		view, err := s.decryptReport(report)
		if err != nil {
			return nil, fmt.Errorf("decrypt security report %s: %w", report.TrackingID, err)
		}
		views = append(views, view)
	}
	return views, nil
}

func (s *Service) ListSummaries(ctx context.Context) ([]ReportSummary, error) {
	if repository, ok := s.repository.(reportSummaryRepository); ok {
		return repository.ListSummaries(ctx)
	}
	reports, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	summaries := make([]ReportSummary, 0, len(reports))
	for _, report := range reports {
		summaries = append(summaries, ReportSummary{TrackingID: report.TrackingID, Status: report.Status, Severity: report.Severity, Component: report.Component, CreatedAt: report.CreatedAt, UpdatedAt: report.UpdatedAt})
	}
	return summaries, nil
}

func (s *Service) Get(ctx context.Context, trackingID string) (ReportView, error) {
	stored, err := s.repository.Get(ctx, trackingID)
	if err != nil {
		return ReportView{}, err
	}
	return s.decryptReport(stored)
}

// GetEncrypted returns the stored encrypted report without decrypting its body.
func (s *Service) GetEncrypted(ctx context.Context, trackingID string) (EncryptedReport, error) {
	if s == nil || s.repository == nil {
		return EncryptedReport{}, errors.New("security report storage is unavailable")
	}
	return s.repository.Get(ctx, trackingID)
}

func (s *Service) Thanks(ctx context.Context) ([]ThankYou, error) {
	return s.repository.ListThanks(ctx)
}

func (s *Service) AdminThanks(ctx context.Context, sortBy string) ([]AdminThankYou, error) {
	repository, ok := s.repository.(adminThanksRepository)
	if !ok {
		return nil, fmt.Errorf("security acknowledgment management is unavailable")
	}
	if sortBy != "severity" {
		sortBy = "disclosed_on"
	}
	return repository.ListAdminThanks(ctx, sortBy)
}

func (s *Service) UpdateThanks(ctx context.Context, trackingID string, update ThankYouUpdate) error {
	repository, ok := s.repository.(adminThanksRepository)
	if !ok {
		return fmt.Errorf("security acknowledgment management is unavailable")
	}
	update.Credit = strings.TrimSpace(update.Credit)
	update.Handle = strings.TrimSpace(update.Handle)
	if len(update.Credit) > 120 || len(update.Handle) > 120 {
		return fmt.Errorf("credit and handle must be at most 120 characters")
	}
	return repository.UpdateThanks(ctx, trackingID, update)
}

func (s *Service) ResearcherStatus(ctx context.Context, trackingID, token string, now time.Time) (ResearcherStatus, error) {
	if s == nil || s.repository == nil {
		return ResearcherStatus{}, fmt.Errorf("security report storage is unavailable")
	}
	if len(token) != 64 {
		return ResearcherStatus{}, sql.ErrNoRows
	}
	if _, err := hex.DecodeString(token); err != nil {
		return ResearcherStatus{}, sql.ErrNoRows
	}
	if now.IsZero() {
		now = time.Now().UTC()
	}
	return s.repository.ConsumeStatusToken(ctx, trackingID, token, now.UTC())
}

func (s *Service) Update(ctx context.Context, trackingID string, update ReportUpdate) (string, error) {
	update.Status = strings.ToLower(strings.TrimSpace(update.Status))
	update.Severity = strings.ToLower(strings.TrimSpace(update.Severity))
	update.ResearcherComment = strings.TrimSpace(update.ResearcherComment)
	update.DisclosureDate = strings.TrimSpace(update.DisclosureDate)
	if !validSeverity(update.Severity) {
		return "", fmt.Errorf("severity is invalid")
	}
	if runeLength(update.ResearcherComment) > 2000 {
		return "", fmt.Errorf("researcher_comment exceeds its maximum length of 2000")
	}
	if update.DisclosureDate != "" {
		if _, err := time.Parse("2006-01-02", update.DisclosureDate); err != nil {
			return "", fmt.Errorf("disclosure_date must use YYYY-MM-DD")
		}
	}
	if !validReportStatus(update.Status) {
		return "", fmt.Errorf("status is invalid")
	}
	return s.repository.Update(ctx, trackingID, update)
}

func (s *Service) RotateResearcherStatusToken(ctx context.Context, trackingID string) (string, error) {
	if s == nil || s.repository == nil {
		return "", errors.New("security report storage is unavailable")
	}
	tokenBytes := make([]byte, 32)
	if _, err := io.ReadFull(rand.Reader, tokenBytes); err != nil {
		return "", fmt.Errorf("generate researcher status token: %w", err)
	}
	token := hex.EncodeToString(tokenBytes)
	digest := sha256.Sum256([]byte(token))
	if err := s.repository.RotateStatusToken(ctx, trackingID, hex.EncodeToString(digest[:])); err != nil {
		return "", err
	}
	return token, nil
}

func (s *Service) decryptReport(stored EncryptedReport) (ReportView, error) {
	var body []byte
	var err error
	switch stored.BodyAlgorithm {
	case "aes-256-gcm":
		body, err = s.decrypt("security_reports.body", stored.BodyEncrypted)
	case "pgp":
		if s.projectKey == nil {
			return ReportView{}, fmt.Errorf("project security private key is unavailable")
		}
		body, err = s.decryptReportBodyPGP(stored.BodyEncrypted)
	default:
		return ReportView{}, fmt.Errorf("unsupported body encryption %q", stored.BodyAlgorithm)
	}
	if err != nil {
		return ReportView{}, err
	}
	contact, err := s.decrypt("security_reports.contact", stored.ContactEncrypted)
	if err != nil {
		return ReportView{}, err
	}
	var bodyValue reportBody
	if err := json.Unmarshal(body, &bodyValue); err != nil {
		return ReportView{}, err
	}
	var contactValue reportContact
	if err := json.Unmarshal(contact, &contactValue); err != nil {
		return ReportView{}, err
	}
	return ReportView{
		TrackingID: stored.TrackingID, Status: stored.Status, Severity: stored.Severity, Component: stored.Component,
		Submission: bodyValue.Submission, Email: contactValue.Email, ResearcherGPG: contactValue.ResearcherGPG,
		ResearcherLanguage: stored.ResearcherLanguage,
		Version:            bodyValue.Version, CommitID: bodyValue.CommitID, UserAgent: bodyValue.UserAgent,
		CreatedAt: stored.CreatedAt, UpdatedAt: stored.UpdatedAt, ResearcherComment: stored.ResearcherComment,
		DisclosureDate: stored.DisclosureDate,
	}, nil
}

func (s *Service) decryptReportBodyPGP(ciphertext []byte) ([]byte, error) {
	privateKey, err := s.projectKey.DecryptPrivateKey()
	if err != nil {
		return nil, fmt.Errorf("load project security private key: %w", err)
	}
	entities, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(privateKey))
	if err != nil || len(entities) != 1 {
		return nil, fmt.Errorf("read project security private key")
	}
	message, err := openpgp.ReadMessage(bytes.NewReader(ciphertext), entities, nil, nil)
	if err != nil {
		return nil, fmt.Errorf("open PGP-encrypted report body: %w", err)
	}
	plaintext, err := io.ReadAll(message.UnverifiedBody)
	if err != nil {
		return nil, fmt.Errorf("decrypt PGP-encrypted report body: %w", err)
	}
	return plaintext, nil
}

func validateSubmission(input Submission) (Submission, string, *string, error) {
	input.Name = strings.TrimSpace(input.Name)
	input.Email = strings.TrimSpace(input.Email)
	input.ResearcherGPG = strings.TrimSpace(input.ResearcherGPG)
	input.Component = strings.TrimSpace(input.Component)
	input.Endpoint = strings.TrimSpace(input.Endpoint)
	input.Severity = strings.ToLower(strings.TrimSpace(input.Severity))
	input.Summary = strings.TrimSpace(input.Summary)
	input.Reproduction = strings.TrimSpace(input.Reproduction)
	input.Impact = strings.TrimSpace(input.Impact)
	input.SuggestedFix = strings.TrimSpace(input.SuggestedFix)
	input.CreditPreference = strings.ToLower(strings.TrimSpace(input.CreditPreference))
	input.CreditHandle = strings.TrimSpace(input.CreditHandle)

	for field, value := range map[string]string{
		"name": input.Name, "email": input.Email, "component": input.Component,
		"summary": input.Summary, "reproduction": input.Reproduction, "impact": input.Impact,
	} {
		if value == "" {
			return Submission{}, "", nil, fmt.Errorf("%s is required", field)
		}
	}
	if runeLength(input.Name) > 100 || runeLength(input.Email) > 254 {
		return Submission{}, "", nil, fmt.Errorf("name or email exceeds its maximum length")
	}
	parsedEmail, err := mail.ParseAddress(input.Email)
	if err != nil || parsedEmail.Address != input.Email || strings.ContainsAny(input.Email, "\r\n") {
		return Submission{}, "", nil, fmt.Errorf("email is invalid")
	}
	for field, limit := range map[string]int{
		"researcher_gpg": 16384, "component": 255, "endpoint": 2048, "severity": 16,
		"summary": 200, "reproduction": 10000, "impact": 5000, "suggested_fix": 5000,
		"credit_handle": 100,
	} {
		value := map[string]string{
			"researcher_gpg": input.ResearcherGPG, "component": input.Component, "endpoint": input.Endpoint,
			"severity": input.Severity, "summary": input.Summary, "reproduction": input.Reproduction,
			"impact": input.Impact, "suggested_fix": input.SuggestedFix, "credit_handle": input.CreditHandle,
		}[field]
		if runeLength(value) > limit {
			return Submission{}, "", nil, fmt.Errorf("%s exceeds its maximum length of %d", field, limit)
		}
	}
	if input.ResearcherGPG != "" && !validResearcherKeyReference(input.ResearcherGPG) {
		return Submission{}, "", nil, fmt.Errorf("researcher_gpg must be an HTTPS URL or an armored public key")
	}
	if !validSeverity(input.Severity) {
		return Submission{}, "", nil, fmt.Errorf("severity is invalid")
	}
	if input.DisclosureDays == 0 {
		input.DisclosureDays = 90
	}
	if input.DisclosureDays < 1 || input.DisclosureDays > 3650 {
		return Submission{}, "", nil, fmt.Errorf("disclosure_days must be between 1 and 3650")
	}
	if input.CreditPreference != "name" && input.CreditPreference != "handle" && input.CreditPreference != "no" && input.CreditPreference != "anonymous" {
		return Submission{}, "", nil, fmt.Errorf("credit_preference is invalid")
	}
	creditPref := input.CreditPreference
	var creditName *string
	switch creditPref {
	case "name":
		name := input.Name
		creditName = &name
	case "handle":
		if input.CreditHandle == "" {
			return Submission{}, "", nil, fmt.Errorf("credit_handle is required when credit_preference is handle")
		}
		name := input.CreditHandle
		creditName = &name
	case "anonymous":
		creditPref = "anon"
	}
	if !input.DisclosureAgreed {
		return Submission{}, "", nil, fmt.Errorf("coordinated disclosure agreement is required")
	}
	return input, creditPref, creditName, nil
}

func validSeverity(severity string) bool {
	switch severity {
	case "critical", "high", "medium", "low", "informational":
		return true
	default:
		return false
	}
}

func validReportStatus(status string) bool {
	switch status {
	case "received", "triaged", "confirmed", "patching", "disclosed", "wont_fix":
		return true
	default:
		return false
	}
}

func ValidReportStatus(status string) bool {
	return validReportStatus(strings.ToLower(strings.TrimSpace(status)))
}

func validResearcherKeyReference(value string) bool {
	if strings.HasPrefix(value, "-----BEGIN PGP PUBLIC KEY BLOCK-----") && strings.Contains(value, "-----END PGP PUBLIC KEY BLOCK-----") {
		return true
	}
	parsed, err := url.ParseRequestURI(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != ""
}

func runeLength(value string) int {
	return utf8.RuneCountInString(value)
}

type SQLRepository struct {
	ownerDB *database.Database
	dbType  string
}

// NewSQLRepositoryWithDatabase routes security-report access through its owning store.
func NewSQLRepositoryWithDatabase(db *database.Database) *SQLRepository {
	if db == nil {
		return &SQLRepository{}
	}
	return &SQLRepository{
		ownerDB: db,
		dbType:  db.GetType(),
	}
}

func (r *SQLRepository) writeTable(ctx context.Context, table string, fn func(*sql.Tx) error) error {
	if r.ownerDB == nil {
		return errors.New("security report database is unavailable")
	}
	return r.ownerDB.WriteForTable(ctx, table, fn)
}

func (r *SQLRepository) resolve(query string) (string, error) {
	query, err := database.ResolveSQLTableNames(r.dbType, query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(r.dbType, query), nil
}

func (r *SQLRepository) execForTable(ctx context.Context, table, query string, args ...any) (sql.Result, error) {
	query, err := r.resolve(query)
	if err != nil {
		return nil, err
	}
	var result sql.Result
	err = r.writeTable(ctx, table, func(tx *sql.Tx) error {
		var err error
		result, err = tx.ExecContext(ctx, query, args...)
		return err
	})
	return result, err
}

func (r *SQLRepository) query(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	if _, err := r.resolve(query); err != nil {
		return nil, err
	}
	if r.ownerDB == nil {
		return nil, errors.New("security report database is unavailable")
	}
	return r.ownerDB.Query(ctx, query, args...)
}

func (r *SQLRepository) queryRow(ctx context.Context, query string, args ...any) (*sql.Row, error) {
	if _, err := r.resolve(query); err != nil {
		return nil, err
	}
	if r.ownerDB == nil {
		return nil, errors.New("security report database is unavailable")
	}
	return r.ownerDB.QueryRow(ctx, query, args...), nil
}

func (r *SQLRepository) dateAsISO(column string) string {
	switch r.dbType {
	case "postgres", "postgresql":
		return "TO_CHAR(" + column + ", 'YYYY-MM-DD')"
	case "mysql", "mariadb":
		return "DATE_FORMAT(" + column + ", '%Y-%m-%d')"
	case "mssql", "sqlserver":
		return "CONVERT(VARCHAR(10), " + column + ", 23)"
	default:
		return "CAST(" + column + " AS TEXT)"
	}
}

func (r *SQLRepository) trueLiteral() string {
	if r.dbType == "mssql" || r.dbType == "sqlserver" {
		return "1"
	}
	return "TRUE"
}

func (r *SQLRepository) Create(ctx context.Context, report EncryptedReport) error {
	statement := `INSERT INTO security_reports
		(tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc, credit_pref, credit_name, researcher_language, researcher_comment, cve_requested, token_hash, created_at, updated_at)
		VALUES (?, ?, ?, ?, 'received', ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?)`
	if r.dbType == "postgres" || r.dbType == "postgresql" {
		statement = `INSERT INTO security_reports
			(tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc, credit_pref, credit_name, researcher_language, researcher_comment, cve_requested, token_hash, created_at, updated_at)
			VALUES ($1, $2, $3, $4, 'received', $5, $6, $7, $8, $9, $10, '', $11, $12, $13, $14)`
	}
	_, err := r.execForTable(ctx, "security_reports", statement, report.TrackingID, report.IDWindow, report.Severity, report.Component,
		report.BodyEncrypted, report.BodyAlgorithm, report.ContactEncrypted, report.CreditPreference, report.CreditName,
		report.ResearcherLanguage, report.CVERequested, report.TokenHash, report.CreatedAt, report.CreatedAt)
	return err
}

func (r *SQLRepository) List(ctx context.Context) ([]EncryptedReport, error) {
	rows, err := r.query(ctx, `SELECT tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc,
		credit_pref, credit_name, researcher_language, researcher_comment, cve_requested, created_at, updated_at
		FROM security_reports ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	var reports []EncryptedReport
	for rows.Next() {
		report, err := scanEncryptedReport(rows)
		if err != nil {
			return nil, err
		}
		reports = append(reports, report)
	}
	return reports, rows.Err()
}

func (r *SQLRepository) ListSummaries(ctx context.Context) ([]ReportSummary, error) {
	rows, err := r.query(ctx, `SELECT tracking_id, status, severity, component, created_at, updated_at FROM security_reports ORDER BY created_at DESC`)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	summaries := make([]ReportSummary, 0)
	for rows.Next() {
		var summary ReportSummary
		if err := rows.Scan(&summary.TrackingID, &summary.Status, &summary.Severity, &summary.Component, &summary.CreatedAt, &summary.UpdatedAt); err != nil {
			return nil, err
		}
		summaries = append(summaries, summary)
	}
	return summaries, rows.Err()
}

func (r *SQLRepository) Get(ctx context.Context, trackingID string) (EncryptedReport, error) {
	query := `SELECT tracking_id, id_window, severity, component, status, body_enc, body_alg, contact_enc,
		credit_pref, credit_name, researcher_language, researcher_comment, cve_requested, created_at, updated_at
		FROM security_reports WHERE tracking_id = ?`
	row, err := r.queryRow(ctx, query, trackingID)
	if err != nil {
		return EncryptedReport{}, err
	}
	return scanEncryptedReport(row)
}

func (r *SQLRepository) ListThanks(ctx context.Context) ([]ThankYou, error) {
	query := `SELECT COALESCE(NULLIF(handle, ''), credit), severity, ` + r.dateAsISO("disclosed_on") + ` FROM security_thanks WHERE visible = ` + r.trueLiteral() + ` ORDER BY disclosed_on DESC, credit ASC`
	rows, err := r.query(ctx, query)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	entries := make([]ThankYou, 0)
	for rows.Next() {
		var entry ThankYou
		if err := rows.Scan(&entry.Credit, &entry.Severity, &entry.Date); err != nil {
			return nil, err
		}
		if len(entry.Date) >= 4 {
			entry.Year = entry.Date[:4]
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (r *SQLRepository) ListAdminThanks(ctx context.Context, sortBy string) ([]AdminThankYou, error) {
	order := "disclosed_on DESC, credit ASC"
	if sortBy == "severity" {
		order = "CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 WHEN 'low' THEN 4 ELSE 5 END, disclosed_on DESC, credit ASC"
	}
	date := r.dateAsISO("disclosed_on")
	rows, err := r.query(ctx, `SELECT tracking_id, credit, COALESCE(handle, ''), visible, `+date+`, severity FROM security_thanks ORDER BY `+order)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rows.Close() }()
	entries := make([]AdminThankYou, 0)
	for rows.Next() {
		var entry AdminThankYou
		var disclosedDate string
		if err := rows.Scan(&entry.TrackingID, &entry.Credit, &entry.Handle, &entry.Visible, &disclosedDate, &entry.Severity); err != nil {
			return nil, err
		}
		entry.Date, err = time.Parse("2006-01-02", disclosedDate)
		if err != nil {
			return nil, fmt.Errorf("parse security acknowledgment date %q: %w", disclosedDate, err)
		}
		entries = append(entries, entry)
	}
	return entries, rows.Err()
}

func (r *SQLRepository) UpdateThanks(ctx context.Context, trackingID string, update ThankYouUpdate) error {
	var exists string
	lookup := `SELECT tracking_id FROM security_thanks WHERE tracking_id = ?`
	row, err := r.queryRow(ctx, lookup, trackingID)
	if err != nil {
		return err
	}
	if err := row.Scan(&exists); err != nil {
		return err
	}
	query := `UPDATE security_thanks SET credit = ?, handle = ?, visible = ? WHERE tracking_id = ?`
	var handle any
	if update.Handle != "" {
		handle = update.Handle
	}
	result, err := r.execForTable(ctx, "security_thanks", query, update.Credit, handle, update.Visible, trackingID)
	if err != nil {
		return err
	}
	if _, err := result.RowsAffected(); err != nil {
		return err
	}
	return nil
}

func (r *SQLRepository) ConsumeStatusToken(ctx context.Context, trackingID, token string, now time.Time) (ResearcherStatus, error) {
	var statusResult ResearcherStatus
	err := r.writeTable(ctx, "security_reports", func(tx *sql.Tx) error {
		dateExpression := `COALESCE(` + r.dateAsISO("disclosure_date") + `, '')`
		query := `SELECT token_hash, status, researcher_comment, ` + dateExpression + `, closed_at FROM security_reports WHERE tracking_id = ?`
		switch r.dbType {
		case "postgres", "postgresql":
			query = `SELECT token_hash, status, researcher_comment, ` + dateExpression + `, closed_at FROM security_reports WHERE tracking_id = $1 FOR UPDATE`
		case "mysql", "mariadb":
			query += ` FOR UPDATE`
		case "mssql", "sqlserver":
			query = `SELECT token_hash, status, researcher_comment, ` + dateExpression + `, closed_at FROM security_reports WITH (UPDLOCK, ROWLOCK) WHERE tracking_id = ?`
		}
		query, err := r.resolve(query)
		if err != nil {
			return err
		}
		var storedHash, status, comment, disclosureDate string
		var closedAt sql.NullTime
		if err := tx.QueryRowContext(ctx, query, trackingID).Scan(&storedHash, &status, &comment, &disclosureDate, &closedAt); err != nil {
			return err
		}
		providedHash := sha256.Sum256([]byte(token))
		storedHashBytes, err := hex.DecodeString(storedHash)
		if err != nil || len(storedHashBytes) != len(providedHash) || subtle.ConstantTimeCompare(storedHashBytes, providedHash[:]) != 1 {
			return sql.ErrNoRows
		}
		if closedAt.Valid && now.After(closedAt.Time.UTC().Add(30*24*time.Hour)) {
			return sql.ErrNoRows
		}
		usedOn := now.Format("2006-01-02")
		lastUseComparison := `token_last_used < ?`
		if r.dbType == "sqlite" || r.dbType == "sqlite3" {
			lastUseComparison = `date(token_last_used) < date(?)`
		}
		update := `UPDATE security_reports SET token_last_used = ? WHERE tracking_id = ? AND token_hash = ? AND (token_last_used IS NULL OR ` + lastUseComparison + `)`
		args := []any{usedOn, trackingID, storedHash, usedOn}
		if r.dbType == "postgres" || r.dbType == "postgresql" {
			update = `UPDATE security_reports SET token_last_used = $1 WHERE tracking_id = $2 AND token_hash = $3 AND (token_last_used IS NULL OR token_last_used < $4)`
		}
		update, err = r.resolve(update)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, update, args...)
		if err != nil {
			return err
		}
		affected, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if affected != 1 {
			return sql.ErrNoRows
		}
		statusResult = ResearcherStatus{Status: status, ResearcherComment: comment, DisclosureDate: disclosureDate}
		return nil
	})
	if err != nil {
		return ResearcherStatus{}, err
	}
	return statusResult, nil
}

func (r *SQLRepository) RotateStatusToken(ctx context.Context, trackingID, tokenHash string) error {
	query := `UPDATE security_reports SET token_hash = ?, token_last_used = NULL WHERE tracking_id = ?`
	result, err := r.execForTable(ctx, "security_reports", query, tokenHash, trackingID)
	if err != nil {
		return fmt.Errorf("rotate researcher status token: %w", err)
	}
	changed, err := result.RowsAffected()
	if err != nil {
		return err
	}
	if changed != 1 {
		return sql.ErrNoRows
	}
	return nil
}

func (r *SQLRepository) Update(ctx context.Context, trackingID string, update ReportUpdate) (string, error) {
	var oldStatus string
	err := r.writeTable(ctx, "security_reports", func(tx *sql.Tx) error {
		selectQuery := `SELECT status, credit_pref, credit_name FROM security_reports WHERE tracking_id = ?`
		switch r.dbType {
		case "postgres", "postgresql":
			selectQuery = `SELECT status, credit_pref, credit_name FROM security_reports WHERE tracking_id = $1 FOR UPDATE`
		case "mysql", "mariadb":
			selectQuery += ` FOR UPDATE`
		case "mssql", "sqlserver":
			selectQuery = `SELECT status, credit_pref, credit_name FROM security_reports WITH (UPDLOCK, ROWLOCK) WHERE tracking_id = ?`
		}
		var creditPreference string
		var creditName sql.NullString
		selectQuery, err := r.resolve(selectQuery)
		if err != nil {
			return err
		}
		if err := tx.QueryRowContext(ctx, selectQuery, trackingID).Scan(&oldStatus, &creditPreference, &creditName); err != nil {
			return err
		}
		if oldStatus == "disclosed" || oldStatus == "wont_fix" {
			return fmt.Errorf("closed security reports cannot be changed")
		}
		oldOrder, newOrder := reportStatusOrder(oldStatus), reportStatusOrder(update.Status)
		if update.Status != "wont_fix" && newOrder < oldOrder {
			return fmt.Errorf("report status cannot move backward")
		}
		if update.Status == oldStatus && oldOrder < 0 {
			return fmt.Errorf("stored report status is invalid")
		}
		var disclosureDate any
		if update.DisclosureDate != "" {
			disclosureDate = update.DisclosureDate
		}
		now := time.Now().UTC()
		var closedAt any
		if update.Status == "disclosed" || update.Status == "wont_fix" {
			closedAt = now
		}
		query := `UPDATE security_reports SET status = ?, severity = ?, researcher_comment = ?, disclosure_date = ?, updated_at = ?, closed_at = ? WHERE tracking_id = ? AND status = ?`
		query, err = r.resolve(query)
		if err != nil {
			return err
		}
		result, err := tx.ExecContext(ctx, query, update.Status, update.Severity, update.ResearcherComment, disclosureDate, now, closedAt, trackingID, oldStatus)
		if err != nil {
			return err
		}
		updated, err := result.RowsAffected()
		if err != nil {
			return err
		}
		if updated != 1 {
			return fmt.Errorf("security report changed concurrently")
		}
		if update.Status == "disclosed" && creditPreference != "no" {
			credit := ""
			if creditPreference == "anon" {
				countQuery, err := r.resolve(`SELECT COUNT(*) FROM security_thanks WHERE credit LIKE ?`)
				if err != nil {
					return err
				}
				var count int
				if err := tx.QueryRowContext(ctx, countQuery, "Anonymous Researcher #%").Scan(&count); err != nil {
					return err
				}
				credit = fmt.Sprintf("Anonymous Researcher #%d", count+1)
			} else if creditName.Valid {
				credit = creditName.String
			}
			if credit != "" {
				var handle any
				if creditPreference == "handle" {
					handle = credit
				}
				insert := `INSERT INTO security_thanks (tracking_id, credit, handle, severity, disclosed_on) VALUES (?, ?, ?, ?, ?)`
				switch r.dbType {
				case "sqlite":
					insert = `INSERT OR IGNORE INTO security_thanks (tracking_id, credit, handle, severity, disclosed_on) VALUES (?, ?, ?, ?, ?)`
				case "postgres", "postgresql":
					insert = `INSERT INTO security_thanks (tracking_id, credit, handle, severity, disclosed_on) VALUES ($1, $2, $3, $4, $5) ON CONFLICT (tracking_id) DO NOTHING`
				case "mysql", "mariadb":
					insert = `INSERT IGNORE INTO security_thanks (tracking_id, credit, handle, severity, disclosed_on) VALUES (?, ?, ?, ?, ?)`
				case "mssql", "sqlserver":
					insert = `IF NOT EXISTS (SELECT 1 FROM security_thanks WHERE tracking_id = ?) INSERT INTO security_thanks (tracking_id, credit, handle, severity, disclosed_on) VALUES (?, ?, ?, ?, ?)`
				}
				insert, err = r.resolve(insert)
				if err != nil {
					return err
				}
				if _, err := tx.ExecContext(ctx, insert, trackingID, credit, handle, update.Severity, now.Format("2006-01-02")); err != nil {
					return err
				}
			}
		}
		return nil
	})
	return oldStatus, err
}

func reportStatusOrder(status string) int {
	switch status {
	case "received":
		return 0
	case "triaged":
		return 1
	case "confirmed":
		return 2
	case "patching":
		return 3
	case "disclosed":
		return 4
	default:
		return -1
	}
}

type rowScanner interface {
	Scan(...any) error
}

func scanEncryptedReport(row rowScanner) (EncryptedReport, error) {
	var report EncryptedReport
	var creditName sql.NullString
	if err := row.Scan(
		&report.TrackingID, &report.IDWindow, &report.Severity, &report.Component, &report.Status,
		&report.BodyEncrypted, &report.BodyAlgorithm, &report.ContactEncrypted, &report.CreditPreference,
		&creditName, &report.ResearcherLanguage, &report.ResearcherComment, &report.CVERequested, &report.CreatedAt, &report.UpdatedAt,
	); err != nil {
		return EncryptedReport{}, err
	}
	if creditName.Valid {
		report.CreditName = &creditName.String
	}
	return report, nil
}
