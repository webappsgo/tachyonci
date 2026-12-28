package captcha

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
)

const challengeLifetime = 10 * time.Minute

var ErrUnavailable = errors.New("captcha storage is unavailable")

// Challenge is a plain-text arithmetic prompt suitable for no-JavaScript clients.
type Challenge struct {
	ID       string
	Question string
}

// Service issues and consumes one-time arithmetic challenges.
type Service struct {
	db     *database.Database
	dbType string
}

func NewService(db *database.Database, dbType string) *Service {
	return &Service{db: db, dbType: strings.ToLower(dbType)}
}

func (s *Service) Issue(ctx context.Context, now time.Time) (Challenge, error) {
	if s == nil || s.db == nil {
		return Challenge{}, ErrUnavailable
	}
	left, err := randomNumber(1, 20)
	if err != nil {
		return Challenge{}, fmt.Errorf("generate captcha question: %w", err)
	}
	right, err := randomNumber(1, 20)
	if err != nil {
		return Challenge{}, fmt.Errorf("generate captcha question: %w", err)
	}
	operator, err := randomNumber(0, 1)
	if err != nil {
		return Challenge{}, fmt.Errorf("generate captcha question: %w", err)
	}
	symbol := "+"
	answer := left + right
	if operator == 1 {
		if right > left {
			left, right = right, left
		}
		symbol = "-"
		answer = left - right
	}
	idBytes := make([]byte, 16)
	if _, err := rand.Read(idBytes); err != nil {
		return Challenge{}, fmt.Errorf("generate captcha id: %w", err)
	}
	id := hex.EncodeToString(idBytes)
	answerHash := hashAnswer(id, fmt.Sprint(answer))
	cleanupQuery, err := s.resolve(`DELETE FROM captcha_challenges WHERE expires_at <= ?`)
	if err != nil {
		return Challenge{}, fmt.Errorf("resolve expired captcha cleanup: %w", err)
	}
	insertQuery, err := s.resolve(`INSERT INTO captcha_challenges (id, answer_hash, expires_at) VALUES (?, ?, ?)`)
	if err != nil {
		return Challenge{}, fmt.Errorf("resolve captcha challenge insert: %w", err)
	}
	if err := s.db.WriteForTable(ctx, "captcha_challenges", func(tx *sql.Tx) error {
		if _, err := tx.ExecContext(ctx, cleanupQuery, now.UTC()); err != nil {
			return fmt.Errorf("clean expired captcha challenges: %w", err)
		}
		if _, err := tx.ExecContext(ctx, insertQuery, id, answerHash, now.UTC().Add(challengeLifetime)); err != nil {
			return fmt.Errorf("store captcha challenge: %w", err)
		}
		return nil
	}); err != nil {
		return Challenge{}, fmt.Errorf("store captcha challenge: %w", err)
	}
	return Challenge{ID: id, Question: fmt.Sprintf("What is %d %s %d?", left, symbol, right)}, nil
}

// Verify consumes a challenge whether its answer is right or wrong.
func (s *Service) Verify(ctx context.Context, id, answer string, now time.Time) (bool, error) {
	if s == nil || s.db == nil {
		return false, ErrUnavailable
	}
	id = strings.TrimSpace(id)
	answer = strings.TrimSpace(answer)
	if len(id) != 32 || answer == "" {
		return false, nil
	}
	var expected string
	var expiresAt time.Time
	selectQuery, err := s.resolve(`SELECT answer_hash, expires_at FROM captcha_challenges WHERE id = ?`)
	if err != nil {
		return false, fmt.Errorf("resolve captcha challenge lookup: %w", err)
	}
	deleteQuery, err := s.resolve(`DELETE FROM captcha_challenges WHERE id = ?`)
	if err != nil {
		return false, fmt.Errorf("resolve captcha challenge delete: %w", err)
	}
	found := false
	if err := s.db.WriteForTable(ctx, "captcha_challenges", func(tx *sql.Tx) error {
		if err := tx.QueryRowContext(ctx, selectQuery, id).Scan(&expected, &expiresAt); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil
			}
			return fmt.Errorf("load captcha challenge: %w", err)
		}
		found = true
		if _, err := tx.ExecContext(ctx, deleteQuery, id); err != nil {
			return fmt.Errorf("consume captcha challenge: %w", err)
		}
		return nil
	}); err != nil {
		return false, fmt.Errorf("verify captcha challenge: %w", err)
	}
	if !found || !expiresAt.After(now) {
		return false, nil
	}
	provided := hashAnswer(id, answer)
	return subtle.ConstantTimeCompare([]byte(expected), []byte(provided)) == 1, nil
}

func (s *Service) resolve(query string) (string, error) {
	resolved, err := database.ResolveSQLTableNames(s.db.GetType(), query)
	if err != nil {
		return "", err
	}
	return database.BindSQLPlaceholders(s.dbType, resolved), nil
}

// VerifyProvider checks a Google reCAPTCHA v2 or hCaptcha token. Provider
// failures are returned as errors so callers can fail closed and ask for retry.
func VerifyProvider(ctx context.Context, provider, secret, token, remoteIP string) (bool, error) {
	return verifyProviderWithClient(ctx, provider, secret, token, remoteIP, &http.Client{Timeout: 5 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }})
}

func verifyProviderWithClient(ctx context.Context, provider, secret, token, remoteIP string, client *http.Client) (bool, error) {
	if token == "" || secret == "" {
		return false, nil
	}
	endpoint := ""
	form := url.Values{"secret": {secret}, "response": {token}}
	switch provider {
	case "recaptcha":
		endpoint = "https://www.google.com/recaptcha/api/siteverify"
		if remoteIP != "" {
			form.Set("remoteip", remoteIP)
		}
	case "hcaptcha":
		endpoint = "https://api.hcaptcha.com/siteverify"
	default:
		return false, fmt.Errorf("unsupported CAPTCHA provider")
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewBufferString(form.Encode()))
	if err != nil {
		return false, err
	}
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.Do(request)
	if err != nil {
		return false, fmt.Errorf("verify CAPTCHA provider: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		return false, fmt.Errorf("CAPTCHA provider returned status %d", response.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(response.Body, (64<<10)+1))
	if err != nil {
		return false, fmt.Errorf("read CAPTCHA provider response: %w", err)
	}
	if len(body) > 64<<10 {
		return false, fmt.Errorf("CAPTCHA provider response is too large")
	}
	var result struct {
		Success bool `json:"success"`
	}
	if err := json.Unmarshal(body, &result); err != nil {
		return false, fmt.Errorf("decode CAPTCHA provider response: %w", err)
	}
	return result.Success, nil
}

func hashAnswer(id, answer string) string {
	digest := sha256.Sum256([]byte(id + "\x00" + answer))
	return hex.EncodeToString(digest[:])
}

func randomNumber(minimum, maximum int64) (int64, error) {
	value, err := rand.Int(rand.Reader, big.NewInt(maximum-minimum+1))
	if err != nil {
		return 0, err
	}
	return minimum + value.Int64(), nil
}
