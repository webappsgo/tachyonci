package node

import (
	"database/sql"
	"errors"
	"strings"
	"testing"
	"time"
)

type nodeValuesScanner struct {
	values []any
	err    error
}

func (s nodeValuesScanner) Scan(destinations ...any) error {
	if s.err != nil {
		return s.err
	}
	if len(s.values) != len(destinations) {
		return errors.New("scan value count mismatch")
	}
	for index, value := range s.values {
		switch destination := destinations[index].(type) {
		case *string:
			if value == nil {
				*destination = ""
				continue
			}
			text, ok := value.(string)
			if !ok {
				return errors.New("invalid string scan value")
			}
			*destination = text
		case *time.Time:
			date, ok := value.(time.Time)
			if !ok {
				return errors.New("invalid time scan value")
			}
			*destination = date
		case *sql.NullTime:
			date, ok := value.(time.Time)
			if value == nil {
				*destination = sql.NullTime{}
			} else if !ok {
				return errors.New("invalid nullable time scan value")
			} else {
				*destination = sql.NullTime{Time: date, Valid: true}
			}
		case *sql.NullInt64:
			number, ok := value.(int64)
			if value == nil {
				*destination = sql.NullInt64{}
			} else if !ok {
				return errors.New("invalid nullable integer scan value")
			} else {
				*destination = sql.NullInt64{Int64: number, Valid: true}
			}
		case *int64:
			number, ok := value.(int64)
			if !ok {
				return errors.New("invalid integer scan value")
			}
			*destination = number
		case *sql.NullString:
			text, ok := value.(string)
			if value == nil {
				*destination = sql.NullString{}
			} else if !ok {
				return errors.New("invalid nullable string scan value")
			} else {
				*destination = sql.NullString{String: text, Valid: true}
			}
		case *[]byte:
			data, ok := value.([]byte)
			if value == nil {
				*destination = nil
			} else if !ok {
				return errors.New("invalid byte scan value")
			} else {
				*destination = data
			}
		default:
			return errors.New("unsupported scan destination")
		}
	}
	return nil
}

func TestNodeRepositoryScanNodeDecodesNullableClusterState(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	values := nodeValuesScanner{values: []any{
		"worker-1", "worker.example.test", "192.0.2.5", "https://worker.example.test", "1.2.3", "abc123",
		"healthy", now, now.Add(-time.Hour), int64(3600), []byte(`{"cpu":4}`), int64(2), int64(3), nil, int64(4), now.Add(-time.Minute),
	}}
	node, err := scanNode(values)
	if err != nil {
		t.Fatal(err)
	}
	if node.ID != "worker-1" || node.Hostname != "worker.example.test" || node.Status != "healthy" || !node.LastHeartbeat.Equal(now) || !node.JoinedAt.Equal(now.Add(-time.Hour)) {
		t.Fatalf("scanned node identity/state = %+v", node)
	}
	if node.InstallationSecretVersion != 2 || node.ServerSecurityEncryptionKeyVersion != 3 || node.CookieSigningKeyVersion != 0 || node.CSRFTokenSecretVersion != 4 || !node.LearnedOriginsVersion.Equal(now.Add(-time.Minute)) {
		t.Fatalf("scanned node secret/origin versions = %+v", node)
	}
	if node.UptimeSeconds != 3600 {
		t.Fatalf("scanned node uptime = %d, want 3600", node.UptimeSeconds)
	}
	if node.SystemInfo["cpu"] != float64(4) {
		t.Fatalf("system_info = %#v", node.SystemInfo)
	}
	if _, err := scanNode(nodeValuesScanner{err: errors.New("database scan failed")}); err == nil {
		t.Fatal("scanNode() ignored the scanner error")
	}
	values.values[10] = []byte("{")
	if _, err := scanNode(values); err == nil || !strings.Contains(err.Error(), "decode node system info") {
		t.Fatalf("invalid system_info error = %v", err)
	}
}

func TestNodeRepositoryScanJoinTokenPreservesUseAndLockout(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	values := nodeValuesScanner{values: []any{
		"token-id", "worker.example.test", "build worker", "admin-1", "primary-1", now.Add(-time.Minute), now.Add(14 * time.Minute), now, "worker-1", now.Add(90 * 24 * time.Hour),
	}}
	token, err := scanJoinToken(values)
	if err != nil {
		t.Fatal(err)
	}
	if token.ID != "token-id" || token.Hostname != "worker.example.test" || token.CreatedBy != "admin-1" || token.CreatedOn != "primary-1" || token.UsedBy != "worker-1" || token.UsedAt == nil || !token.UsedAt.Equal(now) || token.LockoutUntil == nil || !token.LockoutUntil.Equal(now.Add(90*24*time.Hour)) {
		t.Fatalf("scanned join token = %+v", token)
	}
	values.values[7], values.values[8], values.values[9] = nil, nil, nil
	token, err = scanJoinToken(values)
	if err != nil || token.UsedAt != nil || token.UsedBy != "" || token.LockoutUntil != nil {
		t.Fatalf("unused join-token state = %+v, %v", token, err)
	}
}

func TestNodeJoinTokenHashFormatAndSQLContract(t *testing.T) {
	token := "node_0123456789abcdefghijklmnopqrstuv"
	hash := hashJoinToken(token)
	if len(hash) != 64 || hash == token || strings.Contains(hash, "node_") {
		t.Fatalf("hashJoinToken() = %q", hash)
	}
	if !validJoinTokenFormat(token) {
		t.Fatal("valid 32-character base62 join token was rejected")
	}
	for _, invalid := range []string{"", token + "x", "node_0123456789abcdefghijklmnopqrstu!", "node_0123456789abcdefghijklmnopqrstu"} {
		if validJoinTokenFormat(invalid) {
			t.Errorf("validJoinTokenFormat(%q) accepted malformed token", invalid)
		}
	}
	query, err := resolveQuery("postgres", "SELECT id FROM nodes WHERE id = ?")
	if err != nil || query != "SELECT id FROM srv_nodes WHERE id = $1" {
		t.Fatalf("resolved node query = %q, %v", query, err)
	}
}

func TestNodeTokenDeliveryIsOneUseAndExpires(t *testing.T) {
	service, _ := newNodeTestService(t)
	service.tokenDeliveries = map[string]tokenDelivery{
		"live":    {value: "node_secret", expiresAt: time.Now().Add(time.Minute)},
		"expired": {value: "node_old", expiresAt: time.Now().Add(-time.Second)},
	}
	if value, ok := service.ConsumeTokenDelivery("live"); !ok || value != "node_secret" {
		t.Fatalf("live delivery = %q, %t", value, ok)
	}
	if value, ok := service.ConsumeTokenDelivery("live"); ok || value != "" {
		t.Fatalf("consumed delivery was reusable: %q, %t", value, ok)
	}
	if value, ok := service.ConsumeTokenDelivery("expired"); ok || value != "" {
		t.Fatalf("expired delivery was revealed: %q, %t", value, ok)
	}
	if _, err := service.CreateTokenDelivery("not-a-join-token"); err == nil {
		t.Fatal("CreateTokenDelivery() accepted malformed token")
	}
}
