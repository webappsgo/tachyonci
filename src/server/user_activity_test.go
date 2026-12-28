package server

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/database"
	users "github.com/webappsgo/tachyonci/src/user"
)

func TestUserActivityRecordsLoginsAndDailyAPIRequestCounts(t *testing.T) {
	srv := newRouterIntegrationServer(t)
	user, err := srv.userService.Register(context.Background(), &users.CreateUserRequest{
		Username: "activity-user", Email: "activity-user@example.test", Password: "correct-horse-battery",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := srv.recordUserLoginActivity(context.Background(), user.ID, "success"); err != nil {
		t.Fatal(err)
	}
	if err := srv.recordUserLoginActivity(context.Background(), user.ID, "failure"); err != nil {
		t.Fatal(err)
	}
	next := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusForbidden)
	})
	request := httptest.NewRequest(http.MethodGet, "http://tachyonci.test/api/v1/users", nil)
	request = request.WithContext(context.WithValue(request.Context(), users.UserContextKey, user))
	response := httptest.NewRecorder()
	srv.userActivityMiddleware(next).ServeHTTP(response, request)
	if response.Code != http.StatusForbidden {
		t.Fatalf("API response status = %d, want 403", response.Code)
	}
	logins, counts, err := srv.userActivitySummary(context.Background(), user.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(logins) != 2 || logins[0].Result != "failure" || logins[1].Result != "success" {
		t.Fatalf("login history = %+v", logins)
	}
	if len(counts) != 30 || counts[29].Requests != 1 {
		t.Fatalf("daily API request counts = %+v", counts)
	}
	var eventCount int
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM user_activity WHERE user_id = ?`, user.ID).Scan(&eventCount)
	}); err != nil {
		t.Fatal(err)
	}
	if eventCount != 2 {
		t.Fatalf("login event count = %d, want 2", eventCount)
	}
	oldEvent := time.Now().UTC().Add(-91 * 24 * time.Hour).Unix()
	oldDate := time.Now().UTC().AddDate(-14, 0, 0).Format("2006-01-02")
	if _, err := srv.db.Exec(context.Background(), `INSERT INTO user_activity (user_id, event_type, created_at, result) VALUES (?, 'login', ?, 'failure')`, user.ID, oldEvent); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(context.Background(), `INSERT INTO user_api_daily_counts (user_id, activity_date, request_count) VALUES (?, ?, 9)`, user.ID, oldDate); err != nil {
		t.Fatal(err)
	}
	if _, err := srv.db.Exec(context.Background(), `INSERT INTO user_notifications (user_id, type, title, created_at) VALUES (?, 'test', 'expired notification', datetime('now', '-31 days'))`, user.ID); err != nil {
		t.Fatal(err)
	}
	if err := srv.ScheduledSecurityCleanup(context.Background()); err != nil {
		t.Fatalf("run activity retention cleanup: %v", err)
	}
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM user_activity WHERE user_id = ? AND created_at = ?`, user.ID, oldEvent).Scan(&eventCount)
	}); err != nil {
		t.Fatal(err)
	}
	if eventCount != 0 {
		t.Fatalf("expired activity events remain: %d", eventCount)
	}
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM user_api_daily_counts WHERE user_id = ? AND activity_date = ?`, user.ID, oldDate).Scan(&eventCount)
	}); err != nil {
		t.Fatal(err)
	}
	if eventCount != 0 {
		t.Fatalf("expired daily API aggregates remain: %d", eventCount)
	}
	if err := srv.db.Read(context.Background(), func(q database.ReadQuerier) error {
		return q.QueryRow(`SELECT COUNT(*) FROM user_notifications WHERE user_id = ? AND title = 'expired notification'`, user.ID).Scan(&eventCount)
	}); err != nil {
		t.Fatal(err)
	}
	if eventCount != 0 {
		t.Fatalf("expired notifications remain: %d", eventCount)
	}
}
