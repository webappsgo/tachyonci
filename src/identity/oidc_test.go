package identity

import (
	"encoding/json"
	"strconv"
	"testing"
	"time"
)

func TestOIDCTokenTimeValidationAppliesSymmetricClockSkew(t *testing.T) {
	now := time.Now()
	if err := validateOIDCTime(now.Add(-time.Minute), now.Add(time.Minute), nil, 2*time.Minute); err != nil {
		t.Fatalf("token within configured clock skew was rejected: %v", err)
	}
	if err := validateOIDCTime(now.Add(-3*time.Minute), now, nil, 2*time.Minute); err == nil {
		t.Fatal("expired ID token outside configured clock skew was accepted")
	}
	if err := validateOIDCTime(now.Add(time.Minute), now.Add(3*time.Minute), nil, 2*time.Minute); err == nil {
		t.Fatal("ID token issued in the future outside configured clock skew was accepted")
	}
	futureNotBefore := json.Number(strconv.FormatInt(time.Now().Add(3*time.Minute).Unix(), 10))
	if err := validateOIDCTime(now.Add(time.Hour), now, &futureNotBefore, 2*time.Minute); err == nil {
		t.Fatal("ID token not-before claim outside configured clock skew was accepted")
	}
}
