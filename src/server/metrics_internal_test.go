package server

import (
	"encoding/json"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestGrafanaDashboardUsesProjectMetricPrefix(t *testing.T) {
	data, err := json.Marshal(grafanaDashboard())
	if err != nil {
		t.Fatal(err)
	}
	serialized := string(data)
	if strings.Contains(serialized, "casci_") {
		t.Fatalf("dashboard contains the old metric prefix: %s", serialized)
	}
	if !strings.Contains(serialized, "tachyonci_api_requests_total") {
		t.Fatalf("dashboard does not use the project metric prefix: %s", serialized)
	}
	if !strings.Contains(serialized, `"schemaVersion":42`) || !strings.Contains(serialized, `"type":"gauge"`) || !strings.Contains(serialized, `"type":"stat"`) {
		t.Fatalf("dashboard does not use the supported Grafana panel model: %s", serialized)
	}
}

func TestLokiMetricsReturnsOnlyDeliveryStatus(t *testing.T) {
	recorder := httptest.NewRecorder()
	(&Server{}).serveLokiMetrics(recorder, httptest.NewRequest("GET", "/server/metrics/loki", nil))
	if recorder.Header().Get("Content-Type") != "application/json; charset=utf-8" {
		t.Fatalf("Content-Type = %q", recorder.Header().Get("Content-Type"))
	}
	var response map[string]json.RawMessage
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	want := []string{"enabled", "state", "queue_depth", "last_success_at", "last_failure_code"}
	if len(response) != len(want) {
		t.Fatalf("status contains unexpected fields: %s", recorder.Body.String())
	}
	for _, key := range want {
		if _, ok := response[key]; !ok {
			t.Errorf("status is missing %q: %s", key, recorder.Body.String())
		}
	}
	if string(response["state"]) != `"disabled"` || string(response["queue_depth"]) != "0" {
		t.Fatalf("unconfigured Loki status = %s", recorder.Body.String())
	}
}
