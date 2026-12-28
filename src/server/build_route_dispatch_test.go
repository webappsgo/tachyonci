package server

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestBuildSubroutesRejectUnknownPathsAndMethods(t *testing.T) {
	srv := &Server{config: &config.Config{Server: config.ServerSettings{APIVersion: "v1"}}}
	for _, test := range []struct {
		method string
		path   string
		want   int
	}{
		{http.MethodGet, "/api/v1/builds/42/unknown", http.StatusNotFound},
		{http.MethodGet, "/api/v1/builds/42/logs/extra", http.StatusNotFound},
		{http.MethodPost, "/api/v1/builds/42/logs", http.StatusMethodNotAllowed},
		{http.MethodGet, "/api/v1/builds/42/cancel", http.StatusMethodNotAllowed},
	} {
		recorder := httptest.NewRecorder()
		request := httptest.NewRequest(test.method, test.path, nil)
		srv.handleBuildSubroutes(recorder, request)
		if recorder.Code != test.want {
			t.Errorf("%s %s status = %d, want %d", test.method, test.path, recorder.Code, test.want)
		}
	}
}
