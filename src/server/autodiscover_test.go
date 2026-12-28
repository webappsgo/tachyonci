package server

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"reflect"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
)

func TestAutodiscoverPublishesOnlyTheDefinedPublicContract(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		Domain: "reference.example", URLDomains: []string{"backup.example.test"}, APIVersion: "v2",
		Update: config.UpdateConfig{CLIMinVersion: "2.1.0", AgentMinVersion: "3.2.0"},
	}}}
	request := httptest.NewRequest(http.MethodGet, "https://primary.example.test/api/autodiscover", nil)
	request.Host = "primary.example.test"
	recorder := httptest.NewRecorder()
	server.handleAutodiscover(recorder, request)
	if recorder.Code != http.StatusOK {
		t.Fatalf("GET /api/autodiscover status = %d: %s", recorder.Code, recorder.Body.String())
	}
	var response struct {
		OK   bool `json:"ok"`
		Data struct {
			API struct {
				CurrentVersion string `json:"current_version"`
			} `json:"api"`
			Name            string         `json:"name"`
			Version         string         `json:"version"`
			URLs            []string       `json:"urls"`
			CLIVersions     map[string]any `json:"cli_versions"`
			CLIMinVersion   string         `json:"cli_min_version"`
			AgentVersions   map[string]any `json:"agent_versions"`
			AgentMinVersion string         `json:"agent_min_version"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode autodiscover response: %v", err)
	}
	if !response.OK || response.Data.API.CurrentVersion != "v2" || response.Data.Name != "tachyonci" || response.Data.Version != config.Version() {
		t.Fatalf("autodiscover identity = %+v", response)
	}
	if !reflect.DeepEqual(response.Data.URLs, []string{"https://backup.example.test"}) {
		t.Fatalf("autodiscover URLs = %v", response.Data.URLs)
	}
	if response.Data.CLIMinVersion != "2.1.0" || response.Data.AgentMinVersion != "3.2.0" || response.Data.CLIVersions == nil || response.Data.AgentVersions == nil {
		t.Fatalf("autodiscover update metadata = %+v", response.Data)
	}
	for _, forbidden := range []string{"admin_path", "password", "token", "primary\":", "cluster"} {
		if contains(recorder.Body.String(), forbidden) {
			t.Errorf("autodiscover exposed forbidden field %q", forbidden)
		}
	}
}

func TestAutodiscoverRejectsUnsupportedMethodsAndPrivateHosts(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{APIVersion: "v1"}}}
	recorder := httptest.NewRecorder()
	server.handleAutodiscover(recorder, httptest.NewRequest(http.MethodPost, "/api/autodiscover", nil))
	if recorder.Code != http.StatusMethodNotAllowed || recorder.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST /api/autodiscover response = (%d, %q)", recorder.Code, recorder.Header().Get("Allow"))
	}

	recorder = httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodGet, "http://127.0.0.1/api/autodiscover", nil)
	server.handleAutodiscover(recorder, request)
	var response struct {
		Data struct {
			URLs []string `json:"urls"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode private-host autodiscover response: %v", err)
	}
	if len(response.Data.URLs) != 0 {
		t.Fatalf("autodiscover published a private origin: %v", response.Data.URLs)
	}

	request = httptest.NewRequest(http.MethodGet, "http://service.onion/api/autodiscover", nil)
	request = request.WithContext(context.WithValue(request.Context(), overlayRequestContextKey{}, overlayRequestInfo{kind: overlayRequestTor, hostname: "service.onion"}))
	response = struct {
		Data struct {
			URLs []string `json:"urls"`
		} `json:"data"`
	}{}
	recorder = httptest.NewRecorder()
	server.handleAutodiscover(recorder, request)
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode Tor autodiscover response: %v", err)
	}
	if len(response.Data.URLs) != 0 {
		t.Fatalf("Tor autodiscover published clearnet URLs: %v", response.Data.URLs)
	}
}

func TestAPIRootMatchesAutodiscoverAndSupportsHead(t *testing.T) {
	server := &Server{config: &config.Config{Server: config.ServerSettings{
		APIVersion: "v2", URLDomains: []string{"backup.example.test"},
	}}}
	rootRequest := httptest.NewRequest(http.MethodGet, "https://primary.example.test/api/v2", nil)
	rootRequest.Host = "primary.example.test"
	rootResponse := httptest.NewRecorder()
	server.handleAPIRoot(rootResponse, rootRequest)
	discoveryRequest := httptest.NewRequest(http.MethodGet, "https://primary.example.test/api/autodiscover", nil)
	discoveryRequest.Host = "primary.example.test"
	discoveryResponse := httptest.NewRecorder()
	server.handleAutodiscover(discoveryResponse, discoveryRequest)
	if rootResponse.Code != http.StatusOK || rootResponse.Body.String() != discoveryResponse.Body.String() {
		t.Fatalf("API root did not match autodiscover: root=%d %q discovery=%d %q", rootResponse.Code, rootResponse.Body.String(), discoveryResponse.Code, discoveryResponse.Body.String())
	}

	for _, handler := range []struct {
		name string
		call func(http.ResponseWriter, *http.Request)
	}{
		{name: "API root", call: server.handleAPIRoot},
		{name: "autodiscover", call: server.handleAutodiscover},
	} {
		request := httptest.NewRequest(http.MethodHead, "https://primary.example.test/api/v2", nil)
		if handler.name == "autodiscover" {
			request = httptest.NewRequest(http.MethodHead, "https://primary.example.test/api/autodiscover", nil)
		}
		request.Host = "primary.example.test"
		response := httptest.NewRecorder()
		handler.call(response, request)
		if response.Code != http.StatusOK || response.Body.Len() != 0 {
			t.Errorf("HEAD %s response = %d body=%q", handler.name, response.Code, response.Body.String())
		}
		if response.Header().Get("Content-Type") != rootResponse.Header().Get("Content-Type") || response.Header().Get("Content-Length") != rootResponse.Header().Get("Content-Length") {
			t.Errorf("HEAD %s headers content-type/length = %q/%q, want %q/%q", handler.name, response.Header().Get("Content-Type"), response.Header().Get("Content-Length"), rootResponse.Header().Get("Content-Type"), rootResponse.Header().Get("Content-Length"))
		}
	}

	methodResponse := httptest.NewRecorder()
	server.handleAPIRoot(methodResponse, httptest.NewRequest(http.MethodPost, "/api/v2", nil))
	if methodResponse.Code != http.StatusMethodNotAllowed || methodResponse.Header().Get("Allow") != "GET, HEAD" {
		t.Fatalf("POST API root response = (%d, %q)", methodResponse.Code, methodResponse.Header().Get("Allow"))
	}

	slashResponse := httptest.NewRecorder()
	server.handleAPIRoot(slashResponse, httptest.NewRequest(http.MethodGet, "/api/v2/", nil))
	if slashResponse.Code != http.StatusNotFound {
		t.Fatalf("trailing slash reached API root handler: status=%d", slashResponse.Code)
	}
}
