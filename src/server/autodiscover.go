package server

import (
	"bytes"
	"encoding/json"
	"net"
	"net/http"
	"net/url"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/graphql"
	"github.com/webappsgo/tachyonci/src/paths"
)

type autodiscoverResponse struct {
	OK   bool             `json:"ok"`
	Data autodiscoverData `json:"data,omitempty"`
	Err  string           `json:"error,omitempty"`
	Msg  string           `json:"message,omitempty"`
}

type autodiscoverData struct {
	API             autodiscoverAPI          `json:"api"`
	Name            string                   `json:"name"`
	Version         string                   `json:"version"`
	URLs            []string                 `json:"urls"`
	Onion           string                   `json:"onion,omitempty"`
	I2P             string                   `json:"i2p,omitempty"`
	CLIVersions     map[string]binaryRelease `json:"cli_versions"`
	CLIMinVersion   string                   `json:"cli_min_version"`
	AgentVersions   map[string]binaryRelease `json:"agent_versions"`
	AgentMinVersion string                   `json:"agent_min_version"`
}

type autodiscoverAPI struct {
	CurrentVersion string `json:"current_version"`
}

func graphQLAutodiscoverData(data autodiscoverData) *graphql.Autodiscover {
	toEntries := func(releases map[string]binaryRelease) []*graphql.BinaryVersionEntry {
		keys := make([]string, 0, len(releases))
		for key := range releases {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		entries := make([]*graphql.BinaryVersionEntry, 0, len(keys))
		for _, key := range keys {
			release := releases[key]
			entries = append(entries, &graphql.BinaryVersionEntry{
				Key: key, Value: &graphql.BinaryVersion{Version: release.Version, Sha256: release.SHA256},
			})
		}
		return entries
	}
	result := &graphql.Autodiscover{
		Name: data.Name, Version: data.Version,
		API:  &graphql.DiscoveryAPI{CurrentVersion: data.API.CurrentVersion},
		Urls: data.URLs, CliVersions: toEntries(data.CLIVersions),
		CliMinVersion: data.CLIMinVersion, AgentVersions: toEntries(data.AgentVersions),
		AgentMinVersion: data.AgentMinVersion,
	}
	if data.Onion != "" {
		result.Onion = &data.Onion
	}
	if data.I2P != "" {
		result.I2p = &data.I2P
	}
	return result
}

func (s *Server) handleAutodiscover(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		serveHeadResponse(w, r, s.handleAutodiscover)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD")
		writeAutodiscoverJSON(w, http.StatusMethodNotAllowed, autodiscoverResponse{OK: false, Err: "METHOD_NOT_ALLOWED", Msg: "Only GET and HEAD are supported"})
		return
	}

	writeAutodiscoverJSON(w, http.StatusOK, autodiscoverResponse{OK: true, Data: s.autodiscoverData(r)})
}

func (s *Server) autodiscoverData(r *http.Request) autodiscoverData {
	urlSettings := s.resolvedURLSettings()
	urls := make([]string, 0, len(urlSettings.URLDomains)+1)
	var onionAddress, i2pAddress string
	if info, overlay := overlayRequest(r); overlay {
		switch info.kind {
		case overlayRequestTor:
			if s.config.Server.Tor.Expose && s.torManager != nil {
				onionAddress = s.torManager.Status().OnionAddress
			}
		case overlayRequestI2P:
			if s.config.Server.I2P.Expose && s.i2pManager != nil {
				i2pAddress = s.i2pManager.Status().Address
			}
		}
	} else {
		seen := make(map[string]struct{}, len(urlSettings.URLDomains)+1)
		addOrigin := func(host string) {
			host = strings.TrimSpace(host)
			if host == "" || !s.hostAllowedForRequestWithSettings(r, host, urlSettings) {
				return
			}
			origin := publicOrigin(s.requestScheme(r), host)
			if origin == "" {
				return
			}
			baseURL := baseURLFromRequest(r, urlSettings.BaseURL)
			origin += strings.TrimSuffix(baseURL, "/")
			if _, found := seen[origin]; found {
				return
			}
			seen[origin] = struct{}{}
			urls = append(urls, origin)
		}
		addOrigin(s.requestHostWithSettings(r, urlSettings))
		for _, domain := range urlSettings.URLDomains {
			addOrigin(domain)
		}
		if s.config.Server.Tor.Expose && s.torManager != nil {
			onionAddress = s.torManager.Status().OnionAddress
		}
		if s.config.Server.I2P.Expose && s.i2pManager != nil {
			i2pAddress = s.i2pManager.Status().Address
		}
	}
	return autodiscoverData{
		API:  autodiscoverAPI{CurrentVersion: s.config.Server.APIVersion},
		Name: paths.ProjectName, Version: config.Version(), URLs: urls,
		Onion: onionAddress, I2P: i2pAddress,
		CLIVersions:     discoverBinaryVersions("cli", s.cliBinaryDirectory()),
		CLIMinVersion:   s.config.Server.Update.CLIMinVersion,
		AgentVersions:   discoverBinaryVersions("agent", filepath.Join(paths.DataDir(), "agent")),
		AgentMinVersion: s.config.Server.Update.AgentMinVersion,
	}
}

func (s *Server) handleAPIRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodHead {
		serveHeadResponse(w, r, s.handleAPIRoot)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, HEAD")
		writeAutodiscoverJSON(w, http.StatusMethodNotAllowed, autodiscoverResponse{OK: false, Err: "METHOD_NOT_ALLOWED", Msg: "Only GET and HEAD are supported"})
		return
	}
	apiRoot := "/api/" + s.config.Server.APIVersion
	if r.URL.Path != apiRoot {
		http.NotFound(w, r)
		return
	}
	s.handleAutodiscover(w, r)
}

func serveHeadResponse(w http.ResponseWriter, r *http.Request, handler http.HandlerFunc) {
	getRequest := r.Clone(r.Context())
	getRequest.Method = http.MethodGet
	captured := newInFlightResponseRecorder()
	handler(captured, getRequest)
	for key, values := range captured.header {
		w.Header()[key] = append([]string(nil), values...)
	}
	status := captured.status
	if status == 0 {
		status = http.StatusOK
	}
	w.Header().Set("Content-Length", strconv.Itoa(captured.body.Len()))
	w.WriteHeader(status)
}

func publicOrigin(scheme, host string) string {
	if scheme != "http" && scheme != "https" {
		return ""
	}
	if !isPublicHost(host) {
		return ""
	}
	return (&url.URL{Scheme: scheme, Host: host}).String()
}

func isPublicHost(host string) bool {
	if host == "" || strings.ContainsAny(host, " \t\r\n/@?#") {
		return false
	}
	var hostname string
	if parsedHost, _, err := net.SplitHostPort(host); err == nil {
		hostname = parsedHost
	} else {
		hostname = strings.Trim(host, "[]")
	}
	if strings.EqualFold(hostname, "localhost") || strings.HasSuffix(strings.ToLower(hostname), ".localhost") {
		return false
	}
	if ip := net.ParseIP(hostname); ip != nil {
		return ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsUnspecified()
	}
	return true
}

func writeAutodiscoverJSON(w http.ResponseWriter, status int, response autodiscoverResponse) {
	var body bytes.Buffer
	_ = json.NewEncoder(&body).Encode(response)
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Length", strconv.Itoa(body.Len()))
	w.WriteHeader(status)
	_, _ = w.Write(body.Bytes())
}
