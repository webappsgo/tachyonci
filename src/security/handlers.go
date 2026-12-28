package security

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

// Handler handles HTTP requests for security operations
type Handler struct {
	service        *Service
	resolveTarget  func(context.Context, int, int) (string, error)
	authorizeBuild func(context.Context, int, int) bool
}

// SetBuildAuthorizer supplies the project ownership check used for reports.
func (h *Handler) SetBuildAuthorizer(authorize func(context.Context, int, int) bool) {
	h.authorizeBuild = authorize
}

// SetScanTargetResolver supplies the ownership checked workspace lookup used by
// manual scans.
func (h *Handler) SetScanTargetResolver(resolve func(context.Context, int, int) (string, error)) {
	h.resolveTarget = resolve
}

// NewHandler creates a new security handler
func NewHandler(service *Service) *Handler {
	return &Handler{
		service: service,
	}
}

// extractIDFromPath extracts ID from URL path like /api/v1/builds/{id}/security
func extractIDFromPath(path, prefix string) (int, error) {
	parts := strings.Split(strings.Trim(path, "/"), "/")
	prefixParts := strings.Split(strings.Trim(prefix, "/"), "/")
	if len(prefixParts) == 0 {
		return 0, strconv.ErrSyntax
	}
	resource := prefixParts[len(prefixParts)-1]
	for index := 2; index < len(parts)-1; index++ {
		if parts[index] == resource {
			return strconv.Atoi(parts[index+1])
		}
	}
	return 0, strconv.ErrSyntax
}

// GetBuildSecurityReports retrieves all security reports for a build
func (h *Handler) GetBuildSecurityReports(w http.ResponseWriter, r *http.Request) {
	// Extract build ID from path: /api/v1/builds/{id}/security
	buildID, err := extractIDFromPath(r.URL.Path, "/api/v1/builds/")
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.build_id_invalid")
		return
	}
	if !h.canAccessBuild(r.Context(), buildID) {
		apiresponse.ErrorForStatus(w, http.StatusNotFound, "Build not found")
		return
	}

	reports, err := h.service.GetReportsByBuild(r.Context(), buildID)
	if err != nil {
		log.Printf("Failed to get security reports for build %d: %v", buildID, err)
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Failed to retrieve security reports")
		return
	}

	apiresponse.Write(w, http.StatusOK, reports)
}

// GetSecurityReport retrieves a specific security report
func (h *Handler) GetSecurityReport(w http.ResponseWriter, r *http.Request) {
	// Extract report ID from path: /api/v1/security/reports/{id}
	reportID, err := extractIDFromPath(r.URL.Path, "/api/v1/security/reports/")
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "Invalid report ID")
		return
	}

	report, err := h.service.GetReport(r.Context(), reportID)
	if err != nil {
		log.Printf("Failed to get security report %d: %v", reportID, err)
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.security_report_not_found")
		return
	}
	if !h.canAccessBuild(r.Context(), report.BuildID) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.security_report_not_found")
		return
	}

	apiresponse.Write(w, http.StatusOK, report)
}

// ListSecurityReports lists security reports with optional filters
func (h *Handler) ListSecurityReports(w http.ResponseWriter, r *http.Request) {
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	filters := make(map[string]interface{})
	filters["user_id"] = user.ID

	// Parse query parameters
	if buildID := r.URL.Query().Get("build_id"); buildID != "" {
		if id, err := strconv.Atoi(buildID); err == nil {
			filters["build_id"] = id
		}
	}

	if scanType := r.URL.Query().Get("scan_type"); scanType != "" {
		filters["scan_type"] = scanType
	}

	if tool := r.URL.Query().Get("tool"); tool != "" {
		filters["tool"] = tool
	}

	if passed := r.URL.Query().Get("passed"); passed != "" {
		filters["passed"] = passed == "true"
	}

	if hasCritical := r.URL.Query().Get("has_critical"); hasCritical == "true" {
		filters["has_critical"] = true
	}

	if hasHigh := r.URL.Query().Get("has_high"); hasHigh == "true" {
		filters["has_high"] = true
	}

	if limit := r.URL.Query().Get("limit"); limit != "" {
		if l, err := strconv.Atoi(limit); err == nil {
			filters["limit"] = l
		}
	}
	limit, _ := filters["limit"].(int)
	delete(filters, "limit")

	reports, err := h.service.repo.ListReports(r.Context(), filters)
	if err != nil {
		log.Printf("Failed to list security reports: %v", err)
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Failed to list security reports")
		return
	}
	visible := reports[:0]
	for _, report := range reports {
		if h.canAccessBuild(r.Context(), report.BuildID) {
			visible = append(visible, report)
			if limit > 0 && len(visible) == limit {
				break
			}
		}
	}

	apiresponse.Write(w, http.StatusOK, visible)
}

// GetStatistics retrieves security statistics
func (h *Handler) GetStatistics(w http.ResponseWriter, r *http.Request) {
	repo, ok := h.service.repo.(*SQLRepository)
	if !ok {
		apiresponse.ErrorForStatus(w, http.StatusNotImplemented, "Statistics not available")
		return
	}

	stats, err := repo.GetStatistics(r.Context())
	if err != nil {
		log.Printf("Failed to get security statistics: %v", err)
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Failed to retrieve statistics")
		return
	}

	apiresponse.Write(w, http.StatusOK, stats)
}

// GetConfig retrieves the current security scan configuration
func (h *Handler) GetConfig(w http.ResponseWriter, r *http.Request) {
	config := h.service.getEffectiveConfig()

	apiresponse.Write(w, http.StatusOK, config)
}

// UpdateConfig updates the security scan configuration
func (h *Handler) UpdateConfig(w http.ResponseWriter, r *http.Request) {
	var config ScanConfig
	if err := json.NewDecoder(r.Body).Decode(&config); err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.request_body_invalid")
		return
	}

	h.service.UpdateConfig(&config)

	apiresponse.Success(w, map[string]string{
		"message": "Security configuration updated",
	})
}

// TriggerScan manually triggers a security scan for a build
func (h *Handler) TriggerScan(w http.ResponseWriter, r *http.Request) {
	// Extract build ID from path: /api/v1/builds/{id}/security/scan
	buildID, err := extractIDFromPath(r.URL.Path, "/api/v1/builds/")
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusBadRequest, "errors.build_id_invalid")
		return
	}

	if r.ContentLength > 0 || len(r.TransferEncoding) > 0 {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "Per-scan configuration is not supported")
		return
	}

	user := users.GetUserFromContext(r.Context())
	if user == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.authentication_required")
		return
	}
	if h.resolveTarget == nil {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "Build workspace lookup is unavailable")
		return
	}
	target, err := h.resolveTarget(r.Context(), buildID, user.ID)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusNotFound, "Build workspace not found")
		return
	}

	// Queue the scan
	if err := h.service.ScanBuildAsync(buildID, target, nil); err != nil {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "Security scan queue is unavailable")
		return
	}

	apiresponse.Write(w, http.StatusAccepted, map[string]interface{}{
		"message":  "Security scan queued",
		"build_id": buildID,
	})
}

func (h *Handler) canAccessBuild(ctx context.Context, buildID int) bool {
	user := users.GetUserFromContext(ctx)
	if user == nil {
		return false
	}
	return h.authorizeBuild != nil && h.authorizeBuild(ctx, buildID, user.ID)
}

// WebhookPayload represents a webhook notification payload
type WebhookPayload struct {
	BuildID    int          `json:"build_id"`
	Status     string       `json:"status"`
	Passed     bool         `json:"passed"`
	Summary    *ScanSummary `json:"summary"`
	ReportURLs []string     `json:"report_urls"`
	Timestamp  string       `json:"timestamp"`
}

// SendWebhook sends security scan results to a webhook (helper function)
func SendWebhook(url string, result *CompleteScanResult) error {
	if result == nil || result.Summary == nil {
		return fmt.Errorf("security webhook result and summary are required")
	}
	target, err := validateWebhookURL(url)
	if err != nil {
		return err
	}
	payload := WebhookPayload{
		BuildID:   result.BuildID,
		Status:    "completed",
		Passed:    result.Summary.Passed,
		Summary:   result.Summary,
		Timestamp: time.Now().UTC().Format(time.RFC3339Nano),
	}
	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode security webhook payload: %w", err)
	}
	transport := &http.Transport{DialContext: dialPublicWebhook, Proxy: nil}
	client := &http.Client{
		Transport: transport,
		Timeout:   10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	defer transport.CloseIdleConnections()
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, target.String(), bytes.NewReader(body))
	if err != nil {
		return fmt.Errorf("create security webhook request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Accept", "application/json")
	resp, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("send security webhook: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode < http.StatusOK || resp.StatusCode >= http.StatusMultipleChoices {
		return fmt.Errorf("security webhook returned HTTP %d", resp.StatusCode)
	}

	return nil
}

func validateWebhookURL(raw string) (*url.URL, error) {
	target, err := url.ParseRequestURI(raw)
	if err != nil || target.Scheme != "https" || target.Hostname() == "" || target.User != nil || target.Opaque != "" {
		return nil, fmt.Errorf("security webhook URL must be an HTTPS URL without user information")
	}
	if port := target.Port(); port != "" && port != "443" {
		return nil, fmt.Errorf("security webhook URL must use port 443")
	}
	if strings.HasSuffix(strings.ToLower(target.Hostname()), ".localhost") || strings.EqualFold(target.Hostname(), "localhost") || strings.HasSuffix(strings.ToLower(target.Hostname()), ".local") {
		return nil, fmt.Errorf("security webhook URL must use a public host")
	}
	if ip := net.ParseIP(target.Hostname()); ip != nil && !isPublicWebhookIP(ip) {
		return nil, fmt.Errorf("security webhook URL must use a public host")
	}
	return target, nil
}

func dialPublicWebhook(ctx context.Context, network, address string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(address)
	if err != nil || port != "443" {
		return nil, fmt.Errorf("security webhook connection must use port 443")
	}
	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil || len(ips) == 0 {
		return nil, fmt.Errorf("resolve security webhook host")
	}
	var lastErr error
	for _, candidate := range ips {
		ip := candidate.IP
		if !isPublicWebhookIP(ip) {
			return nil, fmt.Errorf("security webhook host resolves to a non-public address")
		}
		conn, dialErr := (&net.Dialer{}).DialContext(ctx, network, net.JoinHostPort(ip.String(), port))
		if dialErr == nil {
			return conn, nil
		}
		lastErr = dialErr
	}
	return nil, fmt.Errorf("connect to security webhook host: %w", lastErr)
}

func isPublicWebhookIP(ip net.IP) bool {
	return ip != nil && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast() && !ip.IsMulticast() && !ip.IsUnspecified()
}
