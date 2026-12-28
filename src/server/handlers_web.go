package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	htmltemplate "html/template"
	"io"
	"log"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/common/publicip"
	"github.com/webappsgo/tachyonci/src/compliance"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/executor"
	"github.com/webappsgo/tachyonci/src/graphql"
	"github.com/webappsgo/tachyonci/src/identity"
	"github.com/webappsgo/tachyonci/src/ipallowlist"
	"github.com/webappsgo/tachyonci/src/ipblocklist"
	"github.com/webappsgo/tachyonci/src/mode"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/scheduler"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
	"github.com/webappsgo/tachyonci/src/server/metrics"
	users "github.com/webappsgo/tachyonci/src/user"
)

// negotiateHealthzFormat picks the healthz response format from the
// request's Accept header / extension, per PART 14 content negotiation:
// .txt and text/plain are always priority 1
func negotiateHealthzFormat(r *http.Request) string {
	apiRoute := strings.HasPrefix(r.URL.Path, "/api/")
	if strings.HasSuffix(r.URL.Path, ".txt") {
		if apiRoute {
			return "api-text"
		}
		return "text"
	}
	if strings.HasSuffix(r.URL.Path, ".json") {
		return "json"
	}
	accept := r.Header.Get("Accept")
	if apiRoute {
		switch {
		case strings.Contains(accept, "text/plain"):
			return "api-text"
		case strings.Contains(accept, "application/json"):
			return "json"
		default:
			return "json"
		}
	}
	switch {
	case strings.Contains(accept, "text/plain"):
		return "text"
	case strings.Contains(accept, "application/json"):
		return "json"
	default:
		return "html"
	}
}

// PageData is the base data structure for all pages
type PageData struct {
	Title                        string
	PageScripts                  []string
	PageClass                    string
	MaintenanceShell             bool
	BaseURL                      string
	Lang                         string
	TimeZone                     string
	DateFormat                   string
	TimeFormat                   string
	FontSize                     string
	ReduceMotion                 bool
	AppearanceTheme              string
	Dir                          string
	Theme                        string
	ThemeNext                    string
	OfflineVariant               string
	RuntimeCSS                   bool
	RuntimeCSSVersion            string
	ToastDuration                int
	ToastWarningDuration         int
	LanguageName                 string
	LanguagePreference           string
	CurrentPath                  string
	SiteName                     string
	OfficialSite                 string
	DocumentationURL             string
	Tagline                      string
	Description                  string
	BrandingLogo                 string
	BrandingFavicon              string
	TitleSeparator               string
	Keywords                     string
	SEOAuthor                    string
	MetaTags                     map[string]string
	VerificationMetaTags         []config.VerificationMetaTag
	CanonicalURL                 string
	OpenGraphEnabled             bool
	OpenGraphType                string
	OpenGraphSiteName            string
	OpenGraphImage               string
	TwitterEnabled               bool
	TwitterCard                  string
	TwitterHandle                string
	TwitterCreator               string
	StructuredData               htmltemplate.JS
	Version                      string
	BuildDate                    string
	BuildTime                    time.Time
	ServerStatus                 AdminFooterStatus
	TorEnabled                   bool
	TorRunning                   bool
	TorExpose                    bool
	OnionAddress                 string
	I2PEnabled                   bool
	I2PRunning                   bool
	I2PAddress                   string
	Mode                         string
	AdminPath                    string
	APIVersion                   string
	User                         *UserContext
	MultiUser                    bool
	RegistrationMode             string
	Active                       string
	ExtraStyles                  []string
	CSRFToken                    string
	CSPNonce                     string
	CurrentYear                  int
	FooterCustomHTML             htmltemplate.HTML
	HeaderCustomHTML             htmltemplate.HTML
	TrackingHTML                 htmltemplate.HTML
	TrackingNoscriptHTML         htmltemplate.HTML
	CookieConsentEnabled         bool
	CookieConsentMessage         string
	CookieConsentPolicyText      string
	CookieConsentPolicyURL       string
	CookieConsentDeclineText     string
	CookieConsentAcceptText      string
	CookieConsentShowPreferences bool
	CookieConsentPreferencesText string
	CookiePreferences            bool
	CookieAnalytics              bool
	CCPAOptOut                   bool
	TrackingEnabled              bool
	IsPrivacyPage                bool
	ShowCookieConsent            bool
	Announcements                []config.WebAnnouncement
	PrivacySettings              config.PrivacyConfig
	DataSold                     bool
	GPCOptOut                    bool
	DNTOptOut                    bool
	NoIndex                      bool
	Robots                       string
	HelpHubPath                  string
	HelpHubLabel                 string
	PreferencesHubPath           string
	PreferencesHubLabel          string
	MorePreferences              []HubPage
	MoreHelp                     []HubPage
	OperatorContent              htmltemplate.HTML
	UpdateNoticeVersion          string
	BuildStamp                   string
}

func (data PageData) TemplateBaseURL() string { return data.BaseURL }

// UserContext holds user info for templates
type UserContext struct {
	ID        int64
	Username  string
	Email     string
	AvatarURL string
	IsAdmin   bool
}

type AdminFooterStatus struct {
	Healthy  bool
	Degraded bool
}

type HealthProject struct {
	Name        string `json:"name"`
	Tagline     string `json:"tagline"`
	Description string `json:"description"`
}

type HealthBuild struct {
	Commit string `json:"commit"`
	Date   string `json:"date"`
}

type HealthCluster struct {
	Enabled   bool     `json:"enabled"`
	Status    string   `json:"status,omitempty"`
	Primary   string   `json:"primary,omitempty"`
	Nodes     []string `json:"nodes,omitempty"`
	NodeCount int      `json:"node_count,omitempty"`
	Role      string   `json:"role,omitempty"`
}

type HealthTor struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
}

type HealthI2P struct {
	Enabled  bool   `json:"enabled"`
	Running  bool   `json:"running"`
	State    string `json:"state"`
	Status   string `json:"status"`
	Hostname string `json:"hostname"`
	Provider string `json:"provider"`
}

type HealthFallback struct {
	Fallback bool `json:"fallback"`
}

type HealthFeatures struct {
	Tor       HealthTor       `json:"tor"`
	I2P       HealthI2P       `json:"i2p"`
	GeoIP     string          `json:"geoip"`
	Cache     HealthFallback  `json:"cache"`
	Database  *HealthFallback `json:"database,omitempty"`
	MultiUser bool            `json:"multi_user"`
	Orgs      bool            `json:"organizations"`
}

type HealthChecks struct {
	Database  string          `json:"database"`
	Cache     string          `json:"cache"`
	Disk      string          `json:"disk"`
	Scheduler string          `json:"scheduler"`
	Cluster   string          `json:"cluster,omitempty"`
	Tor       string          `json:"tor,omitempty"`
	I2P       string          `json:"i2p,omitempty"`
	Datasets  []HealthDataset `json:"-"`
}

type HealthDataset struct {
	Key    string
	Status string
	Label  string
}

func (checks HealthChecks) MarshalJSON() ([]byte, error) {
	type orderedCoreChecks struct {
		Database  string `json:"database"`
		Cache     string `json:"cache"`
		Disk      string `json:"disk"`
		Scheduler string `json:"scheduler"`
		Cluster   string `json:"cluster,omitempty"`
		Tor       string `json:"tor,omitempty"`
		I2P       string `json:"i2p,omitempty"`
	}
	encoded, err := json.Marshal(orderedCoreChecks{
		Database: checks.Database, Cache: checks.Cache, Disk: checks.Disk,
		Scheduler: checks.Scheduler, Cluster: checks.Cluster, Tor: checks.Tor, I2P: checks.I2P,
	})
	if err != nil || len(checks.Datasets) == 0 {
		return encoded, err
	}
	result := bytes.TrimSuffix(encoded, []byte("}"))
	for _, dataset := range checks.Datasets {
		key, keyErr := json.Marshal(dataset.Key)
		status, statusErr := json.Marshal(dataset.Status)
		if keyErr != nil {
			return nil, keyErr
		}
		if statusErr != nil {
			return nil, statusErr
		}
		result = append(result, ',')
		result = append(result, key...)
		result = append(result, ':')
		result = append(result, status...)
	}
	result = append(result, '}')
	return result, nil
}

type HealthStats struct {
	RequestsTotal int64 `json:"requests_total"`
	Requests24h   int64 `json:"requests_24h"`
	ActiveConns   int   `json:"active_connections"`
}

// HealthResponse keeps the public endpoint's JSON key order aligned with PART 13.
type HealthResponse struct {
	Project         HealthProject          `json:"project"`
	Status          string                 `json:"status"`
	PendingRestart  bool                   `json:"pending_restart,omitempty"`
	RestartReason   []string               `json:"restart_reason,omitempty"`
	DegradedReasons []string               `json:"degraded_reasons,omitempty"`
	Maintenance     *HealthMaintenanceInfo `json:"maintenance,omitempty"`
	Version         string                 `json:"version"`
	PublicIPs       HealthPublicIPs        `json:"public_ips"`
	GoVersion       string                 `json:"go_version"`
	Build           HealthBuild            `json:"build"`
	Uptime          string                 `json:"uptime"`
	Mode            string                 `json:"mode"`
	Timestamp       time.Time              `json:"timestamp"`
	Cluster         HealthCluster          `json:"cluster"`
	Features        HealthFeatures         `json:"features"`
	Checks          HealthChecks           `json:"checks"`
	Stats           HealthStats            `json:"stats"`
}

type HealthMaintenanceInfo struct {
	Reason      string                `json:"reason"`
	Message     string                `json:"message"`
	Since       time.Time             `json:"since"`
	SelfHealing HealthSelfHealingInfo `json:"self_healing"`
}

type HealthSelfHealingInfo struct {
	Enabled     bool       `json:"enabled"`
	Exhausted   bool       `json:"exhausted"`
	Attempts    int        `json:"attempts"`
	LastAttempt *time.Time `json:"last_attempt"`
	NextAttempt *time.Time `json:"next_attempt"`
}

type HealthPublicIPs struct {
	IPv4        string     `json:"ipv4"`
	IPv6        string     `json:"ipv6"`
	LastChecked *time.Time `json:"last_checked,omitempty"`
}

// HomeData holds home page data
type HomeData struct {
	PageData
	Sections []HomeSection
}

type HomeSection struct {
	ID          string
	Title       string
	Description string
	Items       []HomeItem
}

type HomeItem struct {
	ID          string
	Label       string
	Description string
	URL         string
}

// DashboardData holds admin dashboard data
type DashboardData struct {
	PageData
	Status         string
	Uptime         string
	Requests24h    int64
	ErrorsRecorded int64
	RecentEvents   []audit.AuditEvent
	ScheduledTask  []scheduler.TaskState
	Alerts         []string
	Stats          struct {
		TotalProjects int64
		TotalBuilds   int64
		TotalUsers    int64
		ActiveNodes   int64
	}
	RecentBuilds []struct {
		ProjectName string
		BuildNumber int64
		Status      string
		Duration    string
	}
	SystemMetrics struct {
		CPUUsage    float64
		MemoryUsage float64
		DiskUsage   float64
	}
}

// SettingsData holds admin settings data
type SettingsData struct {
	PageData
	Config SettingsView
}

type MCPHelpPageData struct {
	PageData
	MCPHelp     string
	ProjectHTML htmltemplate.HTML
	Saved       bool
	Error       string
}

type AdminUsersPageData struct {
	PageData
	Users          []*users.User
	Saved          bool
	Created        bool
	CreatedUser    string
	ActivationURL  string
	ActivationSent bool
	UsersEnabled   bool
	Error          string
}

type AdminSectionEntry struct {
	Name  string
	Value string
}

type AdminWellKnownEntry struct {
	Path    string
	Source  string
	Status  string
	Preview string
}

type AdminNodeRow struct {
	ID            string
	DisplayName   string
	Hostname      string
	Status        string
	Uptime        string
	Version       string
	LastHeartbeat string
}

type AdminNodeDetailSection struct {
	ID      string
	Title   string
	Entries []AdminSectionEntry
}

type AdminSectionPageData struct {
	PageData
	Description                 string
	AdminDataRequestsSection    bool
	DataRequests                []AdminDataRequestRow
	DatabaseSettingsPage        bool
	DatabaseDriver              string
	DatabaseURL                 string
	DatabaseHost                string
	DatabasePort                string
	DatabaseName                string
	DatabaseUsername            string
	DatabaseSSLMode             string
	DatabasePasswordConfigured  bool
	DatabaseTokenConfigured     bool
	Entries                     []AdminSectionEntry
	RobotsSection               bool
	RobotsAllow                 string
	RobotsDeny                  string
	RobotsPreview               string
	SecurityTxtSection          bool
	SecurityTxtEmail            string
	SecurityTxtKeyservers       string
	SecurityTxtExpires          string
	SecurityTxtPreview          string
	WebSettingsPage             bool
	WebSettings                 config.WebAdminSettings
	URLDetectionPage            bool
	URLDetection                config.URLDetectionSettings
	URLSampleWindow             string
	PublicOrigin                string
	DetectedDomains             []string
	WellKnownSection            bool
	WellKnownEntries            []AdminWellKnownEntry
	TrackingSection             bool
	TrackingType                string
	TrackingIDValue             string
	TrackingURL                 string
	TrackingPreview             string
	TrackingTestResult          string
	SecurityKeypairSection      bool
	SecurityKeypairSaved        bool
	SecurityKeypairFailed       bool
	SecurityKeypairPresent      bool
	SecurityKeyIdentityReview   bool
	SecurityKeyIdentityExpected string
	SecurityKeyIdentityFound    string
	SecurityKeyFingerprint      string
	SecurityKeyCreatedAt        time.Time
	SecurityKeyExpiresAt        time.Time
	SecurityKeyExpired          bool
	SecurityEncryptionSection   bool
	SecurityEncryptionSaved     bool
	SecurityEncryptionFailed    bool
	EncryptionVersion           int
	EncryptionRotatedAt         time.Time
	NotificationPolicy          config.NotificationConfig
	NotificationPolicyPage      bool
	PrivacySettingsPage         bool
	PrivacySettings             config.PrivacyConfig
	PrivacyDataSharingJSON      string
	PrivacyThirdPartyJSON       string
	NodeRows                    []AdminNodeRow
	NodeLeaveReport             *clusterLeaveSuccess
	NodeListSection             bool
	NodeListUnavailable         bool
	NodeDetailSections          []AdminNodeDetailSection
	NodeSettingsSection         bool
	NodeAddSection              bool
	NodeJoinSection             bool
	NodeJoinPrimaryURL          string
	NodeJoinAdminPath           string
	NodeJoinToken               string
	NodeJoinError               string
	NodeJoinURLError            string
	NodeRemoveSection           bool
	NodeRemoveError             string
	NodeAddStatusKey            string
	NodeJoinReady               bool
	NodeJoinHostname            string
	NodeJoinLabel               string
	NodeAddHostnameError        string
	NodeAddLabelError           string
	NodePrimaryURL              string
	NodePrimaryAdminPath        string
	NodeIdentity                clusterNodeSettings
	NodeIDLocked                bool
	NodeTOTPEnabled             bool
	NodeHasPasskey              bool
	ClusterAPIKeyAvailable      bool
	ClusterAPIKeyConfigured     bool
	BrandingSection             bool
	BrandingTitle               string
	BrandingTagline             string
	BrandingTheme               string
	BrandingAccent              string
	BrandingAccentValue         string
	BrandingAccentEnabled       bool
	BrandingVerification        config.SEOVerificationInput
	BrandingVerificationCustom  []adminSEOFormTag
	UpdateSection               bool
	UpdateBranch                string
	UpdateAutoInstall           bool
	UpdateDeferDays             int
	UpdateCLIMinVersion         string
	UpdateAgentMinVersion       string
	BackupFiles                 []AdminBackupFile
	BackupTestResult            string
	BackupTestResults           []backup.VerificationResult
	BackupAcknowledgeVersion    string
	BackupAcknowledgeFile       string
	BackupSettings              config.BackupConfig
	BackupImportSettings        config.ImportConfig
	SecurityURL                 string
	AllowlistSection            bool
	FirewallSection             bool
	FirewallRules               []ipblocklist.Entry
	FirewallActiveRules         []ipblocklist.Entry
	FirewallHistoryRules        []ipblocklist.Entry
	IPBlockFirstDuration        string
	AllowlistEntries            []ipallowlist.Entry
	AllowlistCheckIP            string
	AllowlistCheckEntry         *ipallowlist.Entry
	AllowlistChecked            bool
	GeoIPSection                bool
	NetworkSection              bool
	NetworkAddress              string
	NetworkPort                 int
	NetworkTrustedProxies       string
	TorSection                  bool
	I2PSection                  bool
	GeoIPDenyCountries          string
	GeoIPAllowCountries         string
	GeoIPUnknownBehavior        string
	GeoIPTorBehavior            string
	GeoIPContentRestrictions    string
	GeoIPPresetDefinitions      string
	GeoIPPresets                []AdminGeoIPPreset
	GeoIPDatabases              []AdminGeoIPDatabase
	BlocklistsSection           bool
	BlocklistsEnabled           bool
	BlocklistsAutoUpdate        bool
	BlocklistsAction            string
	BlocklistsRejectMessage     string
	BlocklistsLogBlocked        bool
	BlocklistTotalRules         int
	BlocklistBlockedToday       int
	BlocklistSources            []AdminBlocklistSource
	BlocklistIP                 string
	BlocklistMatches            []string
	BlocklistChecked            bool
	ThanksSection               bool
	ThanksEntries               []securityreports.AdminThankYou
	ThanksSort                  string
	MaintenanceSection          bool
	Notice                      string
	Error                       string
	ComplianceAssessments       []compliance.StandardAssessment
	ComplianceBreaches          []compliance.Breach
	ComplianceBreach            *compliance.Breach
	ComplianceEvents            []compliance.BreachEvent
	ComplianceNextStatuses      []compliance.BreachStatus
	ComplianceReportID          string
	ComplianceBreachID          string
}

type AdminGeoIPPreset struct {
	Name    string
	Country string
}

type AdminGeoIPDatabase struct {
	Name      string
	Available bool
	Stale     bool
	UpdatedAt string
	Error     string
}

type AdminBackupFile struct {
	Name      string
	Size      int64
	Modified  string
	Encrypted bool
}

type AdminSchedulerPageData struct {
	PageData
	Tasks        []scheduler.TaskState
	History      []scheduler.RunHistory
	SelectedTask string
	Notice       string
	Error        string
}

type adminSectionDefinition struct {
	Path        string
	Title       string
	Description string
	Active      string
	Entries     func(*Server) []AdminSectionEntry
}

var adminSectionDefinitions = []adminSectionDefinition{
	{Path: "/security", Title: "Security", Description: "Review the operator token and security controls.", Active: "security"},
	{Path: "/network", Title: "Network", Description: "Review listener settings and the status of the configured network overlays.", Active: "network", Entries: func(s *Server) []AdminSectionEntry {
		torStatus := "Unavailable"
		if s.torManager != nil {
			status := s.torManager.Status()
			torStatus = status.State
			if status.OnionAddress != "" {
				torStatus += " (" + status.OnionAddress + ")"
			}
		}
		i2pStatus := "Unavailable"
		if s.i2pManager != nil {
			status := s.i2pManager.Status()
			i2pStatus = status.State
			if status.Address != "" {
				i2pStatus += " (" + status.Address + ")"
			}
		}
		return []AdminSectionEntry{
			{Name: "Listener host", Value: s.config.Server.Host},
			{Name: "Listener port", Value: fmt.Sprint(s.config.Server.Port)},
			{Name: "TLS enabled", Value: fmt.Sprint(s.config.Server.TLSEnabled)},
			{Name: "Tor hidden service", Value: torStatus},
			{Name: "I2P eepsite", Value: i2pStatus},
		}
	}},
	{Path: "/privacy", Title: "Privacy and consent", Description: "Review privacy policy, consent, and data request settings.", Active: "privacy", Entries: func(s *Server) []AdminSectionEntry {
		cookieConsent := "Disabled"
		if s.config.Server.Footer.CookieConsent.Enabled {
			cookieConsent = "Enabled"
		}
		return []AdminSectionEntry{
			{Name: "Security report IP hashing", Value: fmt.Sprint(s.config.Privacy.HashReportIPs)},
			{Name: "Consent policy version", Value: s.config.Privacy.ConsentPolicyVersion},
			{Name: "Cookie consent banner", Value: cookieConsent},
			{Name: "Personal data export and deletion", Value: map[bool]string{true: "Enabled", false: "Disabled"}[s.config.Server.UsersEnabled]},
		}
	}},
	{Path: "/branding", Title: "Branding", Description: "Review the identity and public presentation used by this server.", Active: "branding", Entries: func(s *Server) []AdminSectionEntry {
		return []AdminSectionEntry{{Name: "Application name", Value: s.config.Server.ApplicationName}, {Name: "Tagline", Value: s.config.Server.Tagline}, {Name: "Default theme", Value: s.config.Server.UI.Theme}, {Name: "Accent color", Value: s.config.Server.UI.Accent}}
	}},
	{Path: "/ssl", Title: "SSL/TLS", Description: "Review the active transport security configuration.", Active: "ssl", Entries: func(s *Server) []AdminSectionEntry {
		return []AdminSectionEntry{{Name: "HTTPS", Value: fmt.Sprint(s.config.Server.TLSEnabled)}, {Name: "Minimum TLS version", Value: s.config.Server.TLSMinVersion}}
	}},
	{Path: "/email", Title: "Email", Description: "Configure and test outbound SMTP delivery.", Active: "email"},
	{Path: "/logs", Title: "Logs", Description: "Review recent access, error, and security events; audit records have a dedicated viewer.", Active: "logs"},
	{Path: "/database", Title: "Database", Description: "Review the configured database connection. Connection settings apply after the next restart.", Active: "database", Entries: func(s *Server) []AdminSectionEntry {
		return []AdminSectionEntry{{Name: "Current driver", Value: s.config.Database.Type}}
	}},
	{Path: "/security/auth", Title: "Authentication", Description: "Review the active administrator sign-in method and manage your own two-factor credentials.", Active: "auth"},
	{Path: "/security/tokens", Title: "API tokens", Description: "Review and revoke account tokens, or create a named credential for administrator automation.", Active: "tokens"},
	{Path: "/security/ratelimit", Title: "Rate limiting", Description: "Review request rate limiting and abuse controls.", Active: "ratelimit"},
	{Path: "/security/firewall", Title: "Firewall", Description: "Review the active network protections and open their dedicated management pages.", Active: "firewall", Entries: func(s *Server) []AdminSectionEntry {
		blocking := "Disabled"
		if s.config.Server.IPBlock.Enabled {
			blocking = "Enabled"
		}
		return []AdminSectionEntry{{Name: "IP blocking", Value: blocking}, {Name: "Escalating blocks", Value: fmt.Sprint(s.config.Server.IPBlock.Escalation)}}
	}},
	{Path: "/security/allowlist", Title: "Allowlist", Description: "Manage trusted IP addresses and CIDR ranges. These entries bypass network enforcement controls but never bypass authentication.", Active: "allowlist"},
	{Path: "/security/reports", Title: "Security Reports", Description: "Review and triage coordinated disclosure reports.", Active: "security-reports"},
	{Path: "/security/encryption", Title: "Encryption Key", Description: "Review the active at-rest encryption key version without exposing key material.", Active: "security-encryption", Entries: func(s *Server) []AdminSectionEntry {
		configured := "Not configured"
		if strings.TrimSpace(s.config.EncryptionKey) != "" {
			configured = "Configured"
		}
		version := s.config.EncryptionKeyVersion
		if version < 1 {
			version = 1
		}
		return []AdminSectionEntry{{Name: "Encryption key", Value: configured}, {Name: "Key version", Value: fmt.Sprint(version)}}
	}},
	{Path: "/security/keypair", Title: "Security Keypair", Description: "Manage the project security keypair and its published encryption identity.", Active: "security-keypair"},
	{Path: "/security/thanks", Title: "Acknowledgments", Description: "Review public security researcher acknowledgments.", Active: "security-thanks", Entries: func(s *Server) []AdminSectionEntry {
		count := "Unavailable"
		if s.securityReportService != nil {
			if entries, err := s.securityReportService.Thanks(context.Background()); err == nil {
				count = fmt.Sprint(len(entries))
			}
		}
		return []AdminSectionEntry{{Name: "Public acknowledgments", Value: count}, {Name: "Public page", Value: "/server/security/thanks"}}
	}},
	{Path: "/network/tor", Title: "Tor", Description: "Manage the Tor hidden service, settings, and address lifecycle.", Active: "tor"},
	{Path: "/network/i2p", Title: "I2P", Description: "Manage the I2P eepsite provider, settings, and destination status.", Active: "i2p"},
	{Path: "/network/geoip", Title: "GeoIP", Description: "Review GeoIP database status and manage country access policy.", Active: "geoip"},
	{Path: "/network/blocklists", Title: "Blocklists", Description: "Manage network blocklist policy, sources, update status, and IP checks.", Active: "blocklists"},
	{Path: "/moderation/users", Title: "User moderation", Description: "Review user accounts and account moderation controls.", Active: "moderation-users"},
	{Path: "/users/invites", Title: "Invites", Description: "Create and revoke expiring invitations for regular user accounts.", Active: "invites", Entries: func(s *Server) []AdminSectionEntry {
		usersEnabled := "Disabled"
		if s.config.Server.UsersEnabled {
			usersEnabled = "Enabled"
		}
		return []AdminSectionEntry{{Name: "User accounts", Value: usersEnabled}, {Name: "Registration policy", Value: s.config.Server.RegistrationMode}, {Name: "Invitation management", Value: "Available"}}
	}},
	{Path: "/backup", Title: "Backup", Description: "Create and verify full backup archives, review retention policy, and validate existing archives.", Active: "backup", Entries: func(s *Server) []AdminSectionEntry {
		b := s.config.Server.Backup
		return []AdminSectionEntry{
			{Name: "Scheduled backups", Value: fmt.Sprint(b.Enabled)},
			{Name: "Hourly incremental backups", Value: fmt.Sprint(b.HourlyEnabled)},
			{Name: "Full backups retained", Value: fmt.Sprint(b.Retention.MaxBackups)},
			{Name: "Weekly backups retained", Value: fmt.Sprint(b.Retention.KeepWeekly)},
			{Name: "Monthly backups retained", Value: fmt.Sprint(b.Retention.KeepMonthly)},
			{Name: "Yearly backups retained", Value: fmt.Sprint(b.Retention.KeepYearly)},
			{Name: "Maximum total size", Value: b.Retention.MaxTotalSize},
			{Name: "Backup encryption", Value: fmt.Sprint(b.EncryptionEnabled)},
		}
	}},
	{Path: "/maintenance", Title: "Maintenance", Description: "Review maintenance status, recovery settings, and filesystem capacity.", Active: "maintenance"},
	{Path: "/compliance", Title: "Compliance", Description: "Review enabled standards, current control findings, and data requests.", Active: "compliance", Entries: func(s *Server) []AdminSectionEntry {
		if s.complianceService == nil {
			return []AdminSectionEntry{{Name: "Compliance status", Value: "Unavailable"}}
		}
		states := s.complianceService.StandardStates()
		enabled := 0
		for _, state := range states {
			if state.Enabled {
				enabled++
			}
		}
		entries := []AdminSectionEntry{{Name: "Enabled standards", Value: fmt.Sprintf("%d of %d", enabled, len(states))}, {Name: "Assessment model", Value: "Deterministic control inventory"}}
		return entries
	}},
	{Path: "/tracking", Title: "Tracking", Description: "Configure consent-gated analytics and preview the generated provider script.", Active: "tracking", Entries: func(s *Server) []AdminSectionEntry {
		state := "Disabled"
		if s.config.Server.Tracking.Type != "" && s.config.Server.Tracking.Type != "none" {
			state = "Enabled"
		}
		return []AdminSectionEntry{{Name: "Analytics tracking", Value: state}, {Name: "Provider", Value: s.config.Server.Tracking.Type}, {Name: "Tracking identifier", Value: s.config.Server.Tracking.ID}}
	}},
	{Path: "/web", Title: "Web Settings", Description: "Configure cross-origin access, privacy signals, and public report limits.", Active: "web", Entries: func(s *Server) []AdminSectionEntry {
		robots := "No custom rules"
		if len(s.config.Server.Robots.Allow)+len(s.config.Server.Robots.Deny) > 0 {
			robots = fmt.Sprintf("%d allow rules, %d deny rules", len(s.config.Server.Robots.Allow), len(s.config.Server.Robots.Deny))
		}
		return []AdminSectionEntry{{Name: "Public domains", Value: s.config.Server.Domain}, {Name: "CORS origins", Value: s.config.Server.CORS}, {Name: "TLS", Value: fmt.Sprint(s.config.Server.TLSEnabled)}, {Name: "Robots policy", Value: robots}}
	}},
	{Path: "/web/robots", Title: "Robots Settings", Description: "Review the configured robots.txt allow and deny rules.", Active: "web", Entries: func(s *Server) []AdminSectionEntry {
		return []AdminSectionEntry{{Name: "Allow rules", Value: strings.Join(s.config.Server.Robots.Allow, ", ")}, {Name: "Deny rules", Value: strings.Join(s.config.Server.Robots.Deny, ", ")}}
	}},
	{Path: "/web/security", Title: "Security.txt Settings", Description: "Review the security.txt expiry and reporting contacts.", Active: "web", Entries: func(s *Server) []AdminSectionEntry {
		return []AdminSectionEntry{{Name: "Expires", Value: s.config.Server.Security.Expires}, {Name: "Private vulnerability reporting", Value: s.config.Server.Security.ReportURL}, {Name: "Security contact email", Value: s.config.Server.Security.Contact}}
	}},
	{Path: "/web/well-known", Title: "Well-known Endpoints", Description: "Review generated well-known resources and their public endpoints.", Active: "web", Entries: func(s *Server) []AdminSectionEntry {
		return []AdminSectionEntry{{Name: "Security contact policy", Value: "/.well-known/security.txt"}, {Name: "Public PGP key", Value: "/.well-known/pgp-key.asc"}, {Name: "Robots policy", Value: "/robots.txt"}}
	}},
	{Path: "/notifications", Title: "Notifications", Description: "Review server-wide notification channels and policy.", Active: "notifications", Entries: func(s *Server) []AdminSectionEntry {
		state := "Disabled"
		if s.emailMailer != nil {
			state = "Configured"
		}
		return []AdminSectionEntry{{Name: "Email delivery", Value: state}, {Name: "Email sender", Value: s.config.Server.Email.FromEmail}}
	}},
	{Path: "/admins", Title: "Administrators", Description: "Review configured server administrator accounts and manage your own invitations.", Active: "admins", Entries: func(s *Server) []AdminSectionEntry {
		count := "Unavailable"
		if s.db != nil {
			var admins int
			if err := s.db.Read(context.Background(), func(read database.ReadQuerier) error {
				return read.QueryRow("SELECT COUNT(*) FROM admins").Scan(&admins)
			}); err == nil {
				count = fmt.Sprint(admins)
			}
		}
		return []AdminSectionEntry{{Name: "Server administrator accounts", Value: count}, {Name: "Administrator invitations", Value: "/server/" + s.config.Server.AdminPath + "/admins"}}
	}},
	{Path: "/updates", Title: "Updates", Description: "Review the configured release channel and update status.", Active: "updates", Entries: func(s *Server) []AdminSectionEntry {
		entries := []AdminSectionEntry{
			{Name: "Release channel", Value: s.config.Server.Update.Branch},
			{Name: "Automatic installation", Value: fmt.Sprint(s.config.Server.Update.AutoInstall)},
			{Name: "Defer window", Value: fmt.Sprintf("%d days", s.config.Server.Update.DeferDays)},
		}
		if status, found, err := s.loadUpdateStatus(context.Background()); err == nil && found {
			entries = append(entries, AdminSectionEntry{Name: "Update status", Value: status.State})
			if status.AvailableVersion != "" {
				entries = append(entries, AdminSectionEntry{Name: "Available version", Value: status.AvailableVersion})
			}
			if status.ManualCommand != "" {
				entries = append(entries, AdminSectionEntry{Name: "Action", Value: status.ManualCommand})
			}
		}
		return entries
	}},
	{Path: "/nodes", Title: "Cluster nodes", Description: "Review registered build and cluster nodes.", Active: "nodes"},
}

func (s *Server) handleComplianceStandardsAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.complianceService == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.compliance_unavailable")
		return
	}
	switch r.Method {
	case http.MethodGet:
		apiresponse.Success(w, s.complianceService.StandardStates())
	case http.MethodPatch:
		account := admin.FromContext(r.Context())
		if account == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var request struct {
			Standard compliance.Standard `json:"standard"`
			Enabled  *bool               `json:"enabled"`
		}
		if decoder.Decode(&request) != nil || decoder.Decode(&struct{}{}) != io.EOF || request.Standard == "" || request.Enabled == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		if len(compliance.ControlsForStandard(request.Standard)) == 0 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.compliance_standard_unsupported")
			return
		}
		before := false
		for _, state := range s.complianceService.StandardStates() {
			if state.Standard == request.Standard {
				before = state.Enabled
				break
			}
		}
		if err := config.SetComplianceStandard(string(request.Standard), *request.Enabled); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.settings_unavailable")
			return
		}
		changed, err := s.complianceService.SetStandardEnabled(request.Standard, *request.Enabled)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.compliance_standard_unsupported")
			return
		}
		if s.config.Server.Compliance == nil {
			s.config.Server.Compliance = make(map[string]bool)
		}
		s.config.Server.Compliance[string(request.Standard)] = *request.Enabled
		if changed {
			action := "compliance.standard_disabled"
			if *request.Enabled {
				action = "compliance.standard_enabled"
			}
			if err := s.logComplianceAudit(r, account, action, "compliance.standard", fmt.Sprintf("standard=%s prior=%t enabled=%t", request.Standard, before, *request.Enabled)); err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
				return
			}
		}
		apiresponse.Success(w, map[string]any{"standard": request.Standard, "enabled": *request.Enabled, "changed": changed})
	default:
		w.Header().Set("Allow", "GET, PATCH")
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handleComplianceStatusAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if s.complianceService == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.compliance_unavailable")
		return
	}
	apiresponse.Success(w, s.complianceService.Assessments())
}

func (s *Server) handleComplianceReportAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.complianceService == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.compliance_unavailable")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/compliance/report"
	if r.Method == http.MethodPost && r.URL.Path == base {
		account := admin.FromContext(r.Context())
		if account == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var request struct {
			Standard *compliance.Standard `json:"standard"`
		}
		err := decoder.Decode(&request)
		if err != nil && err != io.EOF || decoder.Decode(&struct{}{}) != io.EOF {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		record, err := s.complianceService.GenerateReport(r.Context(), request.Standard)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.compliance_report_failed")
			return
		}
		if err := s.logComplianceAudit(r, account, "compliance.report_generated", "compliance.report", "report_type=assessment report_id="+record.ID); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
			return
		}
		apiresponse.Write(w, http.StatusAccepted, map[string]any{"report_id": record.ID, "status": record.Status})
		return
	}
	if r.Method == http.MethodGet && strings.HasPrefix(r.URL.Path, base+"/") {
		id := strings.TrimPrefix(r.URL.Path, base+"/")
		if id == "" || strings.Contains(id, "/") {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.compliance_report_not_found")
			return
		}
		record, err := s.complianceService.GetReport(r.Context(), id)
		if errors.Is(err, compliance.ErrRecordNotFound) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.compliance_report_not_found")
			return
		}
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.compliance_report_failed")
			return
		}
		if record.Status != "completed" {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusAccepted)
			return
		}
		writeComplianceSnapshotDownload(w, record)
		return
	}
	w.Header().Set("Allow", "GET, POST")
	apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
}

func writeComplianceSnapshotDownload(w http.ResponseWriter, record *compliance.ReportRecord) {
	if record == nil || record.Snapshot == nil {
		w.WriteHeader(http.StatusAccepted)
		return
	}
	data, err := json.MarshalIndent(record.Snapshot, "", "  ")
	if err != nil {
		w.WriteHeader(http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="compliance-report-`+record.ID+`.json"`)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(append(data, '\n'))
}

func (s *Server) handleAdminComplianceReportDownloadPage(w http.ResponseWriter, r *http.Request) {
	if s.requireAdmin(w, r) == nil {
		return
	}
	if s.complianceService == nil {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.compliance_unavailable")
		return
	}
	record, err := s.complianceService.GetReport(r.Context(), r.PathValue("report_id"))
	if errors.Is(err, compliance.ErrRecordNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.compliance_report_failed")
		return
	}
	if record.Status != "completed" {
		w.Header().Set("Retry-After", "2")
		w.WriteHeader(http.StatusAccepted)
		return
	}
	writeComplianceSnapshotDownload(w, record)
}

func (s *Server) handleAdminComplianceBreachReportPage(w http.ResponseWriter, r *http.Request) {
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	if s.complianceService == nil {
		localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.compliance_unavailable")
		return
	}
	standard := compliance.Standard(strings.ToLower(strings.TrimSpace(r.URL.Query().Get("authority"))))
	enabled := false
	for _, state := range s.complianceService.StandardStates() {
		if state.Standard == standard && state.Enabled {
			enabled = true
			break
		}
	}
	if !enabled {
		apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "AUTHORITY_NOT_ENABLED", "requested authority is not enabled")
		return
	}
	format := strings.ToLower(strings.TrimSpace(r.URL.Query().Get("format")))
	if format == "" {
		format = "json"
	}
	if format != "json" && format != "md" {
		apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "format must be json or md")
		return
	}
	id := r.PathValue("breach_id")
	breach, err := s.complianceService.GetBreach(r.Context(), id)
	if errors.Is(err, compliance.ErrRecordNotFound) {
		http.NotFound(w, r)
		return
	}
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.compliance_unavailable")
		return
	}
	events, err := s.complianceService.BreachTimeline(r.Context(), id)
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.compliance_unavailable")
		return
	}
	report := map[string]any{
		"breach_id": breach.ID, "standard": standard, "generated_at": time.Now().UTC(),
		"severity": breach.Severity, "type": breach.Type, "summary": breach.Summary,
		"description": breach.Description, "occurred_at": breach.OccurredAt,
		"discovered_at": breach.DiscoveredAt, "notify_deadline": complianceNotificationDeadline(breach, s.complianceService.StandardStates()),
		"affected_count": breach.AffectedCount, "affected_data": breach.AffectedData,
		"containment": breach.Containment, "root_cause": breach.RootCause,
		"remediation": breach.Remediation, "notification_counts": map[string]int{"queued": 0, "sent": 0, "failed": 0},
		"timeline": events,
	}
	if err := s.logComplianceAuditUser(r, account, "compliance.breach_report_generated", "compliance.breach", "breach_id="+breach.ID+" standard="+string(standard)+" format="+format); err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
		return
	}
	if format == "md" {
		data := fmt.Sprintf("# Breach report: %s\n\n- Standard: %s\n- Generated: %s\n- Severity: %s\n- Type: %s\n- Occurred: %s\n- Discovered: %s\n- Notify by: %s\n- Affected users: %d\n\n## Summary\n\n%s\n\n## Description\n\n%s\n\n## Affected data\n\n%s\n\n## Containment\n\n%s\n\n## Root cause\n\n%s\n\n## Remediation\n\n%s\n\n## Timeline\n", breach.ID, standard, report["generated_at"], breach.Severity, breach.Type, breach.OccurredAt.Format(time.RFC3339), breach.DiscoveredAt.Format(time.RFC3339), report["notify_deadline"], breach.AffectedCount, breach.Summary, breach.Description, strings.Join(breach.AffectedData, ", "), breach.Containment, breach.RootCause, breach.Remediation)
		for _, event := range events {
			data += fmt.Sprintf("\n- %s: %s (%s)", event.CreatedAt.Format(time.RFC3339), event.Status, event.Actor)
		}
		w.Header().Set("Content-Type", "text/markdown; charset=utf-8")
		w.Header().Set("Content-Disposition", `attachment; filename="breach-report-`+breach.ID+"-"+string(standard)+`.md"`)
		_, _ = w.Write([]byte(data + "\n"))
		return
	}
	data, err := json.MarshalIndent(report, "", "  ")
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.compliance_report_failed")
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", `attachment; filename="breach-report-`+breach.ID+"-"+string(standard)+`.json"`)
	_, _ = w.Write(append(data, '\n'))
}

func complianceNotificationDeadline(breach *compliance.Breach, standards []compliance.StandardState) time.Time {
	window := map[string]time.Duration{"critical": 0, "high": 24 * time.Hour, "medium": 72 * time.Hour, "low": 7 * 24 * time.Hour}[strings.ToLower(breach.Severity)]
	for _, state := range standards {
		if !state.Enabled {
			continue
		}
		var standardWindow time.Duration
		switch state.Standard {
		case compliance.StandardGDPR:
			standardWindow = 72 * time.Hour
		case compliance.StandardPDPA:
			standardWindow = 72 * time.Hour
		case compliance.StandardHIPAA:
			standardWindow = 60 * 24 * time.Hour
		}
		if standardWindow > 0 && (window == 0 || standardWindow < window) {
			window = standardWindow
		}
	}
	return breach.DiscoveredAt.Add(window)
}

func (s *Server) handleComplianceBreachesAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	if s.complianceService == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.compliance_unavailable")
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/compliance/breaches"
	if r.Method == http.MethodGet && r.URL.Path == base {
		limit := 100
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > 100 {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.limit_range_invalid")
				return
			}
			limit = parsed
		}
		breaches, err := s.complianceService.ListBreaches(r.Context(), limit)
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.compliance_unavailable")
			return
		}
		apiresponse.Success(w, map[string]any{"breaches": breaches})
		return
	}
	if strings.HasPrefix(r.URL.Path, base+"/") {
		rest := strings.TrimPrefix(r.URL.Path, base+"/")
		parts := strings.Split(rest, "/")
		id := parts[0]
		if id == "" {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.breach_not_found")
			return
		}
		if r.Method == http.MethodGet {
			breach, err := s.complianceService.GetBreach(r.Context(), id)
			if errors.Is(err, compliance.ErrRecordNotFound) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.breach_not_found")
				return
			}
			if err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.compliance_unavailable")
				return
			}
			if len(parts) == 1 {
				apiresponse.Success(w, breach)
				return
			}
			if len(parts) == 2 {
				switch parts[1] {
				case "affected":
					apiresponse.Success(w, map[string]any{"affected_count": breach.AffectedCount, "affected_data": breach.AffectedData})
					return
				case "report":
					r.SetPathValue("breach_id", id)
					s.handleAdminComplianceBreachReportPage(w, r)
					return
				case "timeline":
					events, err := s.complianceService.BreachTimeline(r.Context(), id)
					if err != nil {
						apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.compliance_unavailable")
						return
					}
					apiresponse.Success(w, map[string]any{"events": events})
					return
				}
			}
		}
		if r.Method == http.MethodPost && len(parts) == 2 {
			statusByAction := map[string]compliance.BreachStatus{
				"investigate": compliance.BreachInvestigating,
				"contain":     compliance.BreachContained,
				"notify":      compliance.BreachNotifying,
				"resolve":     compliance.BreachResolved,
			}
			status, ok := statusByAction[parts[1]]
			if !ok {
				apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
				return
			}
			account := admin.FromContext(r.Context())
			if account == nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
				return
			}
			var rootCause, remediation *string
			if parts[1] == "resolve" {
				r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
				decoder := json.NewDecoder(r.Body)
				decoder.DisallowUnknownFields()
				var notes struct {
					RootCause   *string `json:"root_cause"`
					Remediation *string `json:"remediation"`
				}
				decodeErr := decoder.Decode(&notes)
				if decodeErr != io.EOF && (decodeErr != nil || decoder.Decode(&struct{}{}) != io.EOF) || notes.RootCause != nil && len(*notes.RootCause) > 4000 || notes.Remediation != nil && len(*notes.Remediation) > 4000 {
					apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.breach_resolution_invalid")
					return
				}
				rootCause, remediation = notes.RootCause, notes.Remediation
			}
			breach, previous, err := s.complianceService.UpdateBreach(r.Context(), id, status, nil, rootCause, remediation, account.Username)
			if errors.Is(err, compliance.ErrRecordNotFound) {
				apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.breach_not_found")
				return
			}
			if errors.Is(err, compliance.ErrInvalidTransition) {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "INVALID_TRANSITION", "errors.breach_status_transition_invalid")
				return
			}
			if err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.breach_update_failed")
				return
			}
			if err := s.logComplianceAudit(r, account, "compliance.breach_status_updated", "compliance.breach", fmt.Sprintf("breach_id=%s old_status=%s new_status=%s", breach.ID, previous, breach.Status)); err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.breach_audit_record_failed")
				return
			}
			apiresponse.Success(w, map[string]any{"id": breach.ID, "status": breach.Status})
			return
		}
	}
	if r.Method == http.MethodPost && r.URL.Path == base {
		r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var input struct {
			OccurredAt      string   `json:"occurred_at"`
			DiscoveredAt    string   `json:"discovered_at"`
			Severity        string   `json:"severity"`
			Type            string   `json:"type"`
			Summary         string   `json:"summary"`
			AffectedData    []string `json:"affected_data"`
			DetectionMethod string   `json:"detection_method"`
			AffectedCount   *int     `json:"affected_count"`
			Description     string   `json:"description"`
			Containment     string   `json:"containment"`
		}
		if decoder.Decode(&input) != nil || decoder.Decode(&struct{}{}) != io.EOF || input.AffectedCount != nil && *input.AffectedCount < 0 || len(input.AffectedData) == 0 || len(input.AffectedData) > 100 || !validBreachSeverity(input.Severity) || !validBreachDetectionMethod(input.DetectionMethod) || len(input.Type) == 0 || len(input.Type) > 128 || len(input.Summary) == 0 || len(input.Summary) > 512 || len(input.Description) == 0 || len(input.Description) > 10000 || len(input.Containment) > 10000 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.breach_fields_invalid")
			return
		}
		occurred, occurredErr := parseComplianceUTC(input.OccurredAt)
		discovered, discoveredErr := parseComplianceUTC(input.DiscoveredAt)
		if occurredErr != nil || discoveredErr != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.breach_fields_invalid")
			return
		}
		for _, category := range input.AffectedData {
			if strings.TrimSpace(category) == "" || len(category) > 128 {
				apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.breach_categories_invalid")
				return
			}
		}
		account := admin.FromContext(r.Context())
		if account == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
			return
		}
		actor := account.Username
		affectedCount := 0
		if input.AffectedCount != nil {
			affectedCount = *input.AffectedCount
		}
		breach, err := s.complianceService.CreateBreach(r.Context(), compliance.Breach{OccurredAt: occurred, DiscoveredAt: discovered, Severity: input.Severity, Type: input.Type, Summary: input.Summary, AffectedData: input.AffectedData, DetectionMethod: input.DetectionMethod, AffectedCount: affectedCount, Description: input.Description, Containment: input.Containment, Actor: actor})
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.breach_save_failed")
			return
		}
		if err := s.logComplianceAudit(r, account, "compliance.breach_reported", "compliance.breach", fmt.Sprintf("breach_id=%s affected_count=%d status=detected", breach.ID, breach.AffectedCount)); err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.breach_audit_record_failed")
			return
		}
		apiresponse.Write(w, http.StatusCreated, map[string]any{"id": breach.ID, "status": breach.Status})
		return
	}
	if r.Method == http.MethodPatch && strings.HasPrefix(r.URL.Path, base+"/") {
		id := strings.TrimPrefix(r.URL.Path, base+"/")
		if id == "" || strings.Contains(id, "/") {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.breach_not_found")
			return
		}
		r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var update struct {
			Status      *compliance.BreachStatus `json:"status"`
			Containment *string                  `json:"containment"`
			RootCause   *string                  `json:"root_cause"`
			Remediation *string                  `json:"remediation"`
		}
		if decoder.Decode(&update) != nil || decoder.Decode(&struct{}{}) != io.EOF || update.Status == nil && update.Containment == nil && update.RootCause == nil && update.Remediation == nil || update.Status != nil && !compliance.ValidBreachStatus(*update.Status) || update.Containment != nil && len(*update.Containment) > 10000 || update.RootCause != nil && len(*update.RootCause) > 4000 || update.Remediation != nil && len(*update.Remediation) > 4000 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.breach_resolution_invalid")
			return
		}
		status := compliance.BreachStatus("")
		if update.Status != nil {
			status = *update.Status
		}
		account := admin.FromContext(r.Context())
		if account == nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnauthorized, "errors.admin_session_required")
			return
		}
		breach, prior, err := s.complianceService.UpdateBreach(r.Context(), id, status, update.Containment, update.RootCause, update.Remediation, account.Username)
		if errors.Is(err, compliance.ErrRecordNotFound) {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.breach_not_found")
			return
		}
		if errors.Is(err, compliance.ErrInvalidTransition) {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusUnprocessableEntity, "INVALID_TRANSITION", "errors.breach_status_transition_invalid")
			return
		}
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.breach_update_failed")
			return
		}
		{
			details := fmt.Sprintf("breach_id=%s old_status=%s new_status=%s", breach.ID, prior, breach.Status)
			if err := s.logComplianceAudit(r, account, "compliance.breach_status_updated", "compliance.breach", details); err != nil {
				apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.breach_audit_record_failed")
				return
			}
		}
		apiresponse.Success(w, map[string]any{"id": breach.ID, "status": breach.Status})
		return
	}
	w.Header().Set("Allow", "PATCH, POST")
	apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
}

func validBreachSeverity(value string) bool {
	switch value {
	case "critical", "high", "medium", "low":
		return true
	default:
		return false
	}
}

func validBreachDetectionMethod(value string) bool {
	switch value {
	case "automated", "manual", "external":
		return true
	default:
		return false
	}
}

func parseComplianceUTC(value string) (time.Time, error) {
	if !strings.HasSuffix(value, "Z") && !strings.HasSuffix(value, "+00:00") {
		return time.Time{}, fmt.Errorf("timestamp is not UTC")
	}
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return time.Time{}, err
	}
	return parsed.UTC(), nil
}

func (s *Server) logComplianceAudit(r *http.Request, account *admin.Account, action, resource, details string) error {
	if s.auditService == nil {
		return errors.New("audit service is unavailable")
	}
	return s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: int64(account.ID), Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: action, Category: "compliance", Severity: "warning", Resource: resource, Details: details, IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true})
}

func (s *Server) logComplianceAuditUser(r *http.Request, account *UserContext, action, resource, details string) error {
	if s.auditService == nil {
		return errors.New("audit service is unavailable")
	}
	return s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: account.ID, Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: action, Category: "compliance", Severity: "warning", Resource: resource, Details: details, IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true})
}

func (s *Server) handleAdminComplianceReportForm(w http.ResponseWriter, r *http.Request) {
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 4096)
	if r.ParseForm() != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	var requested *compliance.Standard
	if value := r.FormValue("standard"); value != "" {
		standard := compliance.Standard(value)
		requested = &standard
	}
	record, err := s.complianceService.GenerateReport(r.Context(), requested)
	if err != nil {
		localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.compliance_report_failed")
		return
	}
	if err := s.logComplianceAuditUser(r, account, "compliance.report_generated", "compliance.report", "report_type=assessment report_id="+record.ID); err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.audit_event_record_failed")
		return
	}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/compliance?report="+url.QueryEscape(record.ID), http.StatusSeeOther)
}

func (s *Server) handleAdminComplianceBreachForm(w http.ResponseWriter, r *http.Request) {
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 64*1024)
	if r.ParseForm() != nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	occurred, occurredErr := parseComplianceUTC(r.FormValue("occurred_at"))
	discovered, discoveredErr := parseComplianceUTC(r.FormValue("discovered_at"))
	count := 0
	var countErr error
	if rawCount := strings.TrimSpace(r.FormValue("affected_count")); rawCount != "" {
		count, countErr = strconv.Atoi(rawCount)
	}
	affectedData := strings.Split(r.FormValue("affected_data"), ",")
	severity := strings.TrimSpace(r.FormValue("severity"))
	typeName := strings.TrimSpace(r.FormValue("type"))
	summary := strings.TrimSpace(r.FormValue("summary"))
	detectionMethod := strings.TrimSpace(r.FormValue("detection_method"))
	description, containment := strings.TrimSpace(r.FormValue("description")), strings.TrimSpace(r.FormValue("containment"))
	if occurredErr != nil || discoveredErr != nil || countErr != nil || count < 0 || len(affectedData) == 0 || len(affectedData) > 100 || !validBreachSeverity(severity) || !validBreachDetectionMethod(detectionMethod) || typeName == "" || len(typeName) > 128 || summary == "" || len(summary) > 512 || description == "" || len(description) > 10000 || len(containment) > 10000 {
		localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.breach_fields_invalid")
		return
	}
	for i := range affectedData {
		affectedData[i] = strings.TrimSpace(affectedData[i])
		if affectedData[i] == "" || len(affectedData[i]) > 128 {
			localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.breach_categories_invalid")
			return
		}
	}
	breach, err := s.complianceService.CreateBreach(r.Context(), compliance.Breach{OccurredAt: occurred, DiscoveredAt: discovered, Severity: severity, Type: typeName, Summary: summary, AffectedData: affectedData, DetectionMethod: detectionMethod, AffectedCount: count, Description: description, Containment: containment, Actor: account.Username})
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.breach_save_failed")
		return
	}
	if err := s.logComplianceAuditUser(r, account, "compliance.breach_reported", "compliance.breach", fmt.Sprintf("breach_id=%s affected_count=%d status=detected", breach.ID, breach.AffectedCount)); err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.breach_audit_event_record_failed")
		return
	}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/compliance/breaches/"+url.PathEscape(breach.ID), http.StatusSeeOther)
}

func (s *Server) handleAdminComplianceBreachesPage(w http.ResponseWriter, r *http.Request) {
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	breaches, err := s.complianceService.ListBreaches(r.Context(), 100)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Compliance breach records could not be loaded", err)
		return
	}
	data := AdminSectionPageData{PageData: PageData{Title: "Compliance breaches", Active: "compliance", User: account, NoIndex: true}, Description: "Data breach records", ComplianceBreaches: breaches}
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Compliance breach page could not be rendered", err)
	}
}

func (s *Server) handleAdminComplianceBreachPage(w http.ResponseWriter, r *http.Request) {
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	id := r.PathValue("breach_id")
	if r.Method == http.MethodGet {
		breach, err := s.complianceService.GetBreach(r.Context(), id)
		if errors.Is(err, compliance.ErrRecordNotFound) {
			http.NotFound(w, r)
			return
		}
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Compliance breach could not be loaded", err)
			return
		}
		events, err := s.complianceService.BreachTimeline(r.Context(), id)
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Compliance breach timeline could not be loaded", err)
			return
		}
		data := AdminSectionPageData{PageData: PageData{Title: "Breach details", Active: "compliance", User: account, NoIndex: true}, Description: "Breach details and lifecycle", ComplianceBreach: breach, ComplianceEvents: events}
		statusOrder := []compliance.BreachStatus{compliance.BreachDetected, compliance.BreachInvestigating, compliance.BreachContained, compliance.BreachNotifying, compliance.BreachRemediated, compliance.BreachResolved}
		for index, status := range statusOrder {
			if status == breach.Status && index+1 < len(statusOrder) {
				data.ComplianceNextStatuses = statusOrder[index+1:]
				break
			}
		}
		s.populatePageData(&data.PageData, r)
		data.CSRFToken = s.GetCSRFToken(r)
		s.SetCSRFCookie(w, data.CSRFToken, r)
		if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Compliance breach page could not be rendered", err)
		}
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 32*1024)
	if r.ParseForm() != nil || s.csrfManager == nil || !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
		s.rejectCSRF(w, r)
		return
	}
	var status compliance.BreachStatus
	var containment, rootCause, remediation *string
	if action := r.PathValue("action"); action != "" {
		actions := map[string]compliance.BreachStatus{"investigate": compliance.BreachInvestigating, "contain": compliance.BreachContained, "notify": compliance.BreachNotifying, "resolve": compliance.BreachResolved}
		var ok bool
		status, ok = actions[action]
		if !ok {
			http.NotFound(w, r)
			return
		}
		if action == "resolve" {
			rootCauseValue := strings.TrimSpace(r.FormValue("root_cause"))
			remediationValue := strings.TrimSpace(r.FormValue("remediation"))
			if len(rootCauseValue) > 4000 || len(remediationValue) > 4000 {
				localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.breach_resolution_too_long")
				return
			}
			rootCause, remediation = &rootCauseValue, &remediationValue
		}
	} else {
		status = compliance.BreachStatus(strings.TrimSpace(r.FormValue("status")))
		value := strings.TrimSpace(r.FormValue("containment"))
		containment = &value
		rootCauseValue := strings.TrimSpace(r.FormValue("root_cause"))
		remediationValue := strings.TrimSpace(r.FormValue("remediation"))
		rootCause, remediation = &rootCauseValue, &remediationValue
		if status != "" && !compliance.ValidBreachStatus(status) || len(value) > 10000 || len(rootCauseValue) > 4000 || len(remediationValue) > 4000 || status == "" && r.FormValue("containment") == "" && r.FormValue("root_cause") == "" && r.FormValue("remediation") == "" {
			localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.breach_resolution_invalid")
			return
		}
	}
	breach, previous, err := s.complianceService.UpdateBreach(r.Context(), id, status, containment, rootCause, remediation, account.Username)
	if errors.Is(err, compliance.ErrRecordNotFound) {
		http.NotFound(w, r)
		return
	}
	if errors.Is(err, compliance.ErrInvalidTransition) {
		localizedHTTPError(w, r, http.StatusUnprocessableEntity, "errors.breach_status_cannot_move_backwards")
		return
	}
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Compliance breach could not be updated", err)
		return
	}
	if err := s.logComplianceAuditUser(r, account, "compliance.breach_status_updated", "compliance.breach", fmt.Sprintf("breach_id=%s old_status=%s new_status=%s", breach.ID, previous, breach.Status)); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Compliance breach audit record could not be saved", err)
		return
	}
	http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/compliance/breaches/"+url.PathEscape(id), http.StatusSeeOther)
}

func (s *Server) handleComplianceAuditAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	limit := 50
	if raw := r.URL.Query().Get("limit"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 1 || parsed > 100 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.limit_range_invalid")
			return
		}
		limit = parsed
	}
	offset := 0
	if raw := r.URL.Query().Get("cursor"); raw != "" {
		parsed, err := strconv.Atoi(raw)
		if err != nil || parsed < 0 {
			apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
			return
		}
		offset = parsed
	}
	filter := &audit.AuditFilter{Category: "compliance", Limit: limit, Offset: offset, Action: r.URL.Query().Get("event_type")}
	parseTime := func(key string) (*time.Time, error) {
		raw := r.URL.Query().Get(key)
		if raw == "" {
			return nil, nil
		}
		value, err := time.Parse(time.RFC3339, raw)
		if err != nil {
			return nil, err
		}
		value = value.UTC()
		return &value, nil
	}
	var err error
	filter.StartTime, err = parseTime("from")
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
		return
	}
	filter.EndTime, err = parseTime("to")
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
		return
	}
	if filter.StartTime != nil && filter.EndTime != nil && filter.EndTime.Before(*filter.StartTime) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusUnprocessableEntity, "errors.request_invalid")
		return
	}
	if s.auditService == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.audit_unavailable")
		return
	}
	if s.config == nil || !s.config.Server.Logs.Audit.Enabled {
		apiresponse.Success(w, map[string]any{"events": []any{}, "next_cursor": strconv.Itoa(offset)})
		return
	}
	events, err := s.auditService.Query(r.Context(), filter)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.audit_unavailable")
		return
	}
	type auditEntry struct {
		Actor     string    `json:"actor"`
		Event     string    `json:"event"`
		Timestamp time.Time `json:"timestamp"`
		SourceIP  string    `json:"source_ip"`
		UserAgent string    `json:"user_agent"`
	}
	result := make([]auditEntry, 0, len(events))
	for _, event := range events {
		actor := event.ActorID
		if actor == "" {
			actor = event.Username
		}
		result = append(result, auditEntry{
			Actor:     redactAuditText(actor),
			Event:     event.Action,
			Timestamp: event.Timestamp.UTC(),
			SourceIP:  event.IPAddress,
			UserAgent: redactAuditText(event.UserAgent),
		})
	}
	apiresponse.Success(w, map[string]any{"events": result, "next_cursor": strconv.Itoa(offset + len(events))})
}

func (s *Server) handleAdminComplianceDashboard(w http.ResponseWriter, r *http.Request, account *UserContext) {
	data := AdminSectionPageData{PageData: PageData{Title: "Compliance", Active: "compliance", User: account}, Description: "Review enabled standards and deterministic control assessment states."}
	if s.complianceService == nil {
		data.Error = "Compliance controls are unavailable."
	} else if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 4096)
		if err := r.ParseForm(); err != nil {
			data.Error = "The submitted form could not be read."
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			s.rejectCSRF(w, r)
			return
		} else {
			standard := compliance.Standard(r.FormValue("standard"))
			enabledText := r.FormValue("enabled")
			if enabledText != "true" && enabledText != "false" {
				data.Error = "Choose whether the standard should be enabled or disabled."
			} else {
				enabled := enabledText == "true"
				prior := false
				for _, state := range s.complianceService.StandardStates() {
					if state.Standard == standard {
						prior = state.Enabled
					}
				}
				if len(compliance.ControlsForStandard(standard)) == 0 {
					data.Error = "Choose a supported compliance standard."
				} else if err := config.SetComplianceStandard(string(standard), enabled); err != nil {
					data.Error = "The compliance setting could not be saved."
				} else if changed, err := s.complianceService.SetStandardEnabled(standard, enabled); err != nil {
					data.Error = "Choose a supported compliance standard."
				} else {
					if s.config.Server.Compliance == nil {
						s.config.Server.Compliance = make(map[string]bool)
					}
					s.config.Server.Compliance[string(standard)] = enabled
					if changed {
						action := "compliance.standard_disabled"
						if enabled {
							action = "compliance.standard_enabled"
						}
						if s.auditService != nil {
							_ = s.auditService.Log(r.Context(), &audit.AuditEvent{Timestamp: time.Now().UTC(), UserID: account.ID, Username: account.Username, ActorType: "admin", ActorID: account.Username, Action: action, Category: "compliance", Severity: "info", Resource: "compliance.standard", Details: fmt.Sprintf("standard=%s prior=%t enabled=%t", standard, prior, enabled), IPAddress: loginClientAddress(r), UserAgent: r.UserAgent(), Success: true})
						}
					}
					http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/compliance?saved=1", http.StatusSeeOther)
					return
				}
			}
		}
	}
	if r.Method == http.MethodGet && r.URL.Query().Get("saved") == "1" {
		data.Notice = "Compliance standard settings saved."
	}
	data.ComplianceReportID = r.URL.Query().Get("report")
	if s.complianceService != nil {
		data.ComplianceAssessments = s.complianceService.Assessments()
	}
	data.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, data.CSRFToken, r)
	data.NoIndex = true
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Compliance page could not be rendered", err)
	}
}

func (s *Server) handleAdminSection(w http.ResponseWriter, r *http.Request) {
	var restoreStarted chan struct{}
	relativePath := strings.TrimPrefix(r.URL.Path, "/server/"+s.config.Server.AdminPath)
	blocklistAction := strings.HasPrefix(relativePath, "/network/blocklists/sources/") || relativePath == "/network/blocklists/sources" || strings.HasPrefix(relativePath, "/network/blocklists/update")
	keypairAction := strings.HasPrefix(relativePath, "/security/keypair/")
	secretName := r.PathValue("name")
	secretRotation := strings.HasPrefix(relativePath, "/security/secrets/") && strings.HasSuffix(relativePath, "/rotate") && (secretName == "installation_secret" || secretName == "encryption_key")
	postAllowed := relativePath == "/branding" || relativePath == "/updates" || relativePath == "/backup" || relativePath == "/backup/settings" || relativePath == "/backup/password" || relativePath == "/backup/password/remove" || relativePath == "/logs" || relativePath == "/logs/settings" || relativePath == "/logs/test-format" || relativePath == "/database" || relativePath == "/database/test" || relativePath == "/security/allowlist" || relativePath == "/security/blocked-ips" || relativePath == "/security/thanks" || keypairAction || secretRotation || relativePath == "/network" || relativePath == "/network/geoip" || relativePath == "/network/geoip/update" || relativePath == "/network/blocklists" || blocklistAction || relativePath == "/network/tor" || relativePath == "/network/i2p" || relativePath == "/notifications" || relativePath == "/tracking" || relativePath == "/privacy" || relativePath == "/web" || relativePath == "/web/robots" || relativePath == "/web/security" || relativePath == "/compliance/standards"
	allow := "GET, HEAD"
	if postAllowed {
		allow = "GET, HEAD, POST"
	}
	pageMethod := r.Method == http.MethodGet || r.Method == http.MethodHead
	if !pageMethod && (r.Method != http.MethodPost || !postAllowed) {
		w.Header().Set("Allow", allow)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	if relativePath == "/logs" {
		s.handleAdminLogs(w, r, account)
		return
	}
	if relativePath == "/logs/settings" || relativePath == "/logs/test-format" {
		s.handleAdminLogsSettingsPage(w, r, account)
		return
	}
	if relativePath == "/database" || relativePath == "/database/test" {
		s.handleAdminDatabaseSettingsPage(w, r, account)
		return
	}
	if relativePath == "/compliance" || relativePath == "/compliance/standards" {
		s.handleAdminComplianceDashboard(w, r, account)
		return
	}
	if relativePath == "/network" {
		s.handleAdminNetworkPage(w, r, account)
		return
	}
	if relativePath == "/network/geoip" || relativePath == "/network/geoip/update" {
		s.handleAdminGeoIP(w, r, account)
		return
	}
	if relativePath == "/network/blocklists" || blocklistAction {
		s.handleAdminBlocklists(w, r, account)
		return
	}
	if relativePath == "/network/tor" {
		s.handleAdminTorPage(w, r, account)
		return
	}
	if relativePath == "/network/i2p" {
		s.handleI2PPage(w, r, account)
		return
	}
	if relativePath == "/security/blocked-ips" {
		s.handleAdminFirewall(w, r, account)
		return
	}
	if relativePath == "/security/thanks" {
		s.handleAdminSecurityThanks(w, r, account)
		return
	}
	if secretRotation {
		s.handleAdminSecretRotation(w, r, account, secretName)
		return
	}
	if relativePath == "/security/keypair" || keypairAction {
		s.handleAdminSecurityKeypair(w, r, account)
		return
	}
	if relativePath == "/security/encryption" {
		s.handleAdminEncryptionKey(w, r, account)
		return
	}
	if relativePath == "/maintenance" {
		s.handleAdminMaintenance(w, r, account)
		return
	}
	if relativePath == "/nodes" {
		s.handleAdminNodesPage(w, r, account)
		return
	}
	if relativePath == "/notifications" {
		s.handleAdminNotificationPolicyPage(w, r, account)
		return
	}
	if relativePath == "/web/robots" {
		s.handleAdminRobotsPage(w, r, account)
		return
	}
	if relativePath == "/web" {
		s.handleAdminWebSettingsPage(w, r, account)
		return
	}
	if relativePath == "/web/security" {
		s.handleAdminSecurityTxtPage(w, r, account)
		return
	}
	if relativePath == "/web/well-known" {
		s.handleAdminWellKnownPage(w, r, account)
		return
	}
	if relativePath == "/tracking" {
		s.handleAdminTrackingPage(w, r, account)
		return
	}
	if relativePath == "/privacy" {
		s.handleAdminPrivacyPage(w, r, account)
		return
	}

	definitionPath := relativePath
	if definitionPath == "/backup/settings" || definitionPath == "/backup/password" || definitionPath == "/backup/password/remove" {
		definitionPath = "/backup"
	}
	var definition *adminSectionDefinition
	for i := range adminSectionDefinitions {
		if adminSectionDefinitions[i].Path == definitionPath {
			definition = &adminSectionDefinitions[i]
			break
		}
	}
	if definition == nil {
		s.handle404(w, r)
		return
	}
	data := AdminSectionPageData{
		PageData:    PageData{Title: definition.Title, Active: definition.Active, User: account},
		Description: definition.Description,
	}
	if relativePath == "/security/allowlist" {
		data.AllowlistSection = true
		lang := i18n.Normalize(requestPageLanguage(r))
		data.Title = i18n.T(lang, "admin.allowlist.title")
		data.Description = i18n.T(lang, "admin.allowlist.description")
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
			if s.ipAllowlist == nil {
				data.Error = i18n.T(lang, "admin.allowlist.error_unavailable")
			} else if err := r.ParseForm(); err != nil {
				data.Error = i18n.T(lang, "admin.allowlist.error_form_read")
			} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
				data.Error = i18n.T(lang, "admin.allowlist.error_form_expired")
			} else {
				switch r.FormValue("action") {
				case "add":
					entry, err := s.ipAllowlist.Add(r.Context(), ipallowlist.Entry{CIDR: r.FormValue("cidr"), Description: r.FormValue("description"), AddedBy: account.Username})
					if err != nil {
						data.Error = i18n.T(lang, "admin.allowlist.error_invalid_entry")
					} else {
						s.logAllowlistChange(r, "security.ip_allowlisted", entry, "added_by="+account.Username)
						http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/security/allowlist?saved=1", http.StatusSeeOther)
						return
					}
				case "delete":
					id := strings.TrimSpace(r.FormValue("entry_id"))
					if _, err := ipallowlist.CIDRForID(id); err != nil {
						data.Error = i18n.T(lang, "admin.allowlist.error_invalid_id")
					} else {
						entries, listErr := s.ipAllowlist.List(r.Context())
						var removed *ipallowlist.Entry
						for i := range entries {
							if entries[i].ID == id {
								removed = &entries[i]
								break
							}
						}
						if listErr != nil || removed == nil {
							data.Error = i18n.T(lang, "admin.allowlist.error_entry_missing")
						} else if deleteErr := s.ipAllowlist.Delete(r.Context(), id); errors.Is(deleteErr, ipallowlist.ErrConfigEntry) {
							data.Error = i18n.T(lang, "admin.allowlist.error_remove")
						} else if deleteErr != nil {
							data.Error = i18n.T(lang, "admin.allowlist.error_remove")
						} else {
							s.logAllowlistChange(r, "security.ip_allowlist_removed", *removed, "removed_by="+account.Username)
							http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/security/allowlist?saved=1", http.StatusSeeOther)
							return
						}
					}
				case "check":
					data.AllowlistCheckIP = strings.TrimSpace(r.FormValue("ip"))
					entry, err := s.ipAllowlist.Check(r.Context(), data.AllowlistCheckIP)
					if err != nil {
						data.Error = i18n.T(lang, "admin.allowlist.error_invalid_ip")
					} else {
						data.AllowlistChecked = true
						data.AllowlistCheckEntry = entry
					}
				default:
					data.Error = i18n.T(lang, "admin.allowlist.error_invalid_action")
				}
			}
			if data.Error != "" {
				w.WriteHeader(http.StatusBadRequest)
			}
		} else if r.URL.Query().Get("saved") == "1" {
			data.Notice = i18n.T(lang, "admin.allowlist.notice_updated")
		}
		if s.ipAllowlist != nil {
			entries, err := s.ipAllowlist.List(r.Context())
			if err != nil {
				s.handleError(w, r, http.StatusInternalServerError, "Unable to load allowlist", err)
				return
			}
			data.AllowlistEntries = entries
		}
		s.populatePageData(&data.PageData, r)
		data.NoIndex = true
		if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
		}
		return
	}
	if relativePath == "/branding" {
		data.BrandingSection = true
		data.BrandingTitle = s.config.Server.ApplicationName
		data.BrandingTagline = s.config.Server.Tagline
		data.BrandingTheme = s.config.Server.UI.Theme
		data.BrandingAccent = s.config.Server.UI.Accent
		data.BrandingAccentValue = data.BrandingAccent
		if data.BrandingAccentValue == "" {
			data.BrandingAccentValue = "#007BFF"
		}
		data.BrandingAccentEnabled = data.BrandingAccent != ""
		for _, tag := range s.config.Server.SEO.Verification {
			switch tag.Name {
			case "google-site-verification":
				data.BrandingVerification.Google = tag.Content
			case "msvalidate.01":
				data.BrandingVerification.Bing = tag.Content
			case "yandex-verification":
				data.BrandingVerification.Yandex = tag.Content
			case "baidu-site-verification":
				data.BrandingVerification.Baidu = tag.Content
			case "p:domain_verify":
				data.BrandingVerification.Pinterest = tag.Content
			default:
				if tag.Property == "fb:domain_verification" {
					data.BrandingVerification.Facebook = tag.Content
				} else {
					data.BrandingVerification.Custom = append(data.BrandingVerification.Custom, tag)
				}
			}
		}
		for _, tag := range data.BrandingVerification.Custom {
			data.BrandingVerificationCustom = append(data.BrandingVerificationCustom, adminSEOFormTag{Name: tag.Name, Property: tag.Property, Content: tag.Content})
		}
		data.BrandingVerificationCustom = append(data.BrandingVerificationCustom, adminSEOFormTag{})
		verificationPage := adminSEOPageData{}
		if r.Method == http.MethodPost {
			r.Body = http.MaxBytesReader(w, r.Body, 3*paths.BrandAssetMaxSize+64*1024)
			var parseErr error
			if strings.HasPrefix(strings.ToLower(r.Header.Get("Content-Type")), "multipart/form-data") {
				parseErr = r.ParseMultipartForm(1 << 20)
				if r.MultipartForm != nil {
					defer func() {
						if err := r.MultipartForm.RemoveAll(); err != nil {
							log.Printf("failed to remove temporary multipart form files: %v", err)
						}
					}()
				}
			} else {
				parseErr = r.ParseForm()
			}
			if parseErr != nil {
				data.Error = "The submitted form could not be read."
			} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
				data.Error = "The form expired. Reload the page and try again."
			} else {
				title, tagline := r.FormValue("title"), r.FormValue("tagline")
				theme, accent := r.FormValue("theme"), r.FormValue("accent")
				if r.FormValue("accent_enabled") != "on" {
					accent = ""
				}
				images := make(map[string]string)
				verificationInput := seoVerificationFormInput(r, &verificationPage)
				verification, verificationErr := config.NormalizeSEOVerification(verificationInput)
				if verificationErr != nil {
					data.Error = i18n.T(data.Lang, "admin_seo_page.error_invalid")
				}
				if r.MultipartForm != nil {
					for formName, configName := range map[string]string{"logo_file": "logo", "favicon_file": "favicon", "og_image_file": "og_image"} {
						if files := r.MultipartForm.File[formName]; len(files) > 0 {
							if uploadErr := validateBrandingUpload(files[0]); uploadErr != nil {
								data.Error = uploadErr.Error()
								break
							}
							images[configName] = "pending"
						}
					}
				}
				if data.Error == "" && r.MultipartForm != nil {
					for formName, configName := range map[string]string{"logo_file": "logo", "favicon_file": "favicon", "og_image_file": "og_image"} {
						if images[configName] == "pending" {
							name, uploadErr := storeBrandingUpload(r.MultipartForm.File[formName][0])
							if uploadErr != nil {
								data.Error = uploadErr.Error()
								break
							}
							images[configName] = name
						}
					}
				}
				if data.Error != "" {
				} else if err := config.SetBrandingAndUIImages(title, tagline, theme, accent, images); err != nil {
					data.Error = err.Error()
				} else if err := config.SetSEOVerification(verificationInput); err != nil {
					data.Error = err.Error()
				} else {
					s.config.Server.SEO.Verification = verification
					s.config.Server.ApplicationName = strings.TrimSpace(title)
					s.config.Server.Tagline = strings.TrimSpace(tagline)
					s.config.Server.UI = config.WebUIConfig{Theme: strings.ToLower(strings.TrimSpace(theme)), Accent: strings.ToUpper(strings.TrimSpace(accent))}
					if name := images["logo"]; name != "" {
						s.config.Server.BrandingLogo = "/assets/" + name
					}
					if name := images["favicon"]; name != "" {
						s.config.Server.BrandingFavicon = "/assets/" + name
					}
					if name := images["og_image"]; name != "" {
						s.config.Server.SEO.OpenGraphImage = "/assets/" + name
					}
					http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/branding?saved=1", http.StatusSeeOther)
					return
				}
			}
			data.BrandingTitle = r.FormValue("title")
			data.BrandingTagline = r.FormValue("tagline")
			data.BrandingTheme = r.FormValue("theme")
			data.BrandingAccent = r.FormValue("accent")
			data.BrandingAccentValue = data.BrandingAccent
			data.BrandingAccentEnabled = r.FormValue("accent_enabled") == "on"
			data.BrandingVerification = config.SEOVerificationInput{Google: verificationPage.Google, Bing: verificationPage.Bing, Yandex: verificationPage.Yandex, Baidu: verificationPage.Baidu, Pinterest: verificationPage.Pinterest, Facebook: verificationPage.Facebook}
			data.BrandingVerificationCustom = verificationPage.CustomTags
			data.BrandingVerificationCustom = append(data.BrandingVerificationCustom, adminSEOFormTag{})
			w.WriteHeader(http.StatusBadRequest)
		} else if r.URL.Query().Get("saved") == "1" {
			data.Notice = "Branding settings saved."
		}
	}
	if relativePath == "/updates" {
		data.UpdateSection = true
		data.UpdateBranch = s.config.Server.Update.Branch
		data.UpdateAutoInstall = s.config.Server.Update.AutoInstall
		data.UpdateDeferDays = s.config.Server.Update.DeferDays
		data.UpdateCLIMinVersion = s.config.Server.Update.CLIMinVersion
		data.UpdateAgentMinVersion = s.config.Server.Update.AgentMinVersion
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				data.Error = "The submitted form could not be read."
			} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
				data.Error = "The form expired. Reload the page and try again."
			} else {
				settings := config.UpdateConfig{
					Branch:          strings.ToLower(strings.TrimSpace(r.FormValue("update.branch"))),
					AutoInstall:     r.FormValue("update.auto_install") == "on",
					CLIMinVersion:   strings.TrimSpace(r.FormValue("update.cli_min_version")),
					AgentMinVersion: strings.TrimSpace(r.FormValue("update.agent_min_version")),
				}
				settings.DeferDays, err = strconv.Atoi(strings.TrimSpace(r.FormValue("update.defer_days")))
				if err != nil {
					data.Error = "The defer window must be between 0 and 365 days."
				} else if err = config.SetUpdateConfig(settings); err != nil {
					data.Error = "The update settings are invalid or could not be saved: " + err.Error()
				} else {
					s.config.Server.Update = settings
					http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/updates?saved=1", http.StatusSeeOther)
					return
				}
			}
			data.UpdateBranch = r.FormValue("update.branch")
			data.UpdateAutoInstall = r.FormValue("update.auto_install") == "on"
			data.UpdateDeferDays, _ = strconv.Atoi(r.FormValue("update.defer_days"))
			data.UpdateCLIMinVersion = r.FormValue("update.cli_min_version")
			data.UpdateAgentMinVersion = r.FormValue("update.agent_min_version")
			w.WriteHeader(http.StatusBadRequest)
		} else if r.URL.Query().Get("saved") == "1" {
			data.Notice = "Release channel saved."
		}
	}
	if relativePath == "/backup" || relativePath == "/backup/settings" || relativePath == "/backup/password" || relativePath == "/backup/password/remove" {
		lang := i18n.Normalize(requestPageLanguage(r))
		backupMessage := func(key string) string { return i18n.T(lang, "admin.backup_page."+key) }
		data.BackupSettings = s.config.Server.Backup
		data.BackupImportSettings = s.config.Server.Import
		if data.BackupImportSettings == (config.ImportConfig{}) {
			data.BackupImportSettings = config.DefaultImportConfig()
		}
		if s.scheduler != nil {
			if task, ok := s.scheduler.State("backup_daily"); ok {
				data.BackupSettings.Schedule = task.Schedule
			}
		}
		if r.Method == http.MethodPost {
			if err := r.ParseForm(); err != nil {
				data.Error = backupMessage("error_form_read")
			} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
				data.Error = backupMessage("error_form_expired")
			} else {
				action := r.FormValue("action")
				switch relativePath {
				case "/backup/settings":
					action = "settings"
				case "/backup/password":
					action = "set_password"
				case "/backup/password/remove":
					action = "remove_password"
				}
				switch action {
				case "set_password":
					if _, err := s.adminService.VerifyCurrentPassword(r.Context(), int(account.ID), r.FormValue("current_password")); err != nil {
						data.Error = backupMessage("error_current_password")
					} else if password := r.FormValue("password"); len(password) < 12 || password != r.FormValue("confirm_password") {
						data.Error = backupMessage("error_password_policy")
					} else if err := config.SaveBackupEncryptionPassword(password, s.config.EncryptionKey); err != nil {
						data.Error = backupMessage("error_password_save")
					} else {
						s.config.Server.Backup.Password = password
						data.BackupSettings.Password = password
						s.auditAdminBackup(r, "backup.password_changed", "", true)
						data.Notice = backupMessage("notice_password_saved")
					}
				case "remove_password":
					if _, err := s.adminService.VerifyCurrentPassword(r.Context(), int(account.ID), r.FormValue("current_password")); err != nil {
						data.Error = backupMessage("error_current_password")
					} else if hasEnabledCompliance(s.config.Server.Compliance) {
						data.Error = backupMessage("error_compliance_password")
						w.WriteHeader(http.StatusConflict)
					} else if err := config.SaveBackupEncryptionPassword("", s.config.EncryptionKey); err != nil {
						data.Error = backupMessage("error_password_remove")
					} else {
						s.config.Server.Backup.Password = ""
						data.BackupSettings.Password = ""
						s.auditAdminBackup(r, "backup.password_removed", "", true)
						data.Notice = backupMessage("notice_password_removed")
					}
				case "create":
					filename, err := s.createAdminBackup(r.Context(), r.FormValue("password"))
					if err != nil {
						s.auditAdminBackup(r, "backup.failed", "", false)
						if notifyErr := s.NotifyAdministrators(r.Context(), "backup_failed", i18n.T(lang, "admin_notification_preferences.event_backup_failed"), err.Error(), "/server/"+s.config.Server.AdminPath+"/backup", "backup_failed", map[string]string{"error": err.Error()}); notifyErr != nil {
							log.Printf("manual page backup failure notification failed: %v", notifyErr)
						}
						data.Error = backupMessage("error_create")
					} else {
						s.auditAdminBackup(r, "backup.created", filename, true)
						if info, statErr := os.Stat(filename); statErr == nil {
							if notifyErr := s.NotifyAdministrators(r.Context(), "backup_complete", i18n.T(lang, "admin_notification_preferences.event_backup_complete"), filepath.Base(filename), "/server/"+s.config.Server.AdminPath+"/backup", "backup_complete", map[string]string{"filename": filepath.Base(filename), "size": fmt.Sprintf("%d bytes", info.Size())}); notifyErr != nil {
								log.Printf("manual page backup completion notification failed: %v", notifyErr)
							}
						}
						data.Notice = i18n.TranslateFormat(lang, "admin.backup_page.notice_created", map[string]string{"filename": filename})
					}
				case "test":
					backupFile := r.FormValue("backup_file")
					results, err := backup.VerifySet(paths.BackupDir(), backupFile, r.FormValue("password"), s.adminBackupVerificationOptions())
					data.BackupTestResults = results
					for _, result := range results {
						action := "backup.tested"
						if !result.Verified {
							action = "backup.verification_failed"
						}
						s.auditAdminBackup(r, action, result.Filename, result.Verified)
					}
					if err != nil {
						if len(results) == 0 {
							s.auditAdminBackup(r, "backup.verification_failed", backupFile, false)
						}
						data.Error = backupMessage("error_verification")
					} else {
						data.BackupTestResult = backupMessage("notice_verified")
					}
				case "restore":
					backupFile := r.FormValue("backup_file")
					encrypted := strings.HasSuffix(backupFile, ".tar.gz.enc")
					password := r.FormValue("password")
					scheduledPassword := r.FormValue("scheduled_backup_password")
					if !validBackupFilename(backupFile) || r.FormValue("confirm") != "RESTORE" {
						data.Error = backupMessage("error_restore_confirmation")
					} else if encrypted && (scheduledPassword == "" || strings.TrimSpace(scheduledPassword) != scheduledPassword) {
						data.Error = backupMessage("error_scheduled_password")
					} else if warnings, appVersion, err := s.verifyAdminBackupWithWarnings(backupFile, r.FormValue("password")); err != nil {
						data.Error = backupMessage("error_verify")
					} else if len(warnings) > 0 && r.FormValue("acknowledge_version") != appVersion {
						data.Error = backupMessage("warning_version_acknowledgement_required")
						data.BackupAcknowledgeVersion = appVersion
						data.BackupAcknowledgeFile = backupFile
						data.BackupTestResults = []backup.VerificationResult{{Filename: backupFile, AppVersion: appVersion, Verified: true, Warnings: warnings}}
					} else if started, err := s.queueAdminBackupRestore(backupFile, password, scheduledPassword, int64(account.ID), account.Username); err != nil {
						data.Error = backupMessage("error_restore_start")
					} else {
						restoreStarted = started
						data.Notice = backupMessage("notice_restore_accepted")
					}
				case "settings":
					settings, imports, err := backupSettingsFromForm(r, data.BackupSettings, data.BackupImportSettings)
					if err != nil {
						data.Error = backupMessage("error_settings_form")
					} else if backupRetentionNeedsConfirmation(settings.Retention) && r.FormValue("confirm_high") != "on" {
						data.Error = backupMessage("error_retention_confirmation")
						data.BackupSettings = settings
					} else if err := s.saveAdminBackupSettings(r.Context(), settings, imports); err != nil {
						data.Error = backupMessage("error_settings_save")
						data.BackupSettings = settings
						data.BackupImportSettings = imports
					} else {
						data.BackupSettings = settings
						data.BackupImportSettings = imports
						data.Notice = backupMessage("notice_settings_saved")
					}
				default:
					data.Error = backupMessage("error_unknown_action")
				}
			}
			if data.Error != "" {
				w.WriteHeader(http.StatusBadRequest)
			}
		} else if r.URL.Query().Get("started") == "1" {
			data.Notice = backupMessage("notice_task_started")
		}
		data.BackupFiles = s.listAdminBackupFiles()
	}
	if definition.Entries != nil {
		data.Entries = definition.Entries(s)
	}
	if relativePath == "/security/auth" {
		data.SecurityURL = s.adminSecurityPath(account.Username)
		userAccounts := "Disabled"
		if s.config.Server.UsersEnabled {
			userAccounts = "Enabled"
		}
		data.Entries = append(data.Entries,
			AdminSectionEntry{Name: "Administrator sign-in", Value: "Local username and password"},
			AdminSectionEntry{Name: "Regular user accounts", Value: userAccounts},
			AdminSectionEntry{Name: "User registration", Value: s.config.Server.RegistrationMode},
		)
		if s.adminService != nil {
			if status, err := s.adminService.GetSecurityStatus(r.Context(), int(account.ID)); err == nil {
				data.Entries = append(data.Entries,
					AdminSectionEntry{Name: "Two-factor authentication for this administrator", Value: map[bool]string{true: "Enabled", false: "Not enabled"}[status.TOTPEnabled]},
					AdminSectionEntry{Name: "Recovery keys remaining", Value: fmt.Sprint(status.RecoveryKeysRemaining)},
				)
			} else {
				data.Entries = append(data.Entries, AdminSectionEntry{Name: "Two-factor status", Value: "Unavailable"})
			}
		}
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	s.SetCSRFCookie(w, data.CSRFToken, r)
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		if restoreStarted != nil {
			close(restoreStarted)
		}
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
		return
	}
	if restoreStarted != nil {
		if flusher, ok := w.(http.Flusher); ok {
			flusher.Flush()
		}
		close(restoreStarted)
	}
}

func hasEnabledCompliance(standards map[string]bool) bool {
	for _, enabled := range standards {
		if enabled {
			return true
		}
	}
	return false
}

func (s *Server) handleAdminMaintenance(w http.ResponseWriter, r *http.Request, account *UserContext) {
	maintenance := s.config.Server.Maintenance
	if maintenance.RetryInterval <= 0 {
		maintenance.RetryInterval = 30 * time.Second
	}
	if maintenance.DiskThreshold < 1 || maintenance.DiskThreshold > 100 {
		maintenance.DiskThreshold = 90
	}
	if maintenance.LogRetentionDays < 1 {
		maintenance.LogRetentionDays = 7
	}
	backupRetention := s.config.Server.Backup.Retention
	data := AdminSectionPageData{
		PageData:           PageData{Title: "Maintenance", Active: "maintenance", User: account},
		Description:        "Review maintenance status, recovery settings, and filesystem capacity.",
		MaintenanceSection: true,
		Entries: []AdminSectionEntry{
			{Name: "Maintenance state", Value: map[bool]string{true: "Active", false: "Normal"}[s.maintenance.Load()]},
			{Name: "Database self-healing", Value: "Enabled"},
			{Name: "Retry interval", Value: maintenance.RetryInterval.String()},
			{Name: "Maximum failed attempts", Value: fmt.Sprint(maintenance.MaxAttempts)},
			{Name: "Disk cleanup threshold", Value: fmt.Sprintf("%d%%", maintenance.DiskThreshold)},
			{Name: "Log retention", Value: fmt.Sprintf("%d days", maintenance.LogRetentionDays)},
			{Name: "Backup retention policy", Value: fmt.Sprintf("%d full, %d weekly, %d monthly, %d yearly", backupRetention.MaxBackups, backupRetention.KeepWeekly, backupRetention.KeepMonthly, backupRetention.KeepYearly)},
		},
	}
	for _, volume := range []struct{ label, path string }{{"Logs", paths.LogDir()}, {"Backups", paths.BackupDir()}} {
		total, available, err := backup.VolumeSpace(volume.path)
		if err != nil || total <= 0 || available < 0 {
			data.Entries = append(data.Entries, AdminSectionEntry{Name: volume.label + " filesystem", Value: "Unavailable"})
			continue
		}
		usedPercent := (total - available) * 100 / total
		data.Entries = append(data.Entries, AdminSectionEntry{Name: volume.label + " filesystem", Value: fmt.Sprintf("%d%% used (%d bytes available)", usedPercent, available)})
	}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/section.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render maintenance page", err)
	}
}

func backupSettingsFromForm(r *http.Request, settings config.BackupConfig, imports config.ImportConfig) (config.BackupConfig, config.ImportConfig, error) {
	parse := func(name string) (int, error) {
		value, err := strconv.Atoi(strings.TrimSpace(r.FormValue(name)))
		if err != nil {
			return 0, fmt.Errorf("%s must be a whole number", strings.ReplaceAll(strings.ReplaceAll(name, "_", " "), ".", " "))
		}
		return value, nil
	}
	maxBackups, err := parse("backup.retention.max_backups")
	if err != nil {
		return config.BackupConfig{}, config.ImportConfig{}, err
	}
	weekly, err := parse("backup.retention.keep_weekly")
	if err != nil {
		return config.BackupConfig{}, config.ImportConfig{}, err
	}
	monthly, err := parse("backup.retention.keep_monthly")
	if err != nil {
		return config.BackupConfig{}, config.ImportConfig{}, err
	}
	yearly, err := parse("backup.retention.keep_yearly")
	if err != nil {
		return config.BackupConfig{}, config.ImportConfig{}, err
	}
	imports.MaxFiles, err = parse("import.max_files")
	if err != nil {
		return config.BackupConfig{}, config.ImportConfig{}, err
	}
	imports.MaxRatio, err = parse("import.max_ratio")
	if err != nil {
		return config.BackupConfig{}, config.ImportConfig{}, err
	}
	settings.Enabled = r.FormValue("backup.enabled") == "on"
	settings.HourlyEnabled = r.FormValue("backup.hourly_enabled") == "on"
	settings.Schedule = strings.TrimSpace(r.FormValue("backup.schedule"))
	settings.Retention = config.BackupRetentionConfig{
		MaxBackups: maxBackups, KeepWeekly: weekly, KeepMonthly: monthly,
		KeepYearly: yearly, MaxTotalSize: strings.TrimSpace(r.FormValue("backup.retention.max_total_size")),
	}
	imports.MaxArchiveSize = strings.TrimSpace(r.FormValue("import.max_archive_size"))
	imports.MaxExpandedSize = strings.TrimSpace(r.FormValue("import.max_expanded_size"))
	imports.MaxFileSize = strings.TrimSpace(r.FormValue("import.max_file_size"))
	return settings, imports, nil
}

func (s *Server) listAdminBackupFiles() []AdminBackupFile {
	entries, err := os.ReadDir(paths.BackupDir())
	if err != nil {
		return nil
	}
	files := make([]AdminBackupFile, 0, len(entries))
	for _, entry := range entries {
		if entry.IsDir() || (!strings.HasSuffix(entry.Name(), ".tar.gz") && !strings.HasSuffix(entry.Name(), ".tar.gz.enc")) {
			continue
		}
		info, err := entry.Info()
		if err != nil {
			continue
		}
		files = append(files, AdminBackupFile{
			Name: filepath.Base(entry.Name()), Size: info.Size(), Modified: info.ModTime().UTC().Format(time.RFC3339),
			Encrypted: strings.HasSuffix(entry.Name(), ".tar.gz.enc"),
		})
	}
	sort.Slice(files, func(i, j int) bool { return files[i].Modified > files[j].Modified })
	return files
}

func (s *Server) handleAdminScheduler(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	data := AdminSchedulerPageData{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "scheduler_page.title"), Active: "scheduler", User: account}}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if s.scheduler == nil {
		s.handleError(w, r, http.StatusServiceUnavailable, "Scheduler is unavailable", nil)
		return
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			data.Error = i18n.T(data.Lang, "scheduler_page.error_form_read")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = i18n.T(data.Lang, "scheduler_page.error_form_expired")
		} else {
			if err := s.applySchedulerForm(r); err != nil {
				data.Error = i18n.T(data.Lang, "scheduler_page.error_action")
			} else {
				selected := r.FormValue("task_id")
				if selected == "" {
					selected = r.URL.Query().Get("task")
				}
				w.Header().Set("Location", "/server/"+s.config.Server.AdminPath+"/scheduler?task="+url.QueryEscape(selected)+"&saved=1")
				w.WriteHeader(http.StatusSeeOther)
				return
			}
		}
		w.WriteHeader(http.StatusBadRequest)
		data.SelectedTask = r.FormValue("task_id")
	} else {
		data.SelectedTask = r.URL.Query().Get("task")
		if r.URL.Query().Get("saved") == "1" {
			data.Notice = i18n.T(data.Lang, "scheduler_page.notice_saved")
		}
	}
	data.Tasks, _ = s.scheduler.List(r.Context())
	if data.Error == "" {
		if _, found := findSchedulerTask(data.Tasks, data.SelectedTask); !found && len(data.Tasks) > 0 {
			data.SelectedTask = data.Tasks[0].ID
		}
	}
	if data.SelectedTask != "" {
		data.History, _ = s.scheduler.History(r.Context(), data.SelectedTask, 100)
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/scheduler.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render scheduler", err)
	}
}

func (s *Server) applySchedulerForm(r *http.Request) error {
	id := r.FormValue("task_id")
	_, ok := s.scheduler.State(id)
	if !ok {
		return fmt.Errorf("unknown scheduler task %q", id)
	}
	switch r.FormValue("action") {
	case "update":
		schedule := strings.TrimSpace(r.FormValue("schedule"))
		enabled, err := config.ParseBool(r.FormValue("enabled"), false)
		if err != nil {
			return fmt.Errorf("select whether the task is enabled")
		}
		return s.updateSchedulerTask(r.Context(), id, &schedule, &enabled)
	case "enable":
		enabled := true
		return s.updateSchedulerTask(r.Context(), id, nil, &enabled)
	case "disable":
		enabled := false
		return s.updateSchedulerTask(r.Context(), id, nil, &enabled)
	case "run":
		return s.scheduler.Trigger(id)
	default:
		return fmt.Errorf("unknown scheduler action")
	}
}

func (s *Server) updateSchedulerTask(ctx context.Context, id string, schedule *string, enabled *bool) error {
	previous, ok := s.scheduler.State(id)
	if !ok {
		return fmt.Errorf("unknown scheduler task %q", id)
	}
	if err := s.scheduler.UpdateTask(ctx, id, schedule, enabled); err != nil {
		return err
	}
	updated, _ := s.scheduler.State(id)
	if err := config.SaveSchedulerTask(id, updated.Schedule, updated.Enabled); err != nil {
		oldSchedule, oldEnabled := previous.Schedule, previous.Enabled
		_ = s.scheduler.UpdateTask(ctx, id, &oldSchedule, &oldEnabled)
		return fmt.Errorf("save scheduler configuration: %w", err)
	}
	return nil
}

func findSchedulerTask(tasks []scheduler.TaskState, id string) (scheduler.TaskState, bool) {
	for _, task := range tasks {
		if task.ID == id {
			return task, true
		}
	}
	return scheduler.TaskState{}, false
}

func (s *Server) handleAdminSchedulerAPI(w http.ResponseWriter, r *http.Request) {
	if s.scheduler == nil {
		writePreferenceJSON(w, http.StatusServiceUnavailable, map[string]any{"ok": false, "error": "SCHEDULER_UNAVAILABLE"})
		return
	}
	base := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/scheduler"
	relative := strings.Trim(strings.TrimPrefix(r.URL.Path, base), "/")
	parts := []string{}
	if relative != "" {
		parts = strings.Split(relative, "/")
	}
	if len(parts) == 0 {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writePreferenceJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED"})
			return
		}
		tasks, err := s.scheduler.List(r.Context())
		if err != nil {
			writePreferenceJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "error": "SCHEDULER_READ_FAILED"})
			return
		}
		writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": tasks})
		return
	}
	id := parts[0]
	if len(parts) == 1 && r.Method == http.MethodGet {
		state, ok := s.scheduler.State(id)
		if !ok {
			writePreferenceJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "TASK_NOT_FOUND"})
			return
		}
		writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": state})
		return
	}
	if len(parts) == 2 && parts[1] == "history" && r.Method == http.MethodGet {
		limit, offset := 20, 0
		if raw := r.URL.Query().Get("limit"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 1 || parsed > 100 {
				writePreferenceJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_LIMIT"})
				return
			}
			limit = parsed
		}
		if raw := r.URL.Query().Get("offset"); raw != "" {
			parsed, err := strconv.Atoi(raw)
			if err != nil || parsed < 0 {
				writePreferenceJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_OFFSET"})
				return
			}
			offset = parsed
		}
		history, err := s.scheduler.History(r.Context(), id, 100)
		if err != nil {
			writePreferenceJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "TASK_NOT_FOUND"})
			return
		}
		total := len(history)
		if offset > total {
			offset = total
		}
		end := min(offset+limit, total)
		writePreferenceJSON(w, http.StatusOK, map[string]any{
			"history": history[offset:end], "limit": limit, "offset": offset, "total": total,
		})
		return
	}
	if len(parts) == 1 && r.Method == http.MethodPatch {
		r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
		decoder := json.NewDecoder(r.Body)
		decoder.DisallowUnknownFields()
		var update struct {
			Schedule *string `json:"schedule"`
			Enabled  *bool   `json:"enabled"`
		}
		if err := decoder.Decode(&update); err != nil {
			writePreferenceJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST"})
			return
		}
		var trailing any
		if err := decoder.Decode(&trailing); err != io.EOF {
			writePreferenceJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_REQUEST"})
			return
		}
		if err := s.updateSchedulerTask(r.Context(), id, update.Schedule, update.Enabled); err != nil {
			writePreferenceJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "TASK_UPDATE_FAILED", "message": err.Error()})
			return
		}
		state, _ := s.scheduler.State(id)
		writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": state})
		return
	}
	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "run":
			if err := s.scheduler.Trigger(id); err != nil {
				writePreferenceJSON(w, http.StatusConflict, map[string]any{"ok": false, "error": "TASK_TRIGGER_FAILED", "message": err.Error()})
				return
			}
			writePreferenceJSON(w, http.StatusAccepted, map[string]any{"ok": true, "message": "task queued"})
			return
		case "enable", "disable":
			enabled := parts[1] == "enable"
			if err := s.updateSchedulerTask(r.Context(), id, nil, &enabled); err != nil {
				writePreferenceJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "TASK_UPDATE_FAILED", "message": err.Error()})
				return
			}
			state, _ := s.scheduler.State(id)
			writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": state})
			return
		}
	}
	writePreferenceJSON(w, http.StatusNotFound, map[string]any{"ok": false, "error": "NOT_FOUND"})
}

type UserProfilePageData struct {
	PageData
	Email         string
	PublicProfile users.PublicProfile
	Saved         bool
	Error         string
}

type UserTokensPageData struct {
	PageData
	Tokens       []users.APIToken
	CreatedToken string
	Error        string
}

type PreferencesData struct {
	PageData
	Languages          []i18n.Locale
	ConsentPreferences bool
	ConsentAnalytics   bool
	CCPAOptOut         bool
	TrackingEnabled    bool
	Saved              bool
	ConsentRequired    bool
	Redirect           string
}

type LoginPageData struct {
	PageData
	Error             string
	AllowRegistration bool
	ExternalProviders []LoginExternalProvider
}

type LoginExternalProvider struct {
	Type        string
	Name        string
	DisplayName string
}

type RegisterPageData struct {
	PageData
	Username string
	Email    string
	Message  string
	Error    string
}

// SettingsView is the typed view-model behind the admin settings page. It
// mirrors the server.yml shape the template renders, so a field the template
// asks for that the configuration does not actually carry is a compile-time
// error here rather than a 500 at render time.
type SettingsView struct {
	Server SettingsServerView
	Web    SettingsWebView
}

// SettingsServerView is the `server:` block as shown in the admin panel.
type SettingsServerView struct {
	Title      string
	Tagline    string
	FQDN       string
	Port       int
	Address    string
	Mode       string
	AdminPath  string
	APIVersion string
	SSL        SettingsSSLView
	Database   SettingsDatabaseView
}

// SettingsSSLView is the `server.ssl:` block as shown in the admin panel.
type SettingsSSLView struct {
	Enabled    bool
	MinVersion string
}

// SettingsDatabaseView is the `server.database:` block as shown in the admin
// panel. The DSN is deliberately absent — it carries credentials.
type SettingsDatabaseView struct {
	Driver      string
	MaxConns    int
	MaxIdleConn int
}

// SettingsWebView is the `web:` block as shown in the admin panel.
type SettingsWebView struct {
	CORS                 string
	CookieConsentEnabled bool
}

// ErrorData holds error page data
type ErrorData struct {
	PageData
	ErrorCode    int
	ErrorTitle   string
	ErrorLead    string
	ErrorMessage string
	ErrorDetails string
}

// percentOf returns used as a percentage of total. A zero total means the
// metric was never collected, so it reports 0 rather than dividing by zero.
func percentOf(used, total uint64) float64 {
	if total == 0 {
		return 0
	}
	return float64(used) / float64(total) * 100
}

// handleIndex serves the home page
func (s *Server) handleIndex(w http.ResponseWriter, r *http.Request) {
	data := HomeData{
		PageData: PageData{
			PageClass: "page-home",
			Active:    "home",
		},
	}

	s.populatePageData(&data.PageData, r)
	lang := requestPageLanguage(r)
	data.Sections = []HomeSection{{
		ID:    "explore",
		Title: i18n.T(lang, "home_content.section_title"),
		Items: []HomeItem{
			{ID: "about", Label: i18n.T(lang, "home_content.about_label"), Description: i18n.T(lang, "home_content.about_description"), URL: "/server/about"},
			{ID: "help", Label: i18n.T(lang, "home_content.help_label"), Description: i18n.T(lang, "home_content.help_description"), URL: "/server/help"},
		},
	}}

	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/index.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

// handleHealthz serves the health check via content negotiation, per PART
// 13: JSON and plain text respond directly, everything else gets the HTML
// dashboard page
func (s *Server) handleHealthzHTML(w http.ResponseWriter, r *http.Request) {
	response := s.healthResponse(r)
	statusCode := http.StatusOK
	if response.Status == "unhealthy" || response.Status == "maintenance" || response.Status == "shutting_down" {
		statusCode = http.StatusServiceUnavailable
	}

	switch negotiateHealthzFormat(r) {
	case "json":
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(statusCode)
		_ = json.NewEncoder(w).Encode(response)
		return
	case "api-text":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(statusCode)
		writeAPIHealthText(w, response)
		return
	case "text":
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		w.WriteHeader(statusCode)
		writeFrontendHealthText(w, response)
		return
	}

	data := struct {
		PageData
		Health HealthResponse
	}{
		PageData: PageData{
			Title:  i18n.T(requestPageLanguage(r), "health_page.title"),
			Active: "health",
		},
		Health: response,
	}

	s.populatePageData(&data.PageData, r)
	w.WriteHeader(statusCode)

	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/healthz.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) healthResponse(r *http.Request) HealthResponse {
	var requestsTotal, requests24h int64
	var activeConns int
	if s.requestStats != nil {
		requestsTotal, requests24h, activeConns = s.requestStats.snapshot(time.Now())
	}
	response := HealthResponse{
		Project: HealthProject{Name: s.config.Server.ApplicationName, Tagline: resolveBrandingText(s.config.Server.Tagline, s.config.Server.TaglineTranslations, requestPageLanguage(r)), Description: "TachyonCI (CI/CD Application Server for Continuous Integration) is a complete CI/CD platform delivered as a single static Go binary."},
		Status:  "healthy", DegradedReasons: append([]string(nil), s.config.StartupHealthReasons...), Version: config.Version(), GoVersion: runtime.Version(),
		Build:  HealthBuild{Commit: shortCommit(config.CommitID()), Date: healthBuildDate()},
		Uptime: compactHealthUptime(time.Since(s.startedAt)), Mode: mode.GetAppModeString(),
		Timestamp: time.Now().UTC().Truncate(time.Second), Cluster: HealthCluster{Enabled: s.config.Cluster.Enabled},
		Features: HealthFeatures{
			Tor:   HealthTor{Enabled: false, Running: false, State: "disabled", Status: "disabled", Hostname: ""},
			I2P:   HealthI2P{Enabled: false, Running: false, State: "disabled", Status: "disabled", Hostname: "", Provider: "none"},
			GeoIP: "active", Cache: HealthFallback{}, Database: healthDatabaseFallback(s.config.Database.Type),
			MultiUser: s.config.Server.UsersEnabled, Orgs: false,
		},
		Checks: HealthChecks{Database: "ok", Cache: "ok", Disk: "ok", Scheduler: "ok"},
		Stats:  HealthStats{RequestsTotal: requestsTotal, Requests24h: requests24h, ActiveConns: activeConns},
	}
	addresses, checkedAt := publicip.Snapshot()
	for _, address := range addresses {
		if address.Is4() && response.PublicIPs.IPv4 == "" {
			response.PublicIPs.IPv4 = address.String()
		} else if address.Is6() && response.PublicIPs.IPv6 == "" {
			response.PublicIPs.IPv6 = address.String()
		}
	}
	if !checkedAt.IsZero() {
		response.PublicIPs.LastChecked = &checkedAt
	}
	language := requestPageLanguage(r)
	response.Checks.Datasets = append(s.blocklistHealthDatasets(language), s.cveHealthDatasets(language)...)
	if response.Project.Name == "" {
		response.Project.Name = "TachyonCI"
	}
	if s.healthState != nil {
		checks := s.healthState.get()
		response.Checks.Database = checks.Database
		response.Checks.Cache = checks.Cache
		response.Checks.Disk = checks.Disk
		response.Checks.Scheduler = checks.Scheduler
		response.Features.Cache.Fallback = s.cacheRuntime != nil && s.cacheRuntime.fallback.Load()
	}
	if response.Checks.Database == "error" || response.Checks.Disk == "error" {
		response.Status = "unhealthy"
	}
	if s.config.Cluster.Enabled {
		response.Cluster.Status = "disconnected"
		response.Checks.Cluster = "degraded"
	}
	if s.torManager != nil {
		response.Features.Tor, response.Checks.Tor = torHealth(s.torManager.Status(), s.config.Server.Tor.Expose)
	}
	if s.i2pManager != nil {
		response.Features.I2P, response.Checks.I2P = i2pHealth(s.i2pManager.Status(), s.config.Server.I2P.Expose)
	}
	if response.Status == "healthy" && len(response.DegradedReasons) > 0 {
		response.Status = "degraded"
	}
	if response.Status == "healthy" {
		for _, check := range []string{response.Checks.Scheduler, response.Checks.Cluster, response.Checks.Tor, response.Checks.I2P} {
			if check == "degraded" || check == "error" {
				response.Status = "degraded"
				break
			}
		}
	}
	if response.Status == "healthy" && response.Checks.Cache == "error" && response.Features.Cache.Fallback {
		response.Status = "degraded"
	}
	if response.Status == "healthy" {
		for _, check := range response.Checks.Datasets {
			if check.Status == "degraded" || check.Status == "error" {
				response.Status = "degraded"
				break
			}
		}
	}
	if s.maintenance.Load() {
		response.Status = "maintenance"
		response.Maintenance = s.healthMaintenance(requestPageLanguage(r))
	}
	if s.shuttingDown.Load() {
		response.Status = "shutting_down"
	}
	return response
}

func healthDatabaseFallback(databaseType string) *HealthFallback {
	switch strings.ToLower(strings.TrimSpace(databaseType)) {
	case "libsql", "turso", "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		return &HealthFallback{}
	default:
		return nil
	}
}

func (s *Server) blocklistHealthDatasets(language string) []HealthDataset {
	if s == nil || s.config == nil || !s.config.Server.Blocklists.Enabled {
		return nil
	}
	statuses := make(map[string]string)
	if s.blocklistManager != nil {
		for _, status := range s.blocklistManager.Statuses() {
			statuses[status.ID] = status.Health
		}
	}
	ids := []string{"firehol_level1"}
	for _, source := range s.config.Server.Blocklists.ExtraSources {
		if source.Enabled {
			ids = append(ids, source.ID)
		}
	}
	result := make([]HealthDataset, 0, len(ids))
	for _, id := range ids {
		status := statuses[id]
		if status == "" {
			status = "error"
		}
		key := "blocklist_" + id
		result = append(result, HealthDataset{Key: key, Status: status, Label: i18n.TranslateFormat(language, "health.check.unknown", map[string]string{"key": key})})
	}
	return result
}

func (s *Server) cveHealthDatasets(language string) []HealthDataset {
	if s == nil || s.config == nil {
		return nil
	}
	checks := executor.CVEDatasetHealth(paths.DataDir(), s.config.Server.Data.Trivy.Enabled)
	result := make([]HealthDataset, 0, len(checks))
	for _, check := range checks {
		result = append(result, HealthDataset{
			Key: check.Key, Status: check.Status,
			Label: i18n.TranslateFormat(language, "health.check.unknown", map[string]string{"key": check.Key}),
		})
	}
	return result
}

func shortCommit(commit string) string {
	if len(commit) > 7 {
		return commit[:7]
	}
	if commit == "unknown" {
		return ""
	}
	return commit
}

func healthBuildDate() string {
	epoch, err := strconv.ParseInt(config.BuildEpoch(), 10, 64)
	if err != nil || epoch < 0 {
		epoch = 0
	}
	return time.Unix(epoch, 0).UTC().Format(time.RFC3339)
}

func compactHealthUptime(elapsed time.Duration) string {
	seconds := int64(elapsed.Seconds())
	if seconds < 60 {
		return fmt.Sprintf("%ds", seconds)
	}
	minutes := seconds / 60
	hours := minutes / 60
	days := hours / 24
	minutes %= 60
	hours %= 24
	parts := make([]string, 0, 3)
	if days > 0 {
		parts = append(parts, fmt.Sprintf("%dd", days))
	}
	if hours > 0 {
		parts = append(parts, fmt.Sprintf("%dh", hours))
	}
	if minutes > 0 {
		parts = append(parts, fmt.Sprintf("%dm", minutes))
	}
	return strings.Join(parts, " ")
}

func writeAPIHealthText(w http.ResponseWriter, h HealthResponse) {
	_, _ = fmt.Fprintf(w, "project.name: %s\nproject.tagline: %s\nproject.description: %s\nstatus: %s\n",
		h.Project.Name, h.Project.Tagline, h.Project.Description, h.Status)
	if len(h.DegradedReasons) > 0 {
		_, _ = fmt.Fprintf(w, "degraded_reasons: %s\n", strings.Join(h.DegradedReasons, ", "))
	}
	_, _ = fmt.Fprintf(w, "version: %s\ngo_version: %s\nbuild.commit: %s\nbuild.date: %s\nuptime: %s\nmode: %s\ntimestamp: %s\ncluster.enabled: %t\n",
		h.Version, h.GoVersion, h.Build.Commit, h.Build.Date, h.Uptime, h.Mode, h.Timestamp.Format(time.RFC3339), h.Cluster.Enabled)
	writeHealthPublicIPText(w, h.PublicIPs, "public_ips")
	if h.PendingRestart {
		_, _ = fmt.Fprintf(w, "pending_restart: true\nrestart_reason: %s\n", strings.Join(h.RestartReason, ","))
	}
	if h.Maintenance != nil {
		_, _ = fmt.Fprintf(w, "maintenance.reason: %s\nmaintenance.message: %s\nmaintenance.since: %s\nmaintenance.self_healing.enabled: %t\nmaintenance.self_healing.exhausted: %t\nmaintenance.self_healing.attempts: %d\nmaintenance.self_healing.last_attempt: %s\nmaintenance.self_healing.next_attempt: %s\n",
			h.Maintenance.Reason, h.Maintenance.Message, h.Maintenance.Since.Format(time.RFC3339),
			h.Maintenance.SelfHealing.Enabled, h.Maintenance.SelfHealing.Exhausted, h.Maintenance.SelfHealing.Attempts,
			healthTimeText(h.Maintenance.SelfHealing.LastAttempt), healthTimeText(h.Maintenance.SelfHealing.NextAttempt))
	}
	if h.Cluster.Enabled {
		_, _ = fmt.Fprintf(w, "cluster.status: %s\ncluster.primary: %s\ncluster.nodes: %s\ncluster.node_count: %d\ncluster.role: %s\n", h.Cluster.Status, h.Cluster.Primary, strings.Join(h.Cluster.Nodes, ", "), h.Cluster.NodeCount, h.Cluster.Role)
	}
	torLine := "disabled"
	if h.Features.Tor.Status != "disabled" {
		torLine = h.Features.Tor.Status
	}
	if h.Features.Tor.Hostname != "" {
		torLine += " " + h.Features.Tor.Hostname
	}
	_, _ = fmt.Fprintf(w, "features.tor: %s\n", torLine)
	i2pLine := h.Features.I2P.Status
	if h.Features.I2P.Hostname != "" {
		i2pLine += " " + h.Features.I2P.Hostname
	}
	if h.Features.I2P.Provider != "" {
		i2pLine += " provider=" + h.Features.I2P.Provider
	}
	if h.Features.I2P.State != "" {
		i2pLine += " state=" + h.Features.I2P.State
	}
	_, _ = fmt.Fprintf(w, "features.i2p: %s\nfeatures.geoip: %s\nfeatures.cache.fallback: %t\n",
		i2pLine, h.Features.GeoIP, h.Features.Cache.Fallback)
	if h.Features.Database != nil {
		_, _ = fmt.Fprintf(w, "features.database.fallback: %t\n", h.Features.Database.Fallback)
	}
	_, _ = fmt.Fprintf(w, "features.multi_user: %t\nfeatures.organizations: %t\nchecks.database: %s\nchecks.cache: %s\nchecks.disk: %s\nchecks.scheduler: %s\n",
		h.Features.MultiUser, h.Features.Orgs, h.Checks.Database, h.Checks.Cache, h.Checks.Disk, h.Checks.Scheduler)
	if h.Checks.Cluster != "" {
		_, _ = fmt.Fprintf(w, "checks.cluster: %s\n", h.Checks.Cluster)
	}
	if h.Checks.Tor != "" {
		_, _ = fmt.Fprintf(w, "checks.tor: %s\n", h.Checks.Tor)
	}
	if h.Checks.I2P != "" {
		_, _ = fmt.Fprintf(w, "checks.i2p: %s\n", h.Checks.I2P)
	}
	for _, check := range h.Checks.Datasets {
		_, _ = fmt.Fprintf(w, "checks.%s: %s\n", check.Key, check.Status)
	}
	_, _ = fmt.Fprintf(w, "stats.requests_total: %d\nstats.requests_24h: %d\nstats.active_connections: %d\n", h.Stats.RequestsTotal, h.Stats.Requests24h, h.Stats.ActiveConns)
}

func writeFrontendHealthText(w http.ResponseWriter, h HealthResponse) {
	status := h.Status
	if status != "" {
		status = strings.ToUpper(status[:1]) + status[1:]
	}
	_, _ = fmt.Fprintf(w, "%s - %s\n\nStatus:    %s\n", h.Project.Name, h.Project.Tagline, status)
	if len(h.DegradedReasons) > 0 {
		_, _ = fmt.Fprintf(w, "degraded_reasons: %s\n", strings.Join(h.DegradedReasons, ", "))
	}
	if h.Maintenance != nil {
		_, _ = fmt.Fprintf(w, "\nMaintenance\n  Reason:              %s\n  Message:             %s\n  Since:               %s\n  Automatic recovery:  enabled=%t exhausted=%t attempts=%d last=%s next=%s\n",
			h.Maintenance.Reason, h.Maintenance.Message, healthFrontendTimestamp(h.Maintenance.Since.Format(time.RFC3339)),
			h.Maintenance.SelfHealing.Enabled, h.Maintenance.SelfHealing.Exhausted, h.Maintenance.SelfHealing.Attempts,
			healthTimeText(h.Maintenance.SelfHealing.LastAttempt), healthTimeText(h.Maintenance.SelfHealing.NextAttempt))
	}
	_, _ = fmt.Fprintf(w, "Version:   %s\nBuild:     %s (%s)\nGo:        %s\nUptime:    %s\nMode:      %s\nChecked:   %s\n\n",
		h.Version, h.Build.Commit, healthFrontendTimestamp(h.Build.Date), h.GoVersion, healthFrontendDuration(h.Uptime), h.Mode, healthFrontendTimestamp(h.Timestamp.Format(time.RFC3339)))
	writeHealthPublicIPText(w, h.PublicIPs, "Public IPs")
	cluster := "disabled"
	if h.Cluster.Enabled {
		cluster = h.Cluster.Status + fmt.Sprintf(", %d nodes (%s)", h.Cluster.NodeCount, h.Cluster.Role)
	}
	_, _ = fmt.Fprintf(w, "Cluster:   %s\n\nFeatures\n  Tor:              %s\n  I2P:              %s\n  GeoIP:            %s\n  Cache fallback:   %s\n",
		cluster, healthFrontendFeature(h.Features.Tor.Status, h.Features.Tor.Hostname), healthFrontendFeature(h.Features.I2P.Status, h.Features.I2P.Hostname), h.Features.GeoIP, map[bool]string{true: "enabled", false: "disabled"}[h.Features.Cache.Fallback])
	if h.Features.Database != nil {
		_, _ = fmt.Fprintf(w, "  Database fallback: %s\n", map[bool]string{true: "enabled", false: "disabled"}[h.Features.Database.Fallback])
	}
	_, _ = fmt.Fprintf(w, "\nChecks\n  Database:           %s\n  Cache:              %s\n  Disk:               %s\n  Scheduler:          %s\n", h.Checks.Database, h.Checks.Cache, h.Checks.Disk, h.Checks.Scheduler)
	if h.Checks.Cluster != "" {
		_, _ = fmt.Fprintf(w, "  Cluster:            %s\n", h.Checks.Cluster)
	}
	if h.Checks.Tor != "" {
		_, _ = fmt.Fprintf(w, "  Tor:                %s\n", h.Checks.Tor)
	}
	if h.Checks.I2P != "" {
		_, _ = fmt.Fprintf(w, "  I2P:                %s\n", h.Checks.I2P)
	}
	for _, check := range h.Checks.Datasets {
		_, _ = fmt.Fprintf(w, "  %-18s %s\n", check.Label, check.Status)
	}
	_, _ = fmt.Fprintf(w, "\nStatistics\n  Total requests:      %s\n  Requests (24 hours): %s\n  Active connections:  %s\n", healthFrontendCount(h.Stats.RequestsTotal), healthFrontendCount(h.Stats.Requests24h), healthFrontendCount(int64(h.Stats.ActiveConns)))
}

func healthTimeText(value *time.Time) string {
	if value == nil {
		return "null"
	}
	return value.UTC().Format(time.RFC3339)
}

func writeHealthPublicIPText(w http.ResponseWriter, addresses HealthPublicIPs, prefix string) {
	if prefix == "Public IPs" {
		_, _ = fmt.Fprintf(w, "Public IPs: IPv4 %s, IPv6 %s", emptyLabel(addresses.IPv4), emptyLabel(addresses.IPv6))
	} else {
		_, _ = fmt.Fprintf(w, "%s.ipv4: %s\n%s.ipv6: %s", prefix, emptyLabel(addresses.IPv4), prefix, emptyLabel(addresses.IPv6))
	}
	if addresses.LastChecked != nil {
		_, _ = fmt.Fprintf(w, "\n%s.last_checked: %s", strings.ToLower(strings.ReplaceAll(prefix, " ", "_")), addresses.LastChecked.Format(time.RFC3339))
	}
	_, _ = fmt.Fprintln(w)
}

func emptyLabel(value string) string {
	if value == "" {
		return "unavailable"
	}
	return value
}

func healthFrontendFeature(status, hostname string) string {
	if hostname != "" {
		return status + " - " + hostname
	}
	return status
}

func healthFrontendTimestamp(value string) string {
	parsed, err := time.Parse(time.RFC3339, value)
	if err != nil {
		return value
	}
	return parsed.UTC().Format("January 02, 2006 at 15:04:05 MST")
}

func healthFrontendDuration(value string) string {
	var days, hours, minutes, seconds int
	for _, field := range strings.Fields(value) {
		if len(field) < 2 {
			continue
		}
		amount, err := strconv.Atoi(field[:len(field)-1])
		if err != nil {
			continue
		}
		switch field[len(field)-1] {
		case 'd':
			days = amount
		case 'h':
			hours = amount
		case 'm':
			minutes = amount
		case 's':
			seconds = amount
		}
	}
	parts := make([]string, 0, 2)
	if days > 0 {
		unit := "days"
		if days == 1 {
			unit = "day"
		}
		parts = append(parts, fmt.Sprintf("%d %s", days, unit))
	}
	if hours > 0 {
		unit := "hours"
		if hours == 1 {
			unit = "hour"
		}
		parts = append(parts, fmt.Sprintf("%d %s", hours, unit))
	}
	if len(parts) < 2 && minutes > 0 {
		unit := "minutes"
		if minutes == 1 {
			unit = "minute"
		}
		parts = append(parts, fmt.Sprintf("%d %s", minutes, unit))
	}
	if len(parts) == 0 && seconds >= 0 {
		unit := "seconds"
		if seconds == 1 {
			unit = "second"
		}
		parts = append(parts, fmt.Sprintf("%d %s", seconds, unit))
	}
	return strings.Join(parts, " ")
}

func healthFrontendCount(value int64) string {
	formatted := strconv.FormatInt(value, 10)
	for index := len(formatted) - 3; index > 0; index -= 3 {
		formatted = formatted[:index] + "," + formatted[index:]
	}
	return formatted
}

// handleAdminDashboard serves the admin dashboard
func (s *Server) handleAdminDashboard(w http.ResponseWriter, r *http.Request) {
	admin := s.requireAdmin(w, r)
	if admin == nil {
		return
	}
	ctx := r.Context()
	lang := requestPageLanguage(r)
	translate := func(key string) string { return i18n.T(lang, "admin.dashboard_page."+key) }

	data := DashboardData{
		PageData: PageData{
			Title:  translate("title"),
			Active: "dashboard",
			User:   admin,
		},
	}
	s.populatePageData(&data.PageData, r)
	data.Status = "Online"
	if s.maintenance.Load() {
		data.Status = "Maintenance"
		data.Alerts = append(data.Alerts, translate("alert_maintenance"))
	}
	if s.db != nil {
		if err := s.db.Ping(ctx); err != nil {
			data.Status = "Error"
			data.Alerts = append(data.Alerts, translate("alert_database_health_failed"))
		}
	}
	if !s.startedAt.IsZero() {
		data.Uptime = compactHealthUptime(time.Since(s.startedAt))
	}

	// Live counts. A stats query failing must not take the dashboard down, so
	// each count falls back to zero and the page still renders.
	if count, err := s.projectService.Count(ctx, 0); err == nil {
		data.Stats.TotalProjects = int64(count)
	}
	if count, err := s.buildService.Count(ctx, 0); err == nil {
		data.Stats.TotalBuilds = int64(count)
	}
	if count, err := s.userService.Count(ctx); err == nil {
		data.Stats.TotalUsers = int64(count)
	}
	if online, err := s.nodeService.ListOnline(ctx); err == nil {
		data.Stats.ActiveNodes = int64(len(online))
	}

	if s.metricsCollector != nil {
		system := s.metricsCollector.GetSystemMetrics()
		data.SystemMetrics.CPUUsage = system.CPUUsagePercent
		data.SystemMetrics.MemoryUsage = percentOf(system.MemoryUsageBytes, system.MemoryTotalBytes)
		data.SystemMetrics.DiskUsage = percentOf(system.DiskUsageBytes, system.DiskTotalBytes)
		data.ErrorsRecorded = s.metricsCollector.GetAPIMetrics().ErrorsTotal
	}
	if s.requestStats != nil {
		_, data.Requests24h, _ = s.requestStats.snapshot(time.Now())
	}
	if s.auditService != nil {
		if events, err := s.auditService.Query(ctx, &audit.AuditFilter{Limit: 10}); err == nil {
			data.RecentEvents = events
		}
	}
	if s.scheduler != nil {
		if tasks, err := s.scheduler.List(ctx); err == nil {
			for index := range tasks {
				status := tasks[index].LastStatus
				if tasks[index].Enabled && (status == "failed" || status == "error") {
					data.Alerts = append(data.Alerts, i18n.TranslateFormat(lang, "admin.dashboard_page.alert_scheduled_task", map[string]string{
						"task": tasks[index].Name, "status": dashboardTaskStatus(lang, status),
					}))
				}
				tasks[index].LastStatus = dashboardTaskStatus(lang, status)
			}
			data.ScheduledTask = tasks
		}
	}
	if data.SystemMetrics.DiskUsage >= 90 {
		data.Alerts = append(data.Alerts, translate("alert_disk_usage"))
	}

	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/dashboard.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func dashboardTaskStatus(lang, status string) string {
	key := ""
	switch status {
	case "error":
		key = "task_status_error"
	case "failed":
		key = "task_status_failed"
	case "running":
		key = "task_status_running"
	case "success":
		key = "task_status_success"
	default:
		return status
	}
	if translated := i18n.T(lang, "admin.dashboard_page."+key); translated != "" {
		return translated
	}
	return status
}

type AdminMetricsPageData struct {
	PageData
	Settings              metricsSettingsResponse
	Saved                 bool
	System                metrics.SystemMetrics
	Builds                metrics.BuildMetrics
	Nodes                 metrics.NodeMetrics
	Security              metrics.SecurityMetrics
	API                   metrics.APIMetrics
	AverageBuildDuration  float64
	AverageRequestLatency float64
}

func (s *Server) handleAdminMetrics(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	data := AdminMetricsPageData{PageData: PageData{Active: "metrics", User: account}, Settings: s.adminMetricsPageSettings(r), Saved: r.URL.Query().Get("saved") == "1"}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "metrics_page.title")
	data.NoIndex = true
	data.System = s.metricsCollector.GetSystemMetrics()
	data.Builds = s.metricsCollector.GetBuildMetrics()
	data.Nodes = s.metricsCollector.GetNodeMetrics()
	data.Security = s.metricsCollector.GetSecurityMetrics()
	data.API = s.metricsCollector.GetAPIMetrics()
	data.AverageBuildDuration = s.metricsCollector.GetAverageBuildDuration()
	data.AverageRequestLatency = s.metricsCollector.GetAverageAPILatency()
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/metrics.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}

type AdminInfoPageData struct {
	PageData
	OperatingSystem string
	Architecture    string
	GoVersion       string
	CPUs            int
	Goroutines      int
	DatabaseDriver  string
	StartedAt       time.Time
	Uptime          string
}

func (s *Server) handleAdminInfo(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := s.requireAdmin(w, r)
	if account == nil {
		return
	}
	data := AdminInfoPageData{
		PageData:        PageData{Active: "info", User: account},
		OperatingSystem: runtime.GOOS, Architecture: runtime.GOARCH, GoVersion: runtime.Version(),
		CPUs: runtime.NumCPU(), Goroutines: runtime.NumGoroutine(), DatabaseDriver: s.config.Database.Type,
		StartedAt: s.startedAt, Uptime: time.Since(s.startedAt).Round(time.Second).String(),
	}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "admin_info_page.title")
	data.NoIndex = true
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/info.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "errors.settings_unavailable"), err)
	}
}

func (s *Server) handleAdminHelpPages(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	admin := s.requireAdmin(w, r)
	if admin == nil {
		return
	}
	data := MCPHelpPageData{
		PageData: PageData{Active: "pages", User: admin},
		MCPHelp:  s.mcpHelpContent(),
	}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "admin_pages_help.title")
	data.NoIndex = true
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			data.Error = "admin_pages_help.error_form"
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "admin_pages_help.error_expired"
		} else {
			content := r.FormValue("mcp_help")
			if err := config.SaveMCPHelp(content); err != nil {
				data.Error = "admin_pages_help.error_save"
			} else {
				s.config.Server.MCPHelp = strings.TrimSpace(content)
				w.Header().Set("Location", "/server/"+s.config.Server.AdminPath+"/pages/help?saved=1")
				w.WriteHeader(http.StatusSeeOther)
				return
			}
		}
		data.MCPHelp = r.FormValue("mcp_help")
		w.WriteHeader(http.StatusBadRequest)
	} else {
		data.Saved = r.URL.Query().Get("saved") == "1"
	}
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/pages_help.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "admin_pages_help.error_render"), err)
	}
}

func (s *Server) handleAdminUsers(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	adminUser := s.requireAdmin(w, r)
	if adminUser == nil {
		return
	}
	data := AdminUsersPageData{PageData: PageData{Active: "users", User: adminUser}, UsersEnabled: s.config.Server.UsersEnabled}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "admin_users_page.title")
	data.NoIndex = true
	if r.Method == http.MethodPost {
		responseStatus := http.StatusBadRequest
		if err := r.ParseForm(); err != nil {
			data.Error = "admin_users_page.error_form"
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "admin_users_page.error_expired"
		} else if r.FormValue("action") == "create" {
			account := admin.FromContext(r.Context())
			if account == nil {
				data.Error = "admin_users_page.error_signin"
			} else if !s.config.Server.UsersEnabled {
				data.Error = "admin_users_page.error_multi_user"
			} else {
				created, err := s.createPendingUser(r.Context(), account.ID, r.FormValue("username"), r.FormValue("email"), "user", r)
				if err != nil {
					data.Error = "admin_users_page.error_create"
				} else {
					data.Created = true
					data.CreatedUser = created.Username
					if created.ActivationURL != nil {
						data.ActivationURL = *created.ActivationURL
					}
					data.ActivationSent = created.EmailSent
					responseStatus = http.StatusOK
				}
			}
		} else if r.FormValue("password") != "" {
			data.Error = "admin_users_page.error_password"
			responseStatus = http.StatusForbidden
		} else {
			data.Error = "admin_users_page.error_action"
		}
		w.WriteHeader(responseStatus)
	} else {
		data.Saved = r.URL.Query().Get("saved") == "1"
	}
	usersList, err := s.userService.List(r.Context())
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "admin_users_page.error_load"), err)
		return
	}
	for _, account := range usersList {
		account.Email = users.MaskEmailAddress(account.Email)
	}
	data.Users = usersList
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/users.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "admin_users_page.error_render"), err)
	}
}

func (s *Server) handleUserProfile(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	data := UserProfilePageData{PageData: PageData{Active: "profile", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}}}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.T(data.Lang, "user_profile_page.title")
	data.NoIndex = true
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			data.Error = "user_profile_page.error_form"
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = "user_profile_page.error_expired"
		} else if r.FormValue("action") == "public_profile" {
			profile := users.PublicProfile{
				DisplayName: r.FormValue("display_name"), Bio: r.FormValue("bio"),
				Location: r.FormValue("location"), Website: r.FormValue("website"),
			}
			if err := s.userService.UpdatePublicProfile(r.Context(), user.ID, profile); err != nil {
				data.Error = "user_profile_page.error_update"
			} else {
				s.notifyUserOptionalEvent(r, user.ID, "profile_updated", "user_notification_settings.event_profile_updated", "/users")
				http.Redirect(w, r, "/users?saved=1", http.StatusSeeOther)
				return
			}
		} else {
			_, err := s.userService.Update(r.Context(), user.ID, &users.UpdateUserRequest{Email: r.FormValue("email"), Password: r.FormValue("password")})
			if err != nil {
				data.Error = "user_profile_page.error_update"
			} else {
				if r.FormValue("password") != "" {
					s.notifyUserPasswordChanged(r, user.ID)
				}
				w.Header().Set("Location", "/users?saved=1")
				w.WriteHeader(http.StatusSeeOther)
				return
			}
		}
		w.WriteHeader(http.StatusBadRequest)
	} else {
		data.Saved = r.URL.Query().Get("saved") == "1"
	}
	stored, err := s.userService.GetByID(r.Context(), user.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "user_profile_page.error_load"), err)
		return
	}
	data.Email = stored.Email
	data.PublicProfile, err = s.userService.GetPublicProfile(r.Context(), user.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "user_profile_page.error_load"), err)
		return
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/profile.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "user_profile_page.error_render"), err)
	}
}

func (s *Server) handleUserTokens(w http.ResponseWriter, r *http.Request) {
	lang := requestPageLanguage(r)
	translate := func(key string) string { return i18n.T(lang, "user_tokens."+key) }
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, i18n.T(lang, "errors.method_not_allowed"), http.StatusMethodNotAllowed)
		return
	}
	pagePath := "/users/tokens"
	user := users.GetUserFromContext(r.Context())
	if user == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	w.Header().Set("Cache-Control", "no-store")
	data := UserTokensPageData{PageData: PageData{Title: translate("title"), Active: "tokens", User: &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email}}}
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	if cookie, err := r.Cookie(userTokenDeliveryCookie); err == nil {
		http.SetCookie(w, &http.Cookie{Name: userTokenDeliveryCookie, Value: "", Path: pagePath, MaxAge: -1, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
		if token, available := s.userService.ConsumeTokenDelivery(user.ID, cookie.Value); available {
			data.CreatedToken = token
		}
	}
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			data.Error = translate("error_form_read")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = translate("error_form_expired")
		} else {
			req := users.CreateAPITokenRequest{Name: r.FormValue("name"), Scope: r.FormValue("scope")}
			if expires := r.FormValue("expires_at"); expires != "" {
				value, err := time.Parse("2006-01-02", expires)
				if err != nil {
					data.Error = translate("error_expiration_invalid")
				} else {
					value = value.Add(24*time.Hour - time.Second).UTC()
					req.ExpiresAt = &value
				}
			}
			if data.Error == "" {
				if err := req.Validate(); err != nil {
					data.Error = translate("error_details_invalid")
				} else {
					created, err := s.userService.CreateAPIToken(r.Context(), user.ID, req)
					if err != nil {
						data.Error = translate("error_create_failed")
					} else {
						data.CreatedToken = created.Token
						s.notifyUserOptionalEvent(r, user.ID, "api_token_created", "user_notification_settings.event_api_token_created", "/users/tokens")
					}
				}
			}
		}
		if data.Error != "" {
			w.WriteHeader(http.StatusBadRequest)
		}
	} else {
		if r.URL.Query().Get("revoked") == "1" {
			data.Error = translate("notice_revoked")
		} else if r.URL.Query().Get("revoke") == "failed" {
			data.Error = translate("error_revoke_failed")
		} else if r.URL.Query().Get("rotation") == "failed" {
			data.Error = translate("error_rotate_failed")
		}
	}
	tokens, err := s.userService.ListAPITokens(r.Context(), user.ID)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, translate("error_load_failed"), err)
		return
	}
	data.Tokens = tokens
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/user_tokens.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, translate("error_render_failed"), err)
	}
}

// handleServerRoot redirects the server landing route to the about page.
func (s *Server) handleServerRoot(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		w.Header().Set("Allow", "GET, HEAD")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	http.Redirect(w, r, "/server/about", http.StatusMovedPermanently)
}

// handleServerAbout renders the about page
func (s *Server) handleServerAbout(w http.ResponseWriter, r *http.Request) {
	data := PageData{}
	s.populatePageData(&data, r)
	data.Title = i18n.TranslateFormat(requestPageLanguage(r), "about.full_title", map[string]string{"name": data.SiteName})
	if data.Tagline == "" {
		data.Tagline = i18n.T(requestPageLanguage(r), "about.tagline")
	}
	data.OperatorContent = s.operatorHTML(r, "about", data.Lang, data.TimeZone)

	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/about.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

// handleServerPrivacy renders the privacy policy page
func (s *Server) handleServerPrivacy(w http.ResponseWriter, r *http.Request) {
	data := PageData{
		Title: i18n.T(requestPageLanguage(r), "privacy_page.title"),
	}
	s.populatePageData(&data, r)
	data.IsPrivacyPage = true
	data.OperatorContent = s.operatorHTML(r, "privacy", data.Lang, data.TimeZone)

	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/privacy.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) handleServerTerms(w http.ResponseWriter, r *http.Request) {
	data := PageData{Title: i18n.T(requestPageLanguage(r), "terms_page.title")}
	s.populatePageData(&data, r)
	data.OperatorContent = s.operatorHTML(r, "terms", data.Lang, data.TimeZone)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/terms.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) handleServerDPO(w http.ResponseWriter, r *http.Request) {
	data := struct {
		PageData
		DPOName  string
		DPOEmail string
	}{PageData: PageData{Title: i18n.T(requestPageLanguage(r), "dpo_page.title")}}
	s.populatePageData(&data.PageData, r)
	data.DPOName = s.config.Server.Contact.DPO.Name
	data.DPOEmail = s.publicDPOEmail()
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/dpo.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) handleLoginPage(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			http.Error(w, i18n.T(requestPageLanguage(r), "login.error_form"), http.StatusBadRequest)
			return
		}
		username, password := r.FormValue("identifier"), r.FormValue("password")
		if username == "" {
			username = r.FormValue("username")
		}
		client := loginClientAddress(r)
		allowlisted := s.isAllowlistedRequest(r)
		if !allowlisted && s.loginLimiter != nil && s.loginLimiter.attemptForLogin(client, username) {
			s.logLoginRateLimit(r)
			w.WriteHeader(http.StatusTooManyRequests)
			s.renderLoginPage(w, r, i18n.T(requestPageLanguage(r), "login.error_rate_limit"))
			return
		}
		account, adminErr := s.adminService.LoginFromAllowlistedIP(r.Context(), username, password, allowlisted)
		if errors.Is(adminErr, admin.ErrLoginLocked) {
			s.logAuthAudit(r, "admin.login_failed", "anonymous", username, "admin", "reason=locked", 0, false)
			if s.loginLimiter != nil {
				if s.loginLimiter.failure(client) {
					s.logLoginRateLimit(r)
				}
			}
			w.WriteHeader(http.StatusTooManyRequests)
			s.renderLoginPage(w, r, i18n.T(requestPageLanguage(r), "login.error_rate_limit"))
			return
		}
		if account != nil {
			enabled, securityErr := s.adminService.TOTPEnabled(r.Context(), account.ID)
			if securityErr != nil {
				http.Error(w, i18n.T(requestPageLanguage(r), "login.error_security_check"), http.StatusInternalServerError)
				return
			}
			if enabled {
				partial, err := s.createAdminPartialSession(r.Context(), account)
				if err != nil {
					http.Error(w, i18n.T(requestPageLanguage(r), "login.error_partial_session"), http.StatusInternalServerError)
					return
				}
				s.renderAdminTOTPLogin(w, r, partial, "", http.StatusOK)
				return
			}
			token, err := s.adminSessions.GenerateWithMetadata(account, "password", loginClientAddress(r), r.UserAgent())
			if err != nil {
				http.Error(w, i18n.T(requestPageLanguage(r), "login.error_session"), http.StatusInternalServerError)
				return
			}
			auditAdminLogin(s, r, account)
			expireCookie(w, r, users.AuthCookieName, s)
			s.setSessionCookie(w, r, admin.AdminCookieName, token, s.sessionCookieMaxAge(true), http.SameSiteStrictMode)
			if pending, pendingErr := s.adminService.SetupRequired(r.Context()); pendingErr == nil && pending {
				http.Redirect(w, r, "/server/"+s.config.Server.AdminPath+"/setup?step=2", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/server/"+s.config.Server.AdminPath, http.StatusSeeOther)
			return
		}
		if s.config.Server.UsersEnabled {
			user, err := s.userService.Login(r.Context(), &users.LoginRequest{Identifier: username, Password: password, Allowlisted: allowlisted})
			if err == nil {
				verified, verificationErr := s.userEmailVerified(r, user)
				if verificationErr != nil {
					http.Error(w, i18n.T(requestPageLanguage(r), "login.error_verification_check"), http.StatusInternalServerError)
					return
				}
				if !verified {
					s.renderLoginPage(w, r, i18n.T(requestPageLanguage(r), "login.error_verify_email"))
					return
				}
				if s.userTOTPService != nil {
					if enabled, securityErr := s.userTOTPService.MFAEnabled(r.Context(), user.ID); securityErr != nil {
						http.Error(w, i18n.T(requestPageLanguage(r), "login.error_security_check"), http.StatusInternalServerError)
						return
					} else if enabled {
						partial, challengeErr := s.newUserLoginChallenge(r.Context(), user)
						if challengeErr != nil {
							http.Error(w, i18n.T(requestPageLanguage(r), "login.error_partial_session"), http.StatusInternalServerError)
							return
						}
						s.logAuthAudit(r, "user.login_pending_two_factor", "anonymous", user.Username, "user", "factor=totp", int64(user.ID), true)
						s.renderUserTOTPLogin(w, r, partial, "", http.StatusOK)
						return
					}
				}
				token, err := s.authManager.GenerateLoginTokenWithMetadata(r.Context(), user, loginClientAddress(r), r.UserAgent(), "local")
				if err != nil {
					http.Error(w, i18n.T(requestPageLanguage(r), "login.error_session"), http.StatusInternalServerError)
					return
				}
				auditUserLogin(s, r, user)
				expireCookie(w, r, admin.AdminCookieName, s)
				s.setSessionCookie(w, r, users.AuthCookieName, token, s.sessionCookieMaxAge(false), http.SameSiteStrictMode)
				http.Redirect(w, r, "/", http.StatusSeeOther)
				return
			}
		}
		s.logAuthAudit(r, "admin.login_failed", "anonymous", username, "admin", "reason=invalid_credentials", 0, false)
		if s.config.Server.UsersEnabled {
			s.logAuthAudit(r, "user.login_failed", "anonymous", "", "user", "reason=invalid_credentials", 0, false)
		}
		if !allowlisted && s.loginLimiter != nil && s.loginLimiter.failure(client) {
			s.logLoginRateLimit(r)
			w.WriteHeader(http.StatusTooManyRequests)
			s.renderLoginPage(w, r, i18n.T(requestPageLanguage(r), "login.error_rate_limit"))
			return
		}
		s.renderLoginPage(w, r, i18n.T(requestPageLanguage(r), "login.error_invalid_credentials"))
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	s.renderLoginPage(w, r, "")
}

func (s *Server) handleRegisterPage(w http.ResponseWriter, r *http.Request) {
	if !s.config.Server.UsersEnabled || s.config.Server.RegistrationMode != "open" {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	csrfToken := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, csrfToken, r)
	data := RegisterPageData{PageData: PageData{CSRFToken: csrfToken}}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.TranslateFormat(data.Lang, "register.title", map[string]string{"site_name": data.SiteName})
	data.NoIndex = true
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	responseStatus := http.StatusOK
	if r.Method == http.MethodPost {
		if !s.isAllowlistedRequest(r) {
			allowed, retry := s.allowAuthAbuseRequest(r, "registration", 5, time.Hour)
			if !allowed {
				setRateLimitRetryAfter(w, retry)
				data.Error = i18n.T(data.Lang, "errors.rate_limit_exceeded")
				responseStatus = http.StatusTooManyRequests
			}
		}
		if responseStatus != http.StatusTooManyRequests {
			if err := r.ParseForm(); err != nil {
				data.Error = i18n.T(data.Lang, "register.error_form")
			} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
				data.Error = i18n.T(data.Lang, "register.error_csrf")
			} else {
				data.Username = strings.TrimSpace(r.FormValue("username"))
				data.Email = strings.TrimSpace(r.FormValue("email"))
				if r.FormValue("password") != r.FormValue("confirm_password") {
					data.Error = i18n.T(data.Lang, "register.error_create")
				} else {
					account, err := s.userService.Register(r.Context(), &users.CreateUserRequest{
						Username: data.Username, Email: data.Email, Password: r.FormValue("password"),
					})
					if err != nil {
						switch err {
						case users.ErrUserExists, users.ErrEmailExists:
							data.Error = i18n.T(data.Lang, "register.error_create")
						case users.ErrInvalidUsername:
							data.Error = i18n.T(data.Lang, "register.error_username")
						case users.ErrUsernameTooShort:
							data.Error = i18n.T(data.Lang, "register.error_username_short")
						case users.ErrInvalidEmail:
							data.Error = i18n.T(data.Lang, "register.error_email")
						case users.ErrPasswordTooShort:
							data.Error = i18n.T(data.Lang, "register.error_password_minimum")
						case users.ErrPasswordPolicy:
							data.Error = i18n.T(data.Lang, "register.error_password_policy")
						default:
							s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "register.error_unavailable"), err)
							return
						}
					} else {
						if welcomeErr := s.sendWelcomeEmail(r.Context(), "user_welcome", account.Email, account.Username, r); welcomeErr != nil {
							log.Printf("user welcome email delivery failed: %v", welcomeErr)
						}
						if s.requiresEmailVerification() {
							if err := s.sendUserEmailVerification(r, account); err != nil {
								data.Error = i18n.T(data.Lang, "register.error_verification_send")
								data.Message = i18n.T(data.Lang, "register.message_created")
							} else {
								data.Message = i18n.T(data.Lang, "register.message_verification")
								s.logAuthAudit(r, "user.registered", "user", data.Username, "user", "email_verification_required", int64(account.ID), true)
							}
						} else {
							token, err := s.authManager.GenerateTokenWithMetadata(account, loginClientAddress(r), r.UserAgent())
							if err != nil {
								s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "register.error_session"), err)
								return
							}
							expireCookie(w, r, admin.AdminCookieName, s)
							s.setSessionCookie(w, r, users.AuthCookieName, token, s.sessionCookieMaxAge(false), http.SameSiteStrictMode)
							s.logAuthAudit(r, "user.registered", "user", data.Username, "user", "", int64(account.ID), true)
							http.Redirect(w, r, "/", http.StatusSeeOther)
							return
						}
					}
				}
			}
		}
	}
	w.Header().Set("Cache-Control", "no-store")
	if responseStatus != http.StatusOK {
		w.WriteHeader(responseStatus)
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/register.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "register.error_render"), err)
	}
}

func expireCookie(w http.ResponseWriter, r *http.Request, name string, s *Server) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteStrictMode})
}

func (s *Server) renderLoginPage(w http.ResponseWriter, r *http.Request, message string) {
	data := LoginPageData{
		PageData: PageData{}, Error: message,
		AllowRegistration: s.config.Server.UsersEnabled && s.config.Server.RegistrationMode == "open",
	}
	if s.identityProviders != nil {
		for _, kind := range []identity.ProviderType{identity.ProviderOIDC, identity.ProviderLDAP, identity.ProviderSAML} {
			for _, provider := range s.identityProviders.List(kind) {
				if provider.Enabled {
					data.ExternalProviders = append(data.ExternalProviders, LoginExternalProvider{Type: string(kind), Name: provider.Name, DisplayName: provider.DisplayName})
				}
			}
		}
	}
	s.populatePageData(&data.PageData, r)
	data.Title = i18n.TranslateFormat(data.Lang, "login.title", map[string]string{"site_name": data.SiteName})
	s.SetCSRFCookie(w, data.CSRFToken, r)
	data.NoIndex = true
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "auth/login.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(data.Lang, "login.error_render"), err)
	}
}

func (s *Server) handleLogoutPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	s.auditLogout(r)
	expireCookie(w, r, users.AuthCookieName, s)
	expireCookie(w, r, admin.AdminCookieName, s)
	if s.csrfManager != nil {
		if token, err := s.csrfManager.GenerateToken(""); err == nil {
			s.SetCSRFCookie(w, token, r)
		}
	}
	w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	http.Redirect(w, r, "/", http.StatusSeeOther)
}

// handleServerContact renders and processes the contact form.
func (s *Server) handleServerContact(w http.ResponseWriter, r *http.Request) {
	if s.handleServerSecurityContact(w, r) {
		return
	}
	if !s.contactPageEnabled() {
		s.handle404(w, r)
		return
	}
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}

	csrfToken := s.GetCSRFToken(r)
	s.SetCSRFCookie(w, csrfToken, r)
	data := ContactPageData{
		PageData: PageData{Title: i18n.T(requestPageLanguage(r), "contact_security_page.title_general"), CSRFToken: csrfToken}, Type: r.URL.Query().Get("type"),
		RequestFQDN: s.requestHost(r), AbuseEmail: s.publicAbuseEmail(),
	}
	data.CaptchaProvider, data.CaptchaSiteKey = s.contactCaptchaProvider(r), s.config.Server.ContactPage.CaptchaSiteKey
	s.populatePageData(&data.PageData, r)
	data.NoIndex = true
	w.Header().Set("X-Robots-Tag", "noindex, nofollow")
	if data.Type != "abuse" && data.Type != "dmca" && data.Type != "privacy" {
		data.Type = ""
	}
	if r.Method == http.MethodPost {
		r.Body = http.MaxBytesReader(w, r.Body, 256*1024)
		if err := r.ParseForm(); err != nil {
			data.Error = i18n.T(data.Lang, "contact_form_page.error_form")
		} else if !s.csrfManager.ValidateToken(sessionID(r), r.FormValue("csrf_token")) {
			data.Error = i18n.T(data.Lang, "contact_form_page.error_form_expired")
		} else if !s.validContactOrigin(r) {
			s.logContactSpam(r, "origin", false)
			data.Error = i18n.T(data.Lang, "contact_form_page.error_origin")
		} else {
			submission, shapeOK := publicContactSubmissionFromForm(r)
			submission = normalizePublicContactSubmission(submission)
			data.Type, data.Submission = "", submission
			if oneOf(submission.Type, "abuse", "dmca", "privacy") {
				data.Type = submission.Type
			}
			if !shapeOK || s.validatePublicContactSubmission(submission) != "" {
				s.logContactSpam(r, "shape", false)
				data.Error = i18n.T(data.Lang, "contact_form_page.error_submission")
			} else {
				switch submission.Step {
				case "submit":
					honeypot := submission.Website != ""
					tokenReason := ""
					if !honeypot {
						tokenReason = s.consumePublicFormTokenReason(submission.FormToken, time.Now().UTC())
					}
					if tokenReason != "" {
						s.logContactSpam(r, tokenReason, tokenReason == "replay")
						data.Error = i18n.T(data.Lang, "contact_form_page.error_wait")
					} else if !honeypot {
						validCaptcha, captchaErr := s.verifyContactCaptcha(r, r.FormValue("captcha_id"), r.FormValue("captcha_answer"), r.FormValue("captcha_response"), r.FormValue("g-recaptcha-response"), r.FormValue("h-captcha-response"))
						if captchaErr != nil || !validCaptcha {
							s.logContactSpam(r, "captcha", true)
							data.Error = i18n.T(data.Lang, "contact_form_page.error_captcha")
						} else {
							if reason := s.contactRateCheck(r, submission, false); reason != "" {
								s.rejectContactRate(w, r, submission, reason)
								return
							} else if reason := s.validatePublicContactContent(r, submission); reason != "" {
								s.logContactSpam(r, contactContentReason(reason), true)
								data.Error = i18n.T(data.Lang, "contact_form_page.error_submission")
							} else {
								s.setContactReview(&data, submission, honeypot)
							}
						}
					} else {
						s.setContactReview(&data, submission, true)
					}
				case "edit":
				case "confirm":
					valid, dropped := s.consumePublicContactReviewToken(submission.ReviewToken, submission, submission.Confirmed, time.Now().UTC())
					if !valid {
						s.logContactSpam(r, "review", false)
						data.Error = i18n.T(data.Lang, "contact_form_page.error_confirmation")
						s.setContactReview(&data, submission, dropped)
					} else if dropped {
						s.logContactSpam(r, "honeypot", true)
						data.Success = true
					} else if reason := s.contactRateCheck(r, submission, true); reason != "" {
						s.rejectContactRate(w, r, submission, reason)
						return
					} else if s.contactSpam.duplicate(submission.Email, submission.Subject, submission.Message, time.Duration(s.config.Server.ContactPage.Antispam.DuplicateWindowHours)*time.Hour, time.Now().UTC()) {
						s.logContactSpam(r, "duplicate", true)
						data.Success = true
					} else if err := s.deliverPublicContactSubmission(r.Context(), submission); err != nil {
						data.Error = i18n.T(data.Lang, "contact_form_page.error_delivery")
					} else {
						data.Success = true
					}
				default:
					data.Error = i18n.T(data.Lang, "contact_form_page.error_submission")
				}
			}
		}
	}
	if data.Type != "" && !data.Reviewing && !data.Success {
		formToken, err := s.issuePublicFormToken(r, time.Now().UTC())
		if err != nil {
			s.handleError(w, r, http.StatusServiceUnavailable, "Security checks are temporarily unavailable.", err)
			return
		}
		data.FormToken = formToken
		challenge, err := s.captchaService.Issue(r.Context(), time.Now().UTC())
		if err != nil {
			s.handleError(w, r, http.StatusServiceUnavailable, "Security checks are temporarily unavailable.", err)
			return
		}
		data.CaptchaID, data.CaptchaQuestion = challenge.ID, challenge.Question
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/contact.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func publicContactSubmissionFromForm(r *http.Request) (publicContactSubmission, bool) {
	allowed := map[string]bool{
		"csrf_token": true, "form_token": true, "step": true, "review_token": true, "confirmed": true,
		"type": true, "name": true, "email": true, "reported_url": true, "reason": true,
		"copyrighted_work": true, "good_faith_statement": true, "accuracy_statement": true, "signature": true,
		"request_kind": true, "subject": true, "message": true, "captcha_id": true, "captcha_answer": true,
		"captcha_response": true, "g-recaptcha-response": true, "h-captcha-response": true, "website": true,
	}
	for key := range r.PostForm {
		if !allowed[key] {
			return publicContactSubmission{}, false
		}
	}
	typeName := r.FormValue("type")
	step := r.FormValue("step")
	if step == "" {
		step = "submit"
	}
	for key := range r.PostForm {
		if (key == "reported_url" && typeName == "privacy") ||
			(key == "reason" && typeName != "abuse") ||
			((key == "copyrighted_work" || key == "good_faith_statement" || key == "accuracy_statement" || key == "signature") && typeName != "dmca") ||
			(key == "request_kind" && typeName != "privacy") ||
			((key == "review_token" || key == "confirmed") && step != "confirm") ||
			((key == "captcha_id" || key == "captcha_answer" || key == "captcha_response" || key == "g-recaptcha-response" || key == "h-captcha-response") && step == "confirm") {
			return publicContactSubmission{}, false
		}
	}
	confirmed := r.FormValue("confirmed") == "true"
	if r.FormValue("confirmed") != "" && !confirmed {
		return publicContactSubmission{}, false
	}
	return publicContactSubmission{
		Name: r.FormValue("name"), Email: r.FormValue("email"), Type: r.FormValue("type"),
		ReportedURL: r.FormValue("reported_url"), Reason: r.FormValue("reason"),
		CopyrightedWork: r.FormValue("copyrighted_work"), GoodFaithStatement: r.FormValue("good_faith_statement") == "true",
		AccuracyStatement: r.FormValue("accuracy_statement") == "true", Signature: r.FormValue("signature"),
		RequestKind: r.FormValue("request_kind"), Subject: r.FormValue("subject"), Message: r.FormValue("message"),
		CaptchaID: r.FormValue("captcha_id"), CaptchaAnswer: r.FormValue("captcha_answer"),
		CaptchaResponse: firstConfiguredEmail(r.FormValue("captcha_response"), r.FormValue("g-recaptcha-response"), r.FormValue("h-captcha-response")),
		Website:         r.FormValue("website"), FormToken: r.FormValue("form_token"), Step: step,
		ReviewToken: r.FormValue("review_token"), Confirmed: confirmed,
	}, true
}

func (s *Server) validContactOrigin(r *http.Request) bool {
	if value := r.Header.Get("Sec-Fetch-Site"); value != "" && value != "same-origin" {
		return false
	}
	origin := r.Header.Get("Origin")
	if origin == "" {
		origin = r.Header.Get("Referer")
	}
	if origin == "" {
		return false
	}
	parsed, err := url.Parse(origin)
	if err != nil || parsed.Host == "" {
		return false
	}
	return s.ownOriginAllowed(r, parsed.Scheme+"://"+parsed.Host)
}

func (s *Server) setContactReview(data *ContactPageData, submission publicContactSubmission, honeypot bool) {
	token, err := s.createPublicContactReviewToken(submission, honeypot, time.Now().UTC())
	if err != nil {
		data.Error = i18n.T(data.Lang, "contact_form_page.error_review")
		return
	}
	formToken, err := s.issuePublicFormToken(nil, time.Now().UTC())
	if err != nil {
		data.Error = i18n.T(data.Lang, "contact_form_page.error_review")
		return
	}
	data.Submission = submission
	data.FormToken = formToken
	data.ReviewToken = token
	data.Reviewing = true
}

// handleServerHelp renders the help/documentation page
func (s *Server) handleServerHelp(w http.ResponseWriter, r *http.Request) {
	data := PageData{
		Title: "Help & Documentation",
	}
	s.populatePageData(&data, r)
	data.OperatorContent = s.operatorHTML(r, "help", data.Lang, data.TimeZone)

	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/help.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) handleServerMCPHelp(w http.ResponseWriter, r *http.Request) {
	project := s.mcpHelpContent()
	projectHTML, err := renderMarkdownHTML(project)
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
		return
	}
	type helpTool struct {
		Name            string
		DescriptionHTML htmltemplate.HTML
	}
	tools := make([]helpTool, 0)
	for _, tool := range s.mcpTools(false) {
		description, err := renderMarkdownHTML(tool.Description)
		if err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
			return
		}
		tools = append(tools, helpTool{Name: tool.Name, DescriptionHTML: description})
	}
	data := struct {
		PageData
		Endpoint    string
		Tools       []helpTool
		ProjectHTML htmltemplate.HTML
	}{PageData: PageData{Title: "MCP connection help"}, Endpoint: s.BuildURL(r, "/api/"+s.config.Server.APIVersion+"/server/mcp"), Tools: tools, ProjectHTML: projectHTML}
	s.populatePageData(&data.PageData, r)
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/help_mcp.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func (s *Server) mcpHelpContent() string {
	if value := strings.TrimSpace(s.config.Server.MCPHelp); value != "" {
		return value
	}
	return config.DefaultMCPHelp
}

const serverHelpMarkdown = `# TachyonCI help

TachyonCI runs CI/CD pipelines and exposes authenticated project, build, node, security, and notification APIs.

## Authentication

Send API tokens in the Authorization header as a Bearer token. Keep credentials out of source repositories and build logs.

## MCP

Connect an MCP client to the Streamable HTTP endpoint described at /server/help/mcp. The endpoint requires a Bearer token.

## Documentation

Use the versioned OpenAPI JSON endpoint and the health endpoint published by this server.`

func (s *Server) handleServerHelpAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writePreferenceJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "method not allowed"})
		return
	}
	pages := make([]map[string]string, 0)
	for _, page := range registeredHubPages("/server/help", s.config, requestPageLanguage(r)) {
		pages = append(pages, map[string]string{"title": page.Title, "path": page.Path})
	}
	writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"title": "Help", "content": serverHelpMarkdown, "format": "markdown", "operator_content": string(s.operatorHTML(r, "help", requestPageLanguage(r), s.requestTimeZone(r))), "pages": pages,
	}})
}

func (s *Server) handleServerMCPHelpAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		writePreferenceJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "method not allowed"})
		return
	}
	api := "/api/" + s.config.Server.APIVersion
	tools := s.mcpTools(false)
	writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": map[string]any{
		"enabled": true,
		"url":     s.BuildURL(r, api+"/server/mcp"),
		"aliases": []string{s.BuildURL(r, "/api/mcp"), s.BuildURL(r, "/mcp")},
		"auth":    map[string]any{"scheme": "Bearer", "required": true, "cookies": false},
		"tools":   tools,
		"project": s.mcpHelpContent(),
	}})
}

func (s *Server) graphQLMCPHelpData(r *http.Request) *graphql.PublicMCPHelp {
	api := "/api/" + s.config.Server.APIVersion
	tools := s.mcpTools(false)
	publicTools := make([]*graphql.PublicMCPTool, 0, len(tools))
	for _, tool := range tools {
		publicTools = append(publicTools, &graphql.PublicMCPTool{
			Name: tool.Name, Description: tool.Description, Path: tool.path, Method: strings.ToUpper(tool.method),
		})
	}
	return &graphql.PublicMCPHelp{
		Enabled: true,
		URL:     s.BuildURL(r, api+"/server/mcp"),
		Aliases: []string{s.BuildURL(r, "/api/mcp"), s.BuildURL(r, "/mcp")},
		Auth:    &graphql.PublicMCPAuth{Scheme: "Bearer", Required: true, Cookies: false},
		Tools:   publicTools,
		Project: s.mcpHelpContent(),
	}
}

// handleError renders an error page
func (s *Server) handleError(w http.ResponseWriter, r *http.Request, statusCode int, message string, err error) {
	w.WriteHeader(statusCode)

	lang := requestPageLanguage(r)
	errorTitleKeys := map[int]string{
		http.StatusNotFound:            "title_not_found",
		http.StatusInternalServerError: "title_internal",
		http.StatusForbidden:           "title_forbidden",
		http.StatusUnauthorized:        "title_unauthorized",
		http.StatusBadRequest:          "title_bad_request",
	}

	titleKey, ok := errorTitleKeys[statusCode]
	if !ok {
		titleKey = "title_error"
	}
	title := i18n.T(lang, "error_page."+titleKey)

	data := ErrorData{
		PageData: PageData{
			Title: title,
		},
		ErrorCode:    statusCode,
		ErrorTitle:   title,
		ErrorLead:    i18n.TranslateFormat(lang, "error_page.request_failed", map[string]string{"status": strconv.Itoa(statusCode)}),
		ErrorMessage: message,
	}
	data.Lang = lang
	data.Dir = i18n.Direction(lang)
	if s.config != nil {
		s.populatePageData(&data.PageData, r)
	}

	// Only show error details in development mode
	if err != nil && mode.IsAppModeDev() {
		data.ErrorDetails = err.Error()
	}

	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/error.tmpl", data); err != nil {
		// Fallback to plain text if template rendering fails
		http.Error(w, message, statusCode)
	}
}

// handle404 handles 404 errors
func (s *Server) handle404(w http.ResponseWriter, r *http.Request) {
	s.handleError(w, r, http.StatusNotFound, "The page you are looking for does not exist.", nil)
}

// requireAdmin resolves the authenticated administrator for an admin page. It
// writes the appropriate error page and returns nil when the caller is not an
// authenticated administrator
func (s *Server) requireAdmin(w http.ResponseWriter, r *http.Request) *UserContext {
	account := admin.FromContext(r.Context())
	if account == nil {
		s.handleError(w, r, http.StatusUnauthorized, "You must sign in to access this page.", nil)
		return nil
	}
	return &UserContext{
		ID:       int64(account.ID),
		Username: account.Username,
		Email:    account.Email,
		IsAdmin:  true,
	}
}

// sanitizeConfigForDisplay returns the operator-visible subset of the running
// configuration. Secrets (encryption key, database DSN) are excluded entirely
func sanitizeConfigForDisplay(cfg *config.Config) SettingsView {
	return SettingsView{
		Server: SettingsServerView{
			Title:      cfg.Server.ApplicationName,
			Tagline:    cfg.Server.Tagline,
			FQDN:       cfg.Server.Domain,
			Port:       cfg.Server.Port,
			Address:    cfg.Server.Host,
			Mode:       cfg.Server.Mode,
			AdminPath:  cfg.Server.AdminPath,
			APIVersion: cfg.Server.APIVersion,
			SSL: SettingsSSLView{
				Enabled:    cfg.Server.TLSEnabled,
				MinVersion: cfg.Server.TLSMinVersion,
			},
			Database: SettingsDatabaseView{
				Driver:      cfg.Database.Type,
				MaxConns:    cfg.Database.MaxConns,
				MaxIdleConn: cfg.Database.MaxIdleConn,
			},
		},
		Web: SettingsWebView{
			CORS:                 cfg.Server.CORS,
			CookieConsentEnabled: true,
		},
	}
}

// populatePageData fills the fields every page shares: build metadata, the
// operator-configured admin path and API version, the per-request CSP nonce,
// and the footer configuration. Every handler that renders a template must
// call it, otherwise the layout emits an empty nonce and its inline scripts
// are blocked by the CSP
func (s *Server) populatePageData(data *PageData, r *http.Request) {
	data.DateFormat = "auto"
	data.TimeFormat = "auto"
	data.FontSize = "medium"
	data.AppearanceTheme = ""
	data.MultiUser = s.config.Server.UsersEnabled
	data.RegistrationMode = s.config.Server.RegistrationMode
	data.BaseURL = baseURLFromRequest(r, s.resolvedURLSettings().BaseURL)
	data.TimeZone = s.requestTimeZone(r)
	if account := users.GetUserFromContext(r.Context()); account != nil && !account.IsAdmin && s.userService != nil {
		if settings, err := s.userService.GetSettings(r.Context(), account.ID); err == nil {
			data.DateFormat = settings.DateFormat
			data.TimeFormat = settings.TimeFormat
			data.FontSize = settings.FontSize
			data.ReduceMotion = settings.ReduceMotion
			data.AppearanceTheme = settings.Theme
		}
	} else if account := admin.FromContext(r.Context()); account != nil && s.db != nil {
		if settings, err := s.getAdminUISettings(r.Context(), account.ID); err == nil {
			data.DateFormat = settings.DateFormat
			data.TimeFormat = settings.TimeFormat
			data.FontSize = settings.FontSize
			data.ReduceMotion = settings.ReduceMotion
			data.AppearanceTheme = settings.Theme
		}
	}
	if admin.FromContext(r.Context()) != nil && s.db != nil && s.metricsCollector != nil {
		switch s.healthResponse(r).Status {
		case "healthy":
			data.ServerStatus.Healthy = true
		case "degraded":
			data.ServerStatus.Degraded = true
		}
	}
	data.BuildStamp = buildStamp()
	data.BuildDate = config.BuildDate()
	if parsed, err := time.Parse(time.RFC3339, data.BuildDate); err == nil {
		data.BuildTime = parsed
	}
	data.TorExpose = s.config.Server.Tor.Expose
	if s.torManager != nil {
		torStatus, _ := torHealth(s.torManager.Status(), s.config.Server.Tor.Expose)
		data.TorEnabled = torStatus.Enabled
		data.TorRunning = torStatus.Running
		data.OnionAddress = torStatus.Hostname
	}
	if s.i2pManager != nil {
		i2pStatus, _ := i2pHealth(s.i2pManager.Status(), s.config.Server.I2P.Expose)
		data.I2PEnabled = i2pStatus.Enabled
		data.I2PRunning = i2pStatus.Running
		data.I2PAddress = i2pStatus.Hostname
	}
	data.PrivacySettings = s.config.Privacy
	data.DataSold = s.config.Privacy.DataSold
	data.GPCOptOut = hasGPCOptOut(r)
	data.DNTOptOut = hasDNTOptOut(r)
	pageLang := requestPageLanguage(r)
	data.HelpHubPath, data.HelpHubLabel = registeredHub("/server/help", s.config, pageLang)
	data.PreferencesHubPath, data.PreferencesHubLabel = registeredHub("/server/preferences", s.config, pageLang)
	data.MorePreferences = registeredHubPages("/server/preferences", s.config, pageLang)
	data.MoreHelp = registeredHubPages("/server/help", s.config, pageLang)
	data.Version = config.Version()
	data.Mode = s.config.Server.Mode
	data.AdminPath = s.config.Server.AdminPath
	data.APIVersion = s.config.Server.APIVersion
	data.SiteName = s.config.Server.ApplicationName
	data.OfficialSite = config.OfficialSite()
	data.DocumentationURL = s.config.Build.DocumentationURL
	data.Tagline = resolveBrandingText(s.config.Server.Tagline, s.config.Server.TaglineTranslations, requestPageLanguage(r))
	data.Description = resolveBrandingText(s.config.Server.BrandingDescription, s.config.Server.BrandingDescriptionTranslations, requestPageLanguage(r))
	data.BrandingLogo = prefixedPath(data.BaseURL, s.resolveBrandImage(r.Context(), s.config.Server.BrandingLogo))
	data.BrandingFavicon = prefixedPath(data.BaseURL, s.resolveBrandImage(r.Context(), s.config.Server.BrandingFavicon))
	if data.Description == "" {
		data.Description = data.Tagline
	}
	seo := s.config.Server.SEO
	data.Robots = "noindex,nofollow"
	if publicIndexableServerPage(r.URL.Path, s.config) && !seo.NoIndex {
		data.Robots = "index,follow"
	}
	data.TitleSeparator = seo.TitleSeparator
	if data.TitleSeparator == "" {
		data.TitleSeparator = " - "
	}
	data.Keywords = strings.Join(seo.Keywords, ", ")
	data.SEOAuthor = seo.Author
	data.MetaTags = seo.MetaTags
	data.VerificationMetaTags = seo.Verification
	data.CanonicalURL = s.canonicalPageURL(r, seo.Canonical)
	data.OpenGraphEnabled = seo.OpenGraph.Enabled
	data.OpenGraphType = seo.OpenGraph.Type
	data.OpenGraphSiteName = seo.OpenGraph.SiteName
	data.OpenGraphImage = s.resolveBrandImage(r.Context(), seo.OpenGraphImage)
	data.TwitterEnabled = seo.Twitter.Enabled
	data.TwitterCard = seo.Twitter.Card
	data.TwitterHandle = seo.TwitterHandle
	data.TwitterCreator = seo.Twitter.Creator
	if siteURL, resolved := s.BuildAbsoluteURL(r, r.URL.Path); resolved {
		if encoded, err := json.Marshal(struct {
			Context     string `json:"@context"`
			Type        string `json:"@type"`
			Name        string `json:"name"`
			Description string `json:"description"`
			URL         string `json:"url"`
		}{"https://schema.org", "WebSite", data.SiteName, data.Description, siteURL}); err == nil {
			data.StructuredData = htmltemplate.JS(encoded)
		}
	}
	if seo.NoIndex {
		data.NoIndex = true
	}
	data.Lang = i18n.Normalize(pageLang)
	data.Dir = i18n.Direction(data.Lang)
	data.LanguageName = data.Lang
	data.LanguagePreference = "automatic"
	data.CurrentPath = prefixedPath(data.BaseURL, r.URL.Path)
	for _, locale := range i18n.SupportedLocales() {
		if locale.Language == data.Lang {
			data.LanguageName = locale.NativeName
			break
		}
	}
	if lang := strings.TrimSpace(r.URL.Query().Get("lang")); lang != "" {
		data.LanguagePreference = data.Lang
	} else if hasPreferencesConsent(r) {
		if cookie, err := r.Cookie("lang"); err == nil && cookie.Value != "" {
			data.LanguagePreference = data.Lang
		}
	}
	data.Theme = s.config.Server.UI.Theme
	if data.Theme == "" {
		data.Theme = "dark"
	}
	data.RuntimeCSS = true
	data.RuntimeCSSVersion = runtimeCSSVersion(s.config.Server.UI.Accent, s.config.Server.WebUINotifications)
	data.ToastDuration = s.config.Server.WebUINotifications.Duration
	data.ToastWarningDuration = s.config.Server.WebUINotifications.WarningDuration
	if hasPreferencesConsent(r) {
		if cookie, err := r.Cookie("theme"); err == nil {
			switch cookie.Value {
			case "dark", "light", "auto":
				data.Theme = cookie.Value
			}
		}
	}
	if data.AppearanceTheme == "dark" || data.AppearanceTheme == "light" || data.AppearanceTheme == "auto" {
		if users.GetUserFromContext(r.Context()) != nil || admin.FromContext(r.Context()) != nil {
			data.Theme = data.AppearanceTheme
		}
	}
	data.ThemeNext = nextTheme(data.Theme)
	data.OfflineVariant = offlineVariant(data.Theme, data.Lang, r)
	data.CSRFToken = s.GetCSRFToken(r)
	data.Announcements = s.activeAnnouncements(r, time.Now().UTC())
	data.CSPNonce = CSPNonceFromRequest(r)
	currentTime := time.Now()
	if location, err := time.LoadLocation(data.TimeZone); err == nil {
		currentTime = currentTime.In(location)
	}
	data.CurrentYear = currentTime.Year()
	data.FooterCustomHTML = s.expandOperatorVariables(sanitizeConfiguredFooter(s.config.Server.Footer.CustomHTML), data.Lang, data.TimeZone, data.DateFormat, data.TimeFormat)
	data.HeaderCustomHTML = s.operatorHTML(r, "header", data.Lang, data.TimeZone)
	if footer, err := readAdminPage(managedAdminPage{Slug: "footer", Title: "Footer"}); err == nil && footer.Exists {
		data.FooterCustomHTML = s.operatorHTML(r, "footer", data.Lang, data.TimeZone)
	}
	data.TrackingHTML, data.TrackingNoscriptHTML = s.trackingMarkup(r)
	data.CookieConsentEnabled = true
	data.ShowCookieConsent = shouldShowCookieConsent(s.config.Privacy, hasConsent(r), r.URL.Path)
	privacy := s.config.Privacy
	if privacy.DataSold {
		data.CookieConsentMessage = privacy.ConsentMessageIfSold
	} else {
		data.CookieConsentMessage = privacy.ConsentMessage
	}
	data.CookieConsentPolicyText = privacy.ConsentPolicyText
	data.CookieConsentPolicyURL = consentPolicyURL(privacy.ConsentPolicyURL, data.BaseURL)
	data.CookieConsentDeclineText = privacy.ConsentDeclineText
	data.CookieConsentAcceptText = privacy.ConsentAcceptText
	data.CookieConsentShowPreferences = privacy.ConsentShowPreferences
	data.CookieConsentPreferencesText = privacy.ConsentPreferencesText
	_, analyticsAvailable := s.cookieConsentCategoryAvailability()
	data.TrackingEnabled = analyticsAvailable
	if cookie, err := r.Cookie("cookie_consent"); err == nil {
		if decoded, err := url.PathUnescape(cookie.Value); err == nil {
			var state consentState
			if json.Unmarshal([]byte(decoded), &state) == nil {
				data.CookiePreferences = state.Preferences
				data.CookieAnalytics = state.Analytics
			}
		}
	}
	if cookie, err := r.Cookie("ccpa_opt_out"); err == nil && cookie.Value == "true" {
		data.CCPAOptOut = true
	}
	if admin.FromContext(r.Context()) != nil && s.db != nil {
		if status, found, err := s.loadUpdateStatus(r.Context()); err == nil && found && status.AvailableVersion != "" && (status.State == "available" || status.State == "install_skipped" || status.State == "staged") {
			account := admin.FromContext(r.Context())
			settings, settingsErr := s.getAdminUISettings(r.Context(), account.ID)
			if settingsErr != nil || settings.UpdateDismissedVersion != status.AvailableVersion {
				data.UpdateNoticeVersion = status.AvailableVersion
			}
		}
	}
	if user := users.GetUserFromContext(r.Context()); user != nil {
		avatarURL := prefixedPath(data.BaseURL, "/static/icons/icon-72.png")
		if avatar, err := s.getUserAvatar(r.Context(), user); err == nil {
			avatar = prefixAvatarResponse(data.BaseURL, avatar)
			if avatar.Type == "upload" {
				if uploadedAvatarURL := avatar.URLs["32"]; uploadedAvatarURL != "" {
					avatarURL = uploadedAvatarURL
				}
			} else if !isOverlayRequest(s, r) && avatar.URL != "" {
				avatarURL = avatar.URL
			}
		}
		data.User = &UserContext{ID: int64(user.ID), Username: user.Username, Email: user.Email, AvatarURL: avatarURL, IsAdmin: user.IsAdmin}
	}
}

func (s *Server) cookieConsentCategoryAvailability() (preferences, analytics bool) {
	if s == nil || s.config == nil {
		return false, false
	}
	privacy := s.config.Privacy
	trackingType := strings.ToLower(strings.TrimSpace(s.config.Server.Tracking.Type))
	return privacy.CookiePreferences.Enabled, privacy.CookieAnalytics.Enabled && trackingType != "" && trackingType != "none"
}

func (s *Server) canonicalPageURL(r *http.Request, canonicalBase string) string {
	path := r.URL.EscapedPath()
	if path == "" {
		path = "/"
	}
	if canonicalBase != "" {
		return strings.TrimSuffix(canonicalBase, "/") + path
	}
	return s.BuildURL(r, path)
}

func (s *Server) handlePreferences(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodPost {
		if err := r.ParseForm(); err != nil {
			r.Form = make(url.Values)
		}
		if isThemeToggleForm(r) {
			s.handleThemePreference(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		if r.FormValue("action") == "reset" {
			for _, name := range []string{"theme", "lang", "cookie_consent", "ccpa_opt_out", buildCookieName, legacyBuildCookieName} {
				expireSiteCookie(w, r, s, name)
			}
			w.Header().Set("Clear-Site-Data", `"storage"`)
			http.Redirect(w, r, s.preferenceRedirect(r, "/"), http.StatusSeeOther)
			return
		}
		gpcOptOut := hasGPCOptOut(r)
		privacySignalOptOut := hasPrivacySignalOptOut(r)
		if r.FormValue("consent_form") == "1" {
			previouslyAllowed := hasPreferencesConsent(r)
			previouslyAnalytics := false
			if cookie, err := r.Cookie("cookie_consent"); err == nil {
				if decoded, err := url.PathUnescape(cookie.Value); err == nil {
					var previous consentState
					previouslyAnalytics = json.Unmarshal([]byte(decoded), &previous) == nil && previous.Analytics
				}
			}
			preferencesAvailable, analyticsAvailable := s.cookieConsentCategoryAvailability()
			preferences := preferencesAvailable && r.FormValue("consent_preferences") == "on"
			state := consentState{Essential: true, Preferences: preferences && !privacySignalOptOut, Analytics: analyticsAvailable && r.FormValue("consent_analytics") == "on" && !privacySignalOptOut, Timestamp: time.Now().Unix()}
			if (previouslyAllowed && !state.Preferences) || (previouslyAnalytics && !state.Analytics) {
				w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
			}
			encoded, _ := json.Marshal(state)
			setPreferenceCookie(w, r, s, "cookie_consent", url.PathEscape(string(encoded)))
			if !state.Preferences {
				expireSiteCookie(w, r, s, "theme")
				expireSiteCookie(w, r, s, "lang")
			}
			if s.config.Privacy.DataSold {
				if gpcOptOut || r.FormValue("ccpa_opt_out") == "on" {
					setPreferenceCookie(w, r, s, "ccpa_opt_out", "true")
				} else {
					expireSiteCookie(w, r, s, "ccpa_opt_out")
				}
			}
		}
		preferenceAllowed := hasPreferencesConsent(r)
		if r.FormValue("consent_form") == "1" {
			preferenceAllowed = r.FormValue("consent_preferences") == "on" && !privacySignalOptOut
		}
		if preferenceAllowed {
			if value := r.FormValue("theme"); !privacySignalOptOut && (value == "dark" || value == "light" || value == "auto") {
				setPreferenceCookie(w, r, s, "theme", value)
			}
			lang := strings.TrimSpace(r.FormValue("lang"))
			if privacySignalOptOut || strings.EqualFold(lang, "automatic") || lang == "" {
				expireSiteCookie(w, r, s, "lang")
			} else {
				setPreferenceCookie(w, r, s, "lang", i18n.Normalize(lang))
			}
		}
		fallback := "/server/preferences?saved=1"
		if !preferenceAllowed {
			fallback = "/server/preferences?consent_required=1"
		}
		http.Redirect(w, r, s.preferenceRedirect(r, fallback), http.StatusSeeOther)
		return
	}
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	_, analyticsAvailable := s.cookieConsentCategoryAvailability()
	data := PreferencesData{PageData: PageData{Title: "Preferences"}, Languages: i18n.SupportedLocales(), TrackingEnabled: analyticsAvailable, Saved: r.URL.Query().Get("saved") == "1", ConsentRequired: r.URL.Query().Get("consent_required") == "1", Redirect: safeLocalRedirect(r.URL.Query().Get("redirect"))}
	s.populatePageData(&data.PageData, r)
	if cookie, err := r.Cookie("cookie_consent"); err == nil {
		if decoded, err := url.PathUnescape(cookie.Value); err == nil {
			var state consentState
			if json.Unmarshal([]byte(decoded), &state) == nil {
				data.ConsentPreferences = state.Preferences
				data.ConsentAnalytics = state.Analytics
			}
		}
	}
	if cookie, err := r.Cookie("ccpa_opt_out"); err == nil && cookie.Value == "true" {
		data.CCPAOptOut = true
	}
	if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/preferences.tmpl", data); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
	}
}

func isThemeToggleForm(r *http.Request) bool {
	return len(r.PostForm) == 2 && len(r.PostForm["csrf_token"]) == 1 && len(r.PostForm["theme"]) == 1
}

func setPreferenceCookie(w http.ResponseWriter, r *http.Request, s *Server, name, value string) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: 31536000, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
}

func expireSiteCookie(w http.ResponseWriter, r *http.Request, s *Server, name string) {
	http.SetCookie(w, &http.Cookie{Name: name, Path: "/", MaxAge: -1, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
}

type preferenceSnapshot struct {
	Theme string            `json:"theme"`
	Lang  string            `json:"lang"`
	Prefs map[string]string `json:"prefs"`
	URL   string            `json:"url,omitempty"`
	Code  string            `json:"code,omitempty"`
}

type preferenceResult struct {
	preferenceSnapshot
	Applied         []string `json:"applied"`
	Ignored         []string `json:"ignored"`
	ConsentRequired bool     `json:"consent_required,omitempty"`
}

func (s *Server) preferenceSnapshot(r *http.Request, withLink bool) preferenceSnapshot {
	theme, lang := "dark", "en"
	if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
		theme = cookie.Value
	}
	if cookie, err := r.Cookie("lang"); err == nil {
		lang = i18n.Normalize(cookie.Value)
	}
	values := url.Values{"lang": {lang}, "theme": {theme}}
	query := values.Encode()
	result := preferenceSnapshot{Theme: theme, Lang: lang, Prefs: map[string]string{}}
	if withLink {
		result.URL = s.BuildURL(r, "/server/preferences/sync/import?"+query)
		result.Code = base64.RawURLEncoding.EncodeToString([]byte(query))
	}
	return result
}

func (s *Server) handlePreferenceSync(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		if r.URL.Path == "/server/preferences/sync/import" {
			query := r.URL.Query()
			s.applyPreferenceValues(w, r, mergePreferenceInputs(query, query.Get("code")))
			w.Header().Set("Cache-Control", "no-store")
			target := s.preferenceRedirect(r, "/")
			if !hasPreferencesConsent(r) {
				target = appendQuery(target, "consent_required=1")
			}
			http.Redirect(w, r, target, http.StatusSeeOther)
			return
		}
		snapshot := s.preferenceSnapshot(r, true)
		if strings.Contains(r.Header.Get("Accept"), "text/plain") {
			w.Header().Set("Content-Type", "text/plain; charset=utf-8")
			w.Header().Set("Cache-Control", "no-store")
			_, _ = fmt.Fprintf(w, "URL: %s\nCode: %s\n", snapshot.URL, snapshot.Code)
			return
		}
		if strings.Contains(r.Header.Get("Accept"), "application/json") {
			writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": snapshot})
			return
		}
		data := struct {
			PageData
			Sync            preferenceSnapshot
			ConsentRequired bool
		}{PageData: PageData{Title: "Sync preferences"}, Sync: snapshot, ConsentRequired: r.URL.Query().Get("consent_required") == "1"}
		s.populatePageData(&data.PageData, r)
		w.Header().Set("Cache-Control", "no-store")
		if err := s.templateRenderer.Render(w, "layout/public.tmpl", "page/preferences_sync.tmpl", data); err != nil {
			s.handleError(w, r, http.StatusInternalServerError, "Failed to render page", err)
		}
	case http.MethodPost:
		if r.URL.Path != "/server/preferences/sync" {
			w.Header().Set("Allow", "GET")
			localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		if err := r.ParseForm(); err != nil {
			r.Form = make(url.Values)
		}
		values := mergePreferenceInputs(r.Form, r.Form.Get("code"))
		s.applyPreferenceValues(w, r, values)
		w.Header().Set("Cache-Control", "no-store")
		fallback := "/server/preferences/sync"
		if !hasPreferencesConsent(r) {
			fallback += "?consent_required=1"
		}
		http.Redirect(w, r, s.preferenceRedirect(r, fallback), http.StatusSeeOther)
	default:
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
}

func (s *Server) handlePreferenceAPI(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "no-store")
	path := strings.TrimPrefix(r.URL.Path, "/api/"+s.config.Server.APIVersion)
	if path == "/server/preferences/sync/import" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writePreferenceJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "method not allowed"})
			return
		}
		query := r.URL.Query()
		result := s.applyPreferenceValues(w, r, mergePreferenceInputs(query, query.Get("code")))
		writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
		return
	}
	if path == "/server/preferences/sync" {
		if r.Method != http.MethodGet {
			w.Header().Set("Allow", http.MethodGet)
			writePreferenceJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "method not allowed"})
			return
		}
		snapshot := s.preferenceSnapshot(r, true)
		writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": snapshot})
		return
	}
	if r.Method == http.MethodGet {
		writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": s.preferenceSnapshot(r, false)})
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		writePreferenceJSON(w, http.StatusMethodNotAllowed, map[string]any{"ok": false, "error": "METHOD_NOT_ALLOWED", "message": "method not allowed"})
		return
	}
	values := make(url.Values)
	if strings.HasPrefix(r.Header.Get("Content-Type"), "application/json") {
		var submitted map[string]json.RawMessage
		if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 16*1024)).Decode(&submitted); err != nil {
			writePreferenceJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_JSON", "message": "request body must be a JSON object"})
			return
		}
		for key, raw := range submitted {
			var value string
			if json.Unmarshal(raw, &value) == nil {
				values.Set(key, value)
			} else {
				values.Set(key, "")
			}
		}
	} else {
		if err := r.ParseForm(); err != nil {
			writePreferenceJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_FORM", "message": "request form is invalid"})
			return
		}
		values = r.PostForm
	}
	result := s.applyPreferenceValues(w, r, values)
	if len(result.Applied) == 0 && !result.ConsentRequired {
		writePreferenceJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "VALIDATION_FAILED", "message": "no valid preference values were supplied"})
		return
	}
	writePreferenceJSON(w, http.StatusOK, map[string]any{"ok": true, "data": result})
}

func mergePreferenceInputs(direct url.Values, code string) url.Values {
	merged := make(url.Values)
	if len(code) <= 2048 {
		trimmed := strings.TrimSpace(code)
		if i := strings.IndexByte(trimmed, '?'); i >= 0 {
			trimmed = trimmed[i+1:]
		}
		var decoded string
		unpadded := strings.TrimRight(trimmed, "=")
		if strings.Contains(unpadded, "=") {
			decoded = trimmed
		} else if raw, err := base64.URLEncoding.DecodeString(trimmed); err == nil {
			decoded = string(raw)
		} else if raw, err := base64.RawURLEncoding.DecodeString(trimmed); err == nil {
			decoded = string(raw)
		} else {
			decoded = ""
		}
		if parsed, err := url.ParseQuery(decoded); err == nil {
			for key, values := range parsed {
				merged[key] = values
			}
		}
	}
	for key, values := range direct {
		if !isPreferenceControlKey(key) {
			merged[key] = values
		}
	}
	return merged
}

func isPreferenceControlKey(key string) bool {
	switch key {
	case "csrf_token", "code", "redirect", "action", "consent_form", "consent_preferences", "consent_analytics", "ccpa_opt_out":
		return true
	default:
		return false
	}
}

func (s *Server) applyPreferenceValues(w http.ResponseWriter, r *http.Request, values url.Values) preferenceResult {
	result := preferenceResult{preferenceSnapshot: s.preferenceSnapshot(r, false), Applied: []string{}, Ignored: []string{}}
	allowed := hasPreferencesConsent(r)
	validCount := 0
	count := 0
	keys := make([]string, 0, len(values))
	for key := range values {
		if !isPreferenceControlKey(key) {
			keys = append(keys, key)
		}
	}
	sort.Strings(keys)
	for _, key := range keys {
		entries := values[key]
		count++
		if count > 32 || (key != "theme" && key != "lang") || len(entries) == 0 || len(entries[0]) > 64 {
			result.Ignored = append(result.Ignored, key)
			continue
		}
		value := entries[0]
		if (key == "theme" && value != "dark" && value != "light" && value != "auto") || (key == "lang" && !strings.EqualFold(value, "automatic") && !supportedPreferenceLanguage(value)) {
			result.Ignored = append(result.Ignored, key)
			continue
		}
		if key == "lang" {
			if strings.EqualFold(value, "automatic") {
				value = ""
			} else {
				value = i18n.Normalize(value)
			}
		}
		validCount++
		if !allowed {
			result.Ignored = append(result.Ignored, key)
			continue
		}
		if key == "lang" && value == "" {
			expireSiteCookie(w, r, s, key)
		} else {
			http.SetCookie(w, &http.Cookie{Name: key, Value: value, Path: "/", MaxAge: 31536000, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
		}
		result.Applied = append(result.Applied, key)
		if key == "theme" {
			result.Theme = value
		} else {
			result.Lang = value
		}
	}
	result.ConsentRequired = !allowed && validCount > 0
	sort.Strings(result.Applied)
	sort.Strings(result.Ignored)
	return result
}

func supportedPreferenceLanguage(value string) bool {
	value = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(value), "_", "-"))
	if base, _, found := strings.Cut(value, "-"); found {
		value = base
	}
	for _, locale := range i18n.SupportedLocales() {
		if value == locale.Language {
			return true
		}
	}
	return false
}

func (s *Server) preferenceRedirect(r *http.Request, fallback string) string {
	target := safeLocalRedirect(r.FormValue("redirect"))
	if target != "/" && target != "/server/preferences" && target != "/server/preferences/sync" && target != "/server/preferences/sync/import" {
		return target
	}
	if ref := r.Referer(); ref != "" {
		if parsed, err := url.Parse(ref); err == nil && parsed.Host == s.requestHost(r) && (parsed.Scheme == s.requestScheme(r) || parsed.Scheme == "") {
			target = safeLocalRedirect(parsed.RequestURI())
			if target != "/" && target != "/server/preferences" && target != "/server/preferences/sync" && target != "/server/preferences/sync/import" {
				return target
			}
		}
	}
	return fallback
}

func appendQuery(target, query string) string {
	if strings.Contains(target, "?") {
		return target + "&" + query
	}
	return target + "?" + query
}

func writePreferenceJSON(w http.ResponseWriter, status int, value any) {
	apiresponse.Write(w, status, value)
}

type consentState struct {
	Essential   bool  `json:"essential"`
	Preferences bool  `json:"preferences"`
	Analytics   bool  `json:"analytics"`
	Timestamp   int64 `json:"timestamp"`
}

func hasConsent(r *http.Request) bool {
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return false
	}
	decoded, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return false
	}
	var state consentState
	return json.Unmarshal([]byte(decoded), &state) == nil && state.Essential
}

func shouldShowCookieConsent(privacy config.PrivacyConfig, consentRecorded bool, requestPath string) bool {
	return privacy.ConsentShowUntilAcknowledged && !consentRecorded && !strings.HasSuffix(requestPath, "/server/preferences")
}

func consentPolicyURL(value, baseURL string) string {
	value = strings.TrimSpace(value)
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") {
		return prefixedPath(baseURL, value)
	}
	parsed, err := url.ParseRequestURI(value)
	if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
		return ""
	}
	return value
}

func hasPreferencesConsent(r *http.Request) bool {
	if hasPrivacySignalOptOut(r) {
		return false
	}
	cookie, err := r.Cookie("cookie_consent")
	if err != nil {
		return false
	}
	decoded, err := url.PathUnescape(cookie.Value)
	if err != nil {
		return false
	}
	var state consentState
	return json.Unmarshal([]byte(decoded), &state) == nil && state.Essential && state.Preferences
}

func safeLocalRedirect(target string) string {
	if !strings.HasPrefix(target, "/") || strings.HasPrefix(target, "//") || strings.HasPrefix(target, "/\\") || strings.ContainsAny(target, "\r\n") {
		return "/"
	}
	parsed, err := url.ParseRequestURI(target)
	if err != nil || parsed.IsAbs() || parsed.Host != "" {
		return "/"
	}
	return target
}

func (s *Server) handleCookieConsent(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if r.ParseForm() != nil || !s.validatePrivacyFormCSRF(w, r) {
		return
	}
	choice := r.FormValue("choice")
	if choice != "accept" && choice != "decline" && choice != "save" {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.consent_update_invalid")
		return
	}
	previouslyAllowed := hasPreferencesConsent(r)
	gpcOptOut := hasGPCOptOut(r)
	privacySignalOptOut := hasPrivacySignalOptOut(r)
	preferencesAvailable, analyticsAvailable := s.cookieConsentCategoryAvailability()
	state := consentState{
		Essential:   true,
		Preferences: preferencesAvailable && !privacySignalOptOut && (choice == "accept" || (choice == "save" && (r.FormValue("preferences") == "on" || r.FormValue("consent_preferences") == "on"))),
		Analytics:   analyticsAvailable && !privacySignalOptOut && (choice == "accept" || (choice == "save" && (r.FormValue("analytics") == "on" || r.FormValue("consent_analytics") == "on"))),
		Timestamp:   time.Now().Unix(),
	}
	value, err := json.Marshal(state)
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.consent_store_failed")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(value)), Path: "/", MaxAge: 31536000, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
	if choice == "decline" || privacySignalOptOut || (previouslyAllowed && !state.Preferences) {
		w.Header().Set("Clear-Site-Data", `"cache", "storage"`)
	}
	if !state.Preferences {
		http.SetCookie(w, &http.Cookie{Name: "theme", Value: "", Path: "/", MaxAge: -1, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
		http.SetCookie(w, &http.Cookie{Name: "lang", Value: "", Path: "/", MaxAge: -1, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
	}
	if s.config != nil && s.config.Privacy.DataSold {
		if r.FormValue("ccpa_opt_out") == "on" || gpcOptOut {
			http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: 31536000, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
		} else if choice == "save" {
			expireSiteCookie(w, r, s, "ccpa_opt_out")
		}
	}
	redirect := r.FormValue("return_to")
	redirect = safeLocalRedirect(redirect)
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}

func (s *Server) handleCCPAOptOut(w http.ResponseWriter, r *http.Request) {
	if s.config == nil || !s.config.Privacy.DataSold {
		http.NotFound(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, 16*1024)
	if r.ParseForm() != nil || !s.validatePrivacyFormCSRF(w, r) {
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "ccpa_opt_out", Value: "true", Path: "/", MaxAge: 31536000, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
	state := consentState{Essential: true, Timestamp: time.Now().Unix()}
	encoded, err := json.Marshal(state)
	if err != nil {
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.consent_store_failed")
		return
	}
	http.SetCookie(w, &http.Cookie{Name: "cookie_consent", Value: url.PathEscape(string(encoded)), Path: "/", MaxAge: 31536000, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
	expireSiteCookie(w, r, s, "theme")
	expireSiteCookie(w, r, s, "lang")
	http.Redirect(w, r, safeLocalRedirect(r.FormValue("return_to")), http.StatusSeeOther)
}

func nextTheme(current string) string {
	switch current {
	case "dark":
		return "light"
	case "light":
		return "auto"
	default:
		return "dark"
	}
}

func (s *Server) handleThemePreference(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		w.Header().Set("Allow", http.MethodPost)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	if hasPrivacySignalOptOut(r) || !hasPreferencesConsent(r) {
		http.Redirect(w, r, "/server/preferences?consent_required=1", http.StatusSeeOther)
		return
	}
	current := "dark"
	if cookie, err := r.Cookie("theme"); err == nil && (cookie.Value == "dark" || cookie.Value == "light" || cookie.Value == "auto") {
		current = cookie.Value
	}
	regularUser := users.GetUserFromContext(r.Context())
	adminAccount := admin.FromContext(r.Context())
	if regularUser != nil && !regularUser.IsAdmin {
		if s.userService == nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.settings_unavailable")
			return
		}
		settings, err := s.userService.GetSettings(r.Context(), regularUser.ID)
		if err != nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.settings_unavailable")
			return
		}
		current = settings.Theme
	} else if adminAccount != nil {
		settings, err := s.getAdminUISettings(r.Context(), adminAccount.ID)
		if err != nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.settings_unavailable")
			return
		}
		current = settings.Theme
	}
	if r.FormValue("theme") != nextTheme(current) {
		localizedHTTPError(w, r, http.StatusBadRequest, "errors.theme_selection_invalid")
		return
	}
	next := nextTheme(current)
	if regularUser != nil && !regularUser.IsAdmin {
		if _, err := s.userService.UpdateSettings(r.Context(), regularUser.ID, users.UserSettingsPatch{Theme: &next}); err != nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.settings_unavailable")
			return
		}
	} else if adminAccount != nil {
		settings, err := s.getAdminUISettings(r.Context(), adminAccount.ID)
		if err != nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.settings_unavailable")
			return
		}
		settings.Theme = next
		if err := s.saveAdminUISettings(r.Context(), adminAccount.ID, settings); err != nil {
			localizedHTTPError(w, r, http.StatusServiceUnavailable, "errors.settings_unavailable")
			return
		}
	}
	http.SetCookie(w, &http.Cookie{Name: "theme", Value: next, Path: "/", MaxAge: 31536000, Secure: s.requestCookieSecure(r), SameSite: http.SameSiteLaxMode})
	redirect := s.preferenceRedirect(r, "/")
	http.Redirect(w, r, redirect, http.StatusSeeOther)
}
