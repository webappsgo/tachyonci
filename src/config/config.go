package config

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"math"
	"math/big"
	"net"
	"net/mail"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/webappsgo/tachyonci/src/backup"
	"github.com/webappsgo/tachyonci/src/blocklist"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/common/urlresolve"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/ssl"
	"gopkg.in/yaml.v3"
)

// Build metadata, stamped into package main through -ldflags and published
// here so every package reports the same version without importing main.
// AI.md line 670 defines the ldflag targets as main.Version / main.CommitID /
// main.BuildEpoch, so main forwards them once at startup.
var (
	buildVersion  = "dev"
	buildCommitID = "unknown"
	buildEpoch    = "0"
	buildSite     = ""
)

// SetBuildInfo records the linker-supplied build metadata. It is called once
// from main before anything else reads it.
func SetBuildInfo(version, commitID, epoch string, officialSite ...string) {
	if version != "" {
		buildVersion = version
	}
	if commitID != "" {
		buildCommitID = commitID
	}
	if epoch != "" {
		buildEpoch = epoch
	}
	if len(officialSite) > 0 {
		buildSite = officialSite[0]
	}
}

// Version returns the build version stamped into the binary
func Version() string { return buildVersion }

// CommitID returns the git commit the binary was built from
func CommitID() string { return buildCommitID }

// BuildEpoch returns the build timestamp as a Unix epoch string
func BuildEpoch() string { return buildEpoch }

// OfficialSite returns the build-time default server URL, when configured.
func OfficialSite() string { return buildSite }

// BuildDate returns the build epoch as an RFC 3339 UTC timestamp.
func BuildDate() string {
	seconds, err := strconv.ParseInt(buildEpoch, 10, 64)
	if err != nil || seconds <= 0 {
		return "N/A"
	}
	return time.Unix(seconds, 0).UTC().Format(time.RFC3339)
}

// BuildMetadata is copied from the link-time variables by the process entry point.
type BuildMetadata struct {
	Version          string
	CommitID         string
	BuildEpoch       string
	OfficialSite     string
	DocumentationURL string
}

// ServerConfig represents the aggregate runtime configuration.
type ServerConfig struct {
	Build                   BuildMetadata
	Server                  ServerSettings
	Output                  OutputPreferences
	Privacy                 PrivacyConfig
	Database                DatabaseConfig
	Cache                   CacheConfig
	Cluster                 ClusterConfig
	CLI                     CLIConfig
	Arguments               *CommandLine
	EncryptionKey           string
	EncryptionKeyVersion    int `json:"-"`
	OperatorTokenHash       [32]byte
	FirstStartOperatorToken string
	StartupHealthReasons    []string `json:"-"`
	// WebhookSecret verifies inbound provider webhooks; empty means reject
	WebhookSecret          string
	MigratedWebhookSecrets []string `json:"-"`
}

type SessionRoleSettings struct {
	MaxAge      time.Duration
	IdleTimeout time.Duration
}

type SessionSettings struct {
	Admin            SessionRoleSettings
	User             SessionRoleSettings
	ExtendOnActivity bool
}

type MFAConfig struct {
	Enabled bool
	Methods []string
}

type AuthenticationSettings struct {
	Session        SessionSettings
	PasswordPolicy PasswordPolicyConfig
	MFA            MFAConfig
}

// OutputPreferences contains terminal formatting overrides for this binary.
type OutputPreferences struct {
	Color string
	Emoji *bool
}

// Config preserves the existing configuration name for runtime consumers.
type Config = ServerConfig

type PrivacyConfig struct {
	HashReportIPs                bool                       `json:"hash_report_ips"`
	ConsentPolicyVersion         string                     `json:"consent_policy_version"`
	ConsentShowUntilAcknowledged bool                       `json:"consent_show_until_acknowledged"`
	ConsentShowPreferences       bool                       `json:"consent_show_preferences"`
	ConsentMessage               string                     `json:"consent_message"`
	ConsentMessageIfSold         string                     `json:"consent_message_if_sold"`
	ConsentPolicyText            string                     `json:"consent_policy_text"`
	ConsentPolicyURL             string                     `json:"consent_policy_url"`
	ConsentDeclineText           string                     `json:"consent_decline_text"`
	ConsentAcceptText            string                     `json:"consent_accept_text"`
	ConsentPreferencesText       string                     `json:"consent_preferences_text"`
	DataSold                     bool                       `json:"data_sold"`
	DataStoredOnServer           bool                       `json:"data_stored_on_server"`
	DataSharing                  []PrivacyDataSharing       `json:"data_sharing"`
	RetentionPeriod              string                     `json:"retention_period"`
	RetentionExportAvailable     bool                       `json:"retention_export_available"`
	RetentionDeletionAvailable   bool                       `json:"retention_deletion_available"`
	CookieEssential              PrivacyCookieCategory      `json:"cookie_essential"`
	CookiePreferences            PrivacyCookieCategory      `json:"cookie_preferences"`
	CookieAnalytics              PrivacyCookieCategory      `json:"cookie_analytics"`
	ThirdPartyServices           []PrivacyThirdPartyService `json:"third_party_services"`
}

type PrivacyDataSharing struct {
	Condition string `json:"condition"`
	When      string `json:"when"`
	Data      string `json:"data"`
}

type PrivacyCookieCategory struct {
	Enabled                  bool   `json:"enabled"`
	Description              string `json:"description"`
	DescriptionSuffixNotSold string `json:"description_suffix_not_sold,omitempty"`
	DescriptionSuffixSold    string `json:"description_suffix_sold,omitempty"`
}

type PrivacyThirdPartyService struct {
	Name      string `json:"name"`
	Purpose   string `json:"purpose"`
	DataSent  string `json:"data_sent"`
	PolicyURL string `json:"policy_url"`
}

type SEOConfig struct {
	Keywords       []string
	Author         string
	OpenGraphImage string
	TwitterHandle  string
	TitleSeparator string
	MetaTags       map[string]string
	Canonical      string
	NoIndex        bool
	Verification   []VerificationMetaTag
	Sitemap        SEOSitemapConfig
	Feed           SEOFeedConfig
	OpenGraph      OpenGraphConfig
	Twitter        TwitterCardConfig
}

type SEOSitemapConfig struct {
	MaxURLs       int
	IncludeImages bool
}

type SEOFeedConfig struct {
	MaxItems int
	Title    string
}

type WebUIConfig struct {
	Theme  string
	Accent string
}

// WebUINotificationConfig controls the shared toast presentation.
type WebUINotificationConfig struct {
	Position        string
	Duration        int
	WarningDuration int
}

type WebAnnouncement struct {
	ID          string
	Type        string
	Title       string
	Message     string
	Start       time.Time
	End         time.Time
	Dismissible bool
}

type WebAnnouncementsConfig struct {
	Enabled  bool
	Messages []WebAnnouncement
}

type VerificationMetaTag struct {
	Name     string
	Property string
	Content  string
}

type SEOVerificationInput struct {
	Google    string
	Bing      string
	Yandex    string
	Baidu     string
	Pinterest string
	Facebook  string
	Custom    []VerificationMetaTag
}

type OpenGraphConfig struct {
	Enabled  bool
	Type     string
	SiteName string
}

type TwitterCardConfig struct {
	Enabled bool
	Card    string
	Creator string
}

type CLIConfig struct {
	BinaryDirectory string
	RequireAuth     bool
}

// ServerSettings holds server-specific configuration.
type ServerSettings struct {
	Host                            string
	Port                            int
	HTTPSPort                       int
	BaseURL                         string
	PIDFileEnabled                  bool
	Mode                            string
	Domain                          string
	URLDomains                      []string
	PublicOrigin                    string
	URLDetection                    URLDetectionSettings
	ApplicationName                 string
	Tagline                         string
	TaglineTranslations             map[string]string
	BrandingDescription             string
	BrandingDescriptionTranslations map[string]string
	BrandingFavicon                 string
	BrandingLogo                    string
	SEO                             SEOConfig
	UI                              WebUIConfig
	Announcements                   WebAnnouncementsConfig
	PageContent                     map[string]PageContent
	ContactPage                     ContactPageConfig
	Contact                         ContactConfig
	AccountLockout                  AccountLockoutConfig
	PasswordPolicy                  PasswordPolicyConfig
	IPBlock                         IPBlockConfig
	RateLimit                       RateLimitConfig
	Allowlist                       []TrustedIPConfig
	TrustedProxies                  TrustedProxyConfig
	GeoIP                           GeoIPConfig
	Blocklists                      BlocklistsConfig
	Tor                             TorConfig
	I2P                             I2PConfig
	// AdminPath is the single path segment the admin panel is mounted under,
	// below /server. It is operator-configurable and defaults to
	// "administration"; it is never a hardcoded literal in a route.
	AdminPath string
	// APIVersion is the version segment of every /api/{api_version}/ route
	APIVersion string
	// HealthzRootEnabled mounts /healthz to the same handler as the canonical
	// /server/healthz. It is an alias, never a redirect, and is off by default.
	HealthzRootEnabled bool
	TLSEnabled         bool
	TLSCertPath        string
	TLSKeyPath         string
	// TLSMinVersion is the lowest TLS version the listener negotiates, named
	// as in server.yml ("TLS1.2", "TLS1.3"). Resolve it with TLSVersion.
	TLSMinVersion  string
	TLSLetsEncrypt TLSLetsEncryptConfig
	ReadTimeout    time.Duration
	WriteTimeout   time.Duration
	IdleTimeout    time.Duration
	Footer         FooterConfig
	Tracking       TrackingConfig
	// CORS origins: a single origin, a comma-separated list, or "*"
	CORS        string
	Robots      WebRobotsConfig
	HonorSecGPC bool
	HonorDNT    bool
	// Security carries the RFC 9116 security.txt fields
	Security                  SecurityContactConfig
	SecurityPolicy            string
	SecurityPolicyConfigured  bool
	Metrics                   MetricsConfig
	Email                     EmailConfig
	Notifications             NotificationConfig
	DiskLowNotification       DiskLowNotificationConfig
	DatabaseErrorNotification DatabaseErrorNotificationConfig
	WebUINotifications        WebUINotificationConfig
	Reports                   WebReportsConfig
	CSP                       WebCSPConfig
	CSPConfigured             bool
	HSTS                      WebHSTSConfig
	EmailConfigured           bool
	RequireEmailVerification  bool
	// MCPHelp is the operator-editable project expansion shown on MCP help.
	MCPHelp string
	// UsersEnabled keeps route guards active for the SPEC-enabled PART 34.
	UsersEnabled      bool
	RegistrationMode  string
	DefaultUserRole   string
	UserRoleOptions   []string
	UserRoles         []UserRoleDefinition
	InviteExpiration  time.Duration
	PartialSessionTTL time.Duration
	Session           SessionSettings
	MFA               MFAConfig
	IdentityProviders map[string][]map[string]any
	Scheduler         SchedulerConfig
	Maintenance       MaintenanceConfig
	Restore           RestoreConfig
	I2PEnabled        bool
	Backup            BackupConfig
	Import            ImportConfig
	Builds            BuildExecutionConfig
	Data              DataConfig
	Update            UpdateConfig
	Logs              LoggingConfig
	Compliance        map[string]bool
}

type UserRoleDefinition struct {
	Name        string
	Permissions []string
	Builtin     bool
}

type DataConfig struct {
	CVE   CVEDataConfig
	Trivy TrivyDataConfig
}

type CVEDataConfig struct {
	Source string
	APIKey string
}

type TrivyDataConfig struct {
	Enabled bool
	Source  string
}

// URLDetectionSettings controls trusted-proxy hostname learning.
type URLDetectionSettings struct {
	Learning     bool          `json:"learning"`
	MinSamples   int           `json:"min_samples"`
	SampleWindow time.Duration `json:"sample_window"`
	LogChanges   bool          `json:"log_changes"`
	LiveReload   bool          `json:"live_reload"`
}

func buildURLDetectionSettings(file fileURLDetection) (URLDetectionSettings, error) {
	settings := URLDetectionSettings{Learning: true, MinSamples: 3, SampleWindow: 5 * time.Minute, LogChanges: true, LiveReload: true}
	if file.Learning != nil {
		settings.Learning = *file.Learning
	}
	if file.MinSamples != nil {
		settings.MinSamples = *file.MinSamples
	}
	if value := strings.TrimSpace(file.SampleWindow); value != "" {
		window, err := time.ParseDuration(value)
		if err != nil || window <= 0 {
			return URLDetectionSettings{}, fmt.Errorf("server.url_detection.sample_window: must be a positive duration")
		}
		settings.SampleWindow = window
	}
	if file.LogChanges != nil {
		settings.LogChanges = *file.LogChanges
	}
	if file.LiveReload != nil {
		settings.LiveReload = *file.LiveReload
	}
	if settings.MinSamples < 1 {
		return URLDetectionSettings{}, fmt.Errorf("server.url_detection.min_samples: must be at least 1")
	}
	return settings, nil
}

// TLSLetsEncryptConfig contains runtime certificate issuance settings. DNS
// credentials are decrypted only while configuration is resident in memory.
type TLSLetsEncryptConfig struct {
	Enabled        bool
	Challenge      string
	Email          string
	DNSProvider    string
	DNSCredentials map[string]string
	Challenges     *ssl.ChallengeResponders
	Manager        *ssl.Manager
}

// PasswordPolicyConfig describes password requirements shared by local accounts.
type PasswordPolicyConfig struct {
	MinLength        int
	RequireUppercase bool
	RequireLowercase bool
	RequireNumber    bool
	RequireSpecial   bool
	MaxAgeDays       int
	HistoryCount     int
}

// NotificationConfig contains the editable server-wide event policy.
type NotificationConfig struct {
	RetentionDays     int  `json:"retention_days" yaml:"retention_days"`
	BackupSuccess     bool `json:"backup_success" yaml:"backup_success"`
	BackupFailure     bool `json:"backup_failure" yaml:"backup_failure"`
	SSLExpiring       bool `json:"ssl_expiring" yaml:"ssl_expiring"`
	SSLExpiringDays   int  `json:"ssl_expiring_days" yaml:"ssl_expiring_days"`
	SSLRenewalFailure bool `json:"ssl_renewal_failure" yaml:"ssl_renewal_failure"`
	SecurityAlerts    bool `json:"security_alerts" yaml:"security_alerts"`
	UpdateAvailable   bool `json:"update_available" yaml:"update_available"`
}

type DiskLowNotificationConfig struct {
	Enabled          bool
	ThresholdPercent int
	Repeat           time.Duration
}

type DatabaseErrorNotificationConfig struct {
	Enabled  bool
	Failures int
	Repeat   time.Duration
}

// MaintenanceConfig controls automatic recovery and disk-pressure cleanup.
type MaintenanceConfig struct {
	RetryInterval    time.Duration
	MaxAttempts      int
	DiskThreshold    int
	LogRetentionDays int
	NotifyOnEnter    bool
	NotifyOnExit     bool
}

// RestoreConfig contains the configured disaster-recovery extraction limits.
type RestoreConfig struct {
	MaxArchiveSize  int64
	MaxExpandedSize int64
	MaxFiles        int
	MaxPathLength   int
}

type AccountLockoutConfig struct {
	SoftAttempts      int
	SoftWindow        time.Duration
	SoftDuration      time.Duration
	HardAttempts      int
	HardWindow        time.Duration
	HardDuration      time.Duration
	PermanentAttempts int
	PermanentWindow   time.Duration
}

type IPBlockConfig struct {
	Enabled       bool
	Escalation    bool
	FirstDuration time.Duration
	MaxDuration   time.Duration
}

type RateLimitClassConfig struct {
	Requests int
	Window   time.Duration
}

type RateLimitConfig struct {
	Read         RateLimitClassConfig
	Write        RateLimitClassConfig
	Health       RateLimitClassConfig
	Strict       RateLimitClassConfig
	AuthFailures AuthFailuresRateLimitConfig
	FileUpload   RateLimitClassConfig
	GlobalBurst  int
}

type AuthFailuresRateLimitConfig struct {
	Requests       int
	Window         time.Duration
	PrefixRequests int
	GlobalRequests int
}

type TrustedIPConfig struct {
	CIDR        string
	Description string
}

// TrustedProxyConfig restricts which peers may supply client-IP headers.
type TrustedProxyConfig struct {
	Additional     []string
	ClientIPHeader string
	ListenAddress  string
}

// GeoIPConfig controls country and public-content filtering; lookups are always active.
type GeoIPConfig struct {
	DenyCountries       []string
	AllowCountries      []string
	UnknownBehavior     string
	TorBehavior         string
	ContentRestrictions map[string][]string
	Presets             map[string][]string
}

// BlocklistsConfig controls file-backed external IP and domain feeds.
type BlocklistsConfig struct {
	Enabled       bool
	AutoUpdate    bool
	Action        string
	RejectMessage string
	LogBlocked    bool
	ExtraSources  []blocklist.Source
}

// TorConfig contains settings for the app-owned Tor process.
type TorConfig struct {
	Enabled                   bool   `yaml:"enabled"`
	Binary                    string `yaml:"binary"`
	Expose                    bool   `yaml:"expose"`
	ContactEmail              string `yaml:"contact_email"`
	UseNetwork                bool   `yaml:"use_network"`
	AllowUserPreference       bool   `yaml:"allow_user_preference"`
	MaxCircuits               int    `yaml:"max_circuits"`
	StartupTimeout            int    `yaml:"startup_timeout"`
	CircuitTimeout            int    `yaml:"circuit_timeout"`
	BootstrapTimeout          int    `yaml:"bootstrap_timeout"`
	SafeLogging               bool   `yaml:"safe_logging"`
	MaxStreamsPerCircuit      int    `yaml:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit bool   `yaml:"close_circuit_on_stream_limit"`
	BandwidthRate             string `yaml:"bandwidth_rate"`
	BandwidthBurst            string `yaml:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `yaml:"max_monthly_bandwidth"`
	NumIntroPoints            int    `yaml:"num_intro_points"`
	VirtualPort               int    `yaml:"virtual_port"`
}

// I2PConfig contains the opt-in server-owned I2P eepsite settings.
type I2PConfig struct {
	Enabled          bool   `yaml:"enabled"`
	Expose           bool   `yaml:"expose"`
	Binary           string `yaml:"binary"`
	SAMAddress       string `yaml:"sam_address"`
	VirtualPort      int    `yaml:"virtual_port"`
	InboundLength    int    `yaml:"inbound_length"`
	OutboundLength   int    `yaml:"outbound_length"`
	InboundQuantity  int    `yaml:"inbound_quantity"`
	OutboundQuantity int    `yaml:"outbound_quantity"`
	SignatureType    int    `yaml:"signature_type"`
	BootstrapTimeout int    `yaml:"bootstrap_timeout"`
}

// PageContent is an operator-authored, sanitized page fragment.
type PageContent struct {
	Format string
	Body   any
}

// ContactPageConfig contains the public contact form's non-secret page settings.
type ContactPageConfig struct {
	Enabled          bool
	Captcha          string
	CaptchaSiteKey   string
	CaptchaSecretKey string
	Antispam         ContactAntispamConfig
}

type ContactAntispamConfig struct {
	Honeypot             bool
	MinFillSeconds       int
	MaxAgeSeconds        int
	PerIP                int
	PerEmail             int
	Global               int
	Window               time.Duration
	MaxLinks             int
	RejectMarkup         bool
	BlockedWords         []string
	BlockedEmailDomains  []string
	Strikes              int
	BanHours             int
	ReviewMinSeconds     int
	ReviewMaxSeconds     int
	DuplicateWindowHours int
}

type ContactRoleConfig struct {
	Email    string
	Webhooks map[string]string
}

type DPOContactConfig struct {
	Name  string
	Email string
}

type ContactConfig struct {
	Admin    ContactRoleConfig
	Security ContactRoleConfig
	Abuse    ContactRoleConfig
	General  ContactRoleConfig
	DPO      DPOContactConfig
}

type WebReportsConfig struct {
	RateLimitPerMinute  int
	RateLimitPerIPBurst int
}

type WebCSPConfig struct {
	Enabled           bool
	ReportsSampleRate float64
}

type WebHSTSConfig struct {
	Enabled           bool
	MaxAgeSeconds     int
	IncludeSubdomains bool
	Preload           bool
}

type AdminSecuritySettings struct {
	AdminPath      string
	RateLimit      RateLimitConfig
	AccountLockout AccountLockoutConfig
	IPBlock        IPBlockConfig
	CORS           string
	CSPEnabled     bool
	HSTS           WebHSTSConfig
}

type MetricsConfig struct {
	Enabled              bool
	RootEnabled          bool
	AllowUnauthenticated bool
	Tokens               map[string]string
	IncludeSystem        bool
	IncludeRuntime       bool
	DurationBuckets      []float64
	SizeBuckets          []float64
	LokiMaxEntries       int
	LokiMaxAge           time.Duration
}

type MetricsAdminSettings struct {
	Enabled              bool
	RootEnabled          bool
	IncludeSystem        bool
	IncludeRuntime       bool
	AllowUnauthenticated bool
}

// EmailConfig contains the server's SMTP delivery settings. Enabled is set by
// the startup connection check; credentials are loaded from secrets.yml.
type EmailConfig struct {
	Enabled                   bool
	Configured                bool
	RequireEmailVerification  bool
	Domain                    string
	SMTPHost                  string
	SMTPPort                  int
	ConfiguredSMTPHost        string
	ConfiguredSMTPPort        int
	SMTPUsername              string
	SMTPPassword              string
	SMTPTLS                   string
	FromName                  string
	FromEmail                 string
	EventsSSLExpiring         bool
	SSLExpiringDays           int
	NotificationEmailDefaults map[string]bool
}

type BackupConfig struct {
	Enabled           bool
	HourlyEnabled     bool
	Schedule          string
	Retention         BackupRetentionConfig
	EncryptionEnabled bool
	Password          string
}

type ImportConfig struct {
	MaxArchiveSize  string `json:"max_archive_size"`
	MaxExpandedSize string `json:"max_expanded_size"`
	MaxFiles        int    `json:"max_files"`
	MaxFileSize     string `json:"max_file_size"`
	MaxRatio        int    `json:"max_ratio"`
}

// BuildExecutionConfig contains limits and the immutable base image for builds.
type BuildExecutionConfig struct {
	BuilderImage     string
	MemoryBytes      int64
	CPUCount         float64
	DiskBytes        int64
	MaxProcesses     int64
	Timeout          time.Duration
	EgressProxy      string
	EgressProxyToken string
}

type BackupRetentionConfig struct {
	MaxBackups   int    `json:"max_backups"`
	KeepWeekly   int    `json:"keep_weekly"`
	KeepMonthly  int    `json:"keep_monthly"`
	KeepYearly   int    `json:"keep_yearly"`
	MaxTotalSize string `json:"max_total_size"`
}

type UpdateConfig struct {
	Branch          string
	AutoInstall     bool
	DeferDays       int
	CLIMinVersion   string
	AgentMinVersion string
}

type ClusterConfig struct {
	Enabled     bool
	NodeID      string
	DisplayName string
	PublicURL   string
	PruneAfter  time.Duration
}

type SchedulerConfig struct {
	Timezone      string
	CatchUpWindow time.Duration
	Tasks         map[string]SchedulerTaskConfig
}

type LoggingConfig struct {
	Level    string
	Defaults LogDefaultsConfig
	Access   LogKindConfig
	Server   LogKindConfig
	Error    LogKindConfig
	Audit    LogKindConfig
	Security LogKindConfig
	Debug    LogKindConfig
	Compress bool
	Syslog   SyslogConfig
}

type SyslogConfig struct {
	Enabled       bool
	ForwardDebug  bool
	Address       string
	Transport     string
	AppName       string
	Facility      string
	TLSVerifyPeer bool
	TLSCAFile     string
	TLSClientCert string
	TLSClientKey  string
}

type LogDefaultsConfig struct {
	Custom string
	Rotate string
	Keep   string
}

type LogKindConfig struct {
	Format   string
	Custom   string
	Rotate   string
	Keep     string
	Enabled  bool
	Compress bool
}

type SchedulerTaskConfig struct {
	Schedule    string
	Enabled     bool
	RetryOnFail bool
	RetryDelay  time.Duration
	Timeout     time.Duration
}

// SecurityContactConfig holds the security.txt reporting channels
type SecurityContactConfig struct {
	// ReportURL is the primary contact: private vulnerability reporting
	ReportURL string
	// Contact is the secondary CC email address, without a mailto: prefix
	Contact string
	// Expires is the RFC 3339 expiry stamp published in security.txt
	Expires    string
	Keyservers []string
}

// FooterConfig holds footer customization settings
type FooterConfig struct {
	CookieConsent CookieConsentConfig
	// CustomHTML is custom branding HTML rendered above the application footer
	CustomHTML string
}

// DatabaseConfig holds database configuration
type DatabaseConfig struct {
	// Type is the database driver: sqlite, libsql, postgres, mysql, or mssql.
	Type string
	// DSN is the driver-specific connection string
	DSN         string
	Token       string
	SSLCa       string
	MaxConns    int
	MaxIdleConn int
	Replicas    []string
	Driver      string
	URL         string
	Host        string
	Port        string
	Name        string
	Username    string
	Password    string
	SSLMode     string
	SSLCert     string
	SSLKey      string
	Cache       DatabaseMirrorConfig
	Sync        DatabaseSyncConfig
	Pool        DatabasePoolConfig
}

type DatabaseMirrorConfig struct {
	Path         string
	SyncInterval time.Duration
	MaxAge       time.Duration
}

type DatabaseSyncConfig struct {
	Enabled  bool
	Interval time.Duration
}

type DatabasePoolConfig struct {
	MaxOpen     int
	MaxIdle     int
	MaxLifetime time.Duration
	MaxIdleTime time.Duration
}

// CacheConfig describes cache connection and pool settings.
type CacheConfig struct {
	Dir           string
	Type          string
	URL           string
	Host          string
	Port          int
	Username      string
	Password      string
	DB            int
	TLS           bool
	TLSSkipVerify bool
	TLSCA         string
	TLSCert       string
	TLSKey        string
	PoolSize      int
	MinIdle       int
	Timeout       time.Duration
	Prefix        string
	TTL           time.Duration
	Cluster       bool
	ClusterNodes  []string
}

// CookieConsentConfig holds cookie consent popup settings
type CookieConsentConfig struct {
	Enabled   bool
	Message   string
	PolicyURL string
}

type WebRobotsConfig struct {
	Allow []string
	Deny  []string
}

// TrackingConfig selects a consent-gated analytics provider.
type TrackingConfig struct {
	Type string
	ID   string
	URL  string
}

type WebAdminSettings struct {
	CORS                 string  `json:"cors"`
	HonorSecGPC          bool    `json:"honor_sec_gpc"`
	HonorDNT             bool    `json:"honor_dnt"`
	ReportsSampleRate    float64 `json:"reports_sample_rate"`
	ReportsRatePerMinute int     `json:"rate_limit_per_minute"`
	ReportsIPBurst       int     `json:"rate_limit_per_ip_burst"`
	HealthzRootEnabled   bool    `json:"-"`
}

// fileConfig mirrors server.yml, the persisted source of truth for every
// setting that is not a documented runtime environment variable.
type fileConfig struct {
	SSL               fileSSL       `yaml:"ssl"`
	Server            fileServer    `yaml:"server"`
	User              fileUsers     `yaml:"user"`
	Limit             fileRateLimit `yaml:"limit"`
	LegacyRateLimit   fileRateLimit `yaml:"rate_limit"`
	LegacyLimits      fileRateLimit `yaml:"limits"`
	Web               fileWeb       `yaml:"web"`
	Cluster           fileCluster   `yaml:"cluster"`
	CLI               fileCLI       `yaml:"cli"`
	Output            fileOutput    `yaml:"output"`
	Log               fileLogs      `yaml:"log"`
	Notify            fileNotify    `yaml:"notify"`
	Database          fileDatabase  `yaml:"db"`
	Cache             fileCache     `yaml:"cache"`
	Session           fileSession   `yaml:"session"`
	Data              fileData      `yaml:"data"`
	Backup            fileBackup    `yaml:"backup"`
	Scheduler         fileScheduler `yaml:"scheduler"`
	FirstRun          bool          `yaml:"-"`
	SecretsUnreadable bool          `yaml:"-"`
	SecretsErrorLine  int           `yaml:"-"`
}

type fileSession struct {
	Admin            fileSessionRole `yaml:"admin"`
	User             fileSessionRole `yaml:"user"`
	ExtendOnActivity *bool           `yaml:"extend_on_activity"`
}

type fileSessionRole struct {
	MaxAge      string `yaml:"max_age"`
	IdleTimeout string `yaml:"idle_timeout"`
}

type fileData struct {
	CVE   fileCVEData   `yaml:"cve"`
	Trivy fileTrivyData `yaml:"trivy"`
}

type fileCVEData struct {
	Source string `yaml:"source"`
	APIKey string `yaml:"api_key,omitempty"`
}

type fileTrivyData struct {
	Enabled *bool  `yaml:"enabled"`
	Source  string `yaml:"source"`
}

type fileNotify struct {
	RetentionDays *int                    `yaml:"retention_days"`
	DiskLow       fileDiskLowNotify       `yaml:"disk_low"`
	DatabaseError fileDatabaseErrorNotify `yaml:"database_error"`
	Email         fileNotifyEmail         `yaml:"email"`
}

type fileNotifyEmail struct {
	SMTPHost               string `yaml:"smtp_host"`
	SMTPPort               int    `yaml:"smtp_port"`
	SMTPUsername           string `yaml:"smtp_username"`
	SMTPPassword           string `yaml:"smtp_password,omitempty"`
	SMTPTLS                string `yaml:"smtp_tls"`
	FromName               string `yaml:"from_name"`
	FromEmail              string `yaml:"from_email"`
	EventsSSLExpiring      *bool  `yaml:"events_ssl_expiring"`
	EventsStartup          *bool  `yaml:"events_startup"`
	EventsShutdown         *bool  `yaml:"events_shutdown"`
	EventsBackupComplete   *bool  `yaml:"events_backup_complete"`
	EventsBackupFailed     *bool  `yaml:"events_backup_failed"`
	EventsSSLRenewed       *bool  `yaml:"events_ssl_renewed"`
	EventsSSLRenewalFailed *bool  `yaml:"events_ssl_renewal_failed"`
	EventsLoginAlert       *bool  `yaml:"events_login_alert"`
	EventsSecurityAlert    *bool  `yaml:"events_security_alert"`
	EventsSchedulerError   *bool  `yaml:"events_scheduler_error"`
	EventsPasswordChanged  *bool  `yaml:"events_password_changed"`
	EventsTokenRegenerated *bool  `yaml:"events_token_regenerated"`
	EventsUpdateAvailable  *bool  `yaml:"events_update_available"`
	EventsUpdateInstalled  *bool  `yaml:"events_update_installed"`
	EventsUpdateFailed     *bool  `yaml:"events_update_failed"`
	EventsUpdateStaged     *bool  `yaml:"events_update_staged"`
	EventsWelcome          *bool  `yaml:"events_welcome"`
	SSLExpiringDays        *int   `yaml:"ssl_expiring_days"`
}

type fileDiskLowNotify struct {
	Enabled          *bool  `yaml:"enabled"`
	ThresholdPercent *int   `yaml:"threshold_percent"`
	Repeat           string `yaml:"repeat"`
}

type fileDatabaseErrorNotify struct {
	Enabled  *bool  `yaml:"enabled"`
	Failures *int   `yaml:"failures"`
	Repeat   string `yaml:"repeat"`
}

type fileOutput struct {
	Color ColorPreference `yaml:"color"`
	Emoji BoolPreference  `yaml:"emoji"`
}

type fileCLI struct {
	BinaryDownload fileCLIBinaryDownload `yaml:"binary_download"`
}

type fileCLIBinaryDownload struct {
	Directory   string `yaml:"dir"`
	RequireAuth bool   `yaml:"require_auth"`
}

// fileServer is the `server:` block of server.yml.
type fileServer struct {
	Port           any                `yaml:"port"`
	BaseURL        string             `yaml:"baseurl"`
	Token          string             `yaml:"token,omitempty"`
	PID            *bool              `yaml:"pid"`
	PIDFile        *bool              `yaml:"pidfile"`
	FQDN           string             `yaml:"fqdn"`
	PublicOrigin   string             `yaml:"public_origin"`
	URLDetection   fileURLDetection   `yaml:"url_detection"`
	Address        string             `yaml:"address"`
	Mode           string             `yaml:"mode"`
	AdminPath      string             `yaml:"admin_path"`
	RateLimit      fileRateLimit      `yaml:"rate_limit"`
	Limits         fileRateLimit      `yaml:"limits"`
	APIVersion     string             `yaml:"api_version"`
	Healthz        fileHealthz        `yaml:"healthz"`
	Branding       fileBranding       `yaml:"branding"`
	SEO            *fileSEO           `yaml:"seo,omitempty"`
	SSL            fileSSL            `yaml:"-"`
	Security       fileSecurity       `yaml:"security"`
	TrustedProxies fileTrustedProxies `yaml:"trusted_proxies"`
	GeoIP          fileGeoIP          `yaml:"geoip"`
	Contact        fileContact        `yaml:"contact"`
	Footer         fileFooter         `yaml:"footer"`
	Tracking       fileTracking       `yaml:"tracking"`
	Privacy        filePrivacy        `yaml:"privacy"`
	Compliance     map[string]bool    `yaml:"compliance"`
	Database       fileDatabase       `yaml:"database"`
	Pages          filePages          `yaml:"pages,omitempty"`
	Users          fileUsers          `yaml:"users"`
	Scheduler      fileScheduler      `yaml:"scheduler"`
	Maintenance    fileMaintenance    `yaml:"maintenance"`
	Restore        fileRestore        `yaml:"restore"`
	Tor            fileTor            `yaml:"tor"`
	I2P            fileI2P            `yaml:"i2p"`
	Backup         fileBackup         `yaml:"backup"`
	Import         fileImport         `yaml:"import"`
	Builds         fileBuilds         `yaml:"builds"`
	Update         fileUpdate         `yaml:"update"`
	Logs           fileLogs           `yaml:"logs"`
	Metrics        fileMetrics        `yaml:"metrics"`
	Notifications  fileNotifications  `yaml:"notifications"`
	Auth           fileAuth           `yaml:"auth"`
}

type fileURLDetection struct {
	Learning     *bool  `yaml:"learning"`
	MinSamples   *int   `yaml:"min_samples"`
	SampleWindow string `yaml:"sample_window"`
	LogChanges   *bool  `yaml:"log_changes"`
	LiveReload   *bool  `yaml:"live_reload"`
}

type fileBuilds struct {
	BuilderImage     string  `yaml:"builder_image"`
	Memory           string  `yaml:"memory"`
	CPU              float64 `yaml:"cpu"`
	Disk             string  `yaml:"disk"`
	Processes        int64   `yaml:"processes"`
	Timeout          string  `yaml:"timeout"`
	EgressProxy      string  `yaml:"egress_proxy"`
	EgressProxyToken string  `yaml:"egress_proxy_token,omitempty"`
}

type fileMaintenance struct {
	SelfHealing struct {
		RetryInterval string `yaml:"retry_interval"`
		MaxAttempts   int    `yaml:"max_attempts"`
	} `yaml:"self_healing"`
	Cleanup struct {
		DiskThreshold    int `yaml:"disk_threshold"`
		LogRetentionDays int `yaml:"log_retention_days"`
	} `yaml:"cleanup"`
	Notify struct {
		OnEnter *bool `yaml:"on_enter"`
		OnExit  *bool `yaml:"on_exit"`
	} `yaml:"notify"`
}

type fileRestore struct {
	MaxArchiveSize  restoreSize `yaml:"max_archive_size"`
	MaxExpandedSize restoreSize `yaml:"max_expanded_size"`
	MaxFiles        *int        `yaml:"max_files"`
	MaxPathLength   *int        `yaml:"max_path_length"`
}

type restoreSize string

func (value *restoreSize) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.ScalarNode {
		*value = "<invalid>"
		return nil
	}
	*value = restoreSize(node.Value)
	return nil
}

type fileTrustedProxies struct {
	Additional     []string `yaml:"additional"`
	ClientIPHeader string   `yaml:"client_ip_header"`
}

type fileGeoIP struct {
	DenyCountries       []string            `yaml:"deny_countries"`
	AllowCountries      []string            `yaml:"allow_countries"`
	UnknownBehavior     string              `yaml:"unknown_behavior"`
	TorBehavior         string              `yaml:"tor_behavior"`
	ContentRestrictions map[string][]string `yaml:"content_restrictions"`
	Presets             map[string][]string `yaml:"presets"`
}

type fileAuth struct {
	OIDC fileAuthProviderGroup `yaml:"oidc"`
	LDAP fileAuthProviderGroup `yaml:"ldap"`
	SAML fileAuthProviderGroup `yaml:"saml"`
}

type fileAuthProviderGroup struct {
	Providers []map[string]any `yaml:"providers"`
}

type fileNotifications struct {
	BackupSuccess     *bool                 `yaml:"backup_success"`
	BackupFailure     *bool                 `yaml:"backup_failure"`
	SSLExpiring       *bool                 `yaml:"ssl_expiring"`
	SSLExpiringDays   *int                  `yaml:"ssl_expiring_days"`
	SSLRenewalFailure *bool                 `yaml:"ssl_renewal_failure"`
	SecurityAlerts    *bool                 `yaml:"security_alerts"`
	UpdateAvailable   *bool                 `yaml:"update_available"`
	WebUI             fileNotificationWebUI `yaml:"webui"`
	Email             fileEmail             `yaml:"email"`
}

type fileNotificationWebUI struct {
	Position        string `yaml:"position"`
	Duration        *int   `yaml:"duration"`
	WarningDuration *int   `yaml:"warning_duration"`
}

type fileEmail struct {
	SMTP fileEmailSMTP `yaml:"smtp"`
	From fileEmailFrom `yaml:"from"`
}

type fileEmailSMTP struct {
	Host     string `yaml:"host"`
	Port     int    `yaml:"port"`
	Username string `yaml:"username"`
	Password string `yaml:"password,omitempty"`
	TLS      string `yaml:"tls"`
}

type fileEmailFrom struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

func mergeNotifyEmail(legacy fileEmail, canonical fileNotifyEmail) fileEmail {
	if canonical.SMTPHost != "" {
		legacy.SMTP.Host = canonical.SMTPHost
	}
	if canonical.SMTPPort != 0 {
		legacy.SMTP.Port = canonical.SMTPPort
	}
	if canonical.SMTPUsername != "" {
		legacy.SMTP.Username = canonical.SMTPUsername
	}
	if canonical.SMTPPassword != "" {
		legacy.SMTP.Password = canonical.SMTPPassword
	}
	if canonical.SMTPTLS != "" {
		legacy.SMTP.TLS = canonical.SMTPTLS
	}
	if canonical.FromName != "" {
		legacy.From.Name = canonical.FromName
	}
	if canonical.FromEmail != "" {
		legacy.From.Email = canonical.FromEmail
	}
	return legacy
}

func notificationEmailDefaults(cfg fileNotifyEmail) map[string]bool {
	defaults := map[string]bool{"startup": false, "shutdown": false, "backup_complete": false, "backup_failed": true, "ssl_expiring": true, "ssl_renewed": false, "ssl_renewal_failed": true, "login_alert": true, "security_alert": true, "scheduler_error": true, "password_changed": true, "token_regenerated": true, "update_available": false, "update_installed": true, "update_failed": true, "update_staged": true, "welcome": true}
	configured := map[string]*bool{"startup": cfg.EventsStartup, "shutdown": cfg.EventsShutdown, "backup_complete": cfg.EventsBackupComplete, "backup_failed": cfg.EventsBackupFailed, "ssl_expiring": cfg.EventsSSLExpiring, "ssl_renewed": cfg.EventsSSLRenewed, "ssl_renewal_failed": cfg.EventsSSLRenewalFailed, "login_alert": cfg.EventsLoginAlert, "security_alert": cfg.EventsSecurityAlert, "scheduler_error": cfg.EventsSchedulerError, "password_changed": cfg.EventsPasswordChanged, "token_regenerated": cfg.EventsTokenRegenerated, "update_available": cfg.EventsUpdateAvailable, "update_installed": cfg.EventsUpdateInstalled, "update_failed": cfg.EventsUpdateFailed, "update_staged": cfg.EventsUpdateStaged, "welcome": cfg.EventsWelcome}
	for event, value := range configured {
		if value != nil {
			defaults[event] = *value
		}
	}
	return defaults
}

type fileMetrics struct {
	Enabled         *bool     `yaml:"enabled"`
	IncludeSystem   *bool     `yaml:"include_system"`
	IncludeRuntime  *bool     `yaml:"include_runtime"`
	DurationBuckets []float64 `yaml:"duration_buckets"`
	SizeBuckets     []float64 `yaml:"size_buckets"`
	Root            struct {
		Enabled *bool `yaml:"enabled"`
	} `yaml:"root"`
	Auth struct {
		AllowUnauthenticated bool `yaml:"allow_unauthenticated"`
	} `yaml:"auth"`
	Loki struct {
		MaxEntries int    `yaml:"max_entries"`
		MaxAge     string `yaml:"max_age"`
	} `yaml:"loki"`
}

type fileLogs struct {
	Level    string          `yaml:"level"`
	Defaults fileLogDefaults `yaml:"defaults"`
	Custom   string          `yaml:"custom"`
	Rotate   string          `yaml:"rotate"`
	Keep     string          `yaml:"keep"`
	Compress *bool           `yaml:"compress"`
	Access   fileLogKind     `yaml:"access"`
	Server   fileLogKind     `yaml:"server"`
	Error    fileLogKind     `yaml:"error"`
	Audit    fileLogKind     `yaml:"audit"`
	Security fileLogKind     `yaml:"security"`
	Debug    fileLogKind     `yaml:"debug"`
	Syslog   fileSyslog      `yaml:"syslog"`
}

type fileLogDefaults struct {
	Custom string `yaml:"custom"`
	Rotate string `yaml:"rotate"`
	Keep   string `yaml:"keep"`
}

type fileLogKind struct {
	Type     string `yaml:"type"`
	Format   string `yaml:"format"`
	Custom   string `yaml:"custom"`
	Rotate   string `yaml:"rotate"`
	Keep     string `yaml:"keep"`
	Enabled  *bool  `yaml:"enabled"`
	Compress bool   `yaml:"compress"`
}

type fileSyslog struct {
	Enabled       *bool  `yaml:"enabled"`
	ForwardDebug  bool   `yaml:"forward_debug"`
	Address       string `yaml:"address"`
	Transport     string `yaml:"transport"`
	AppName       string `yaml:"app_name"`
	Facility      string `yaml:"facility"`
	TLSVerifyPeer *bool  `yaml:"tls_verify_peer"`
	TLSCAFile     string `yaml:"tls_ca_file"`
	TLSClientCert string `yaml:"tls_client_cert_file"`
	TLSClientKey  string `yaml:"tls_client_key_file"`
}

type fileUpdate struct {
	Branch          string `yaml:"branch"`
	AutoInstall     bool   `yaml:"auto_install"`
	DeferDays       int    `yaml:"defer_days"`
	CLIMinVersion   string `yaml:"cli_min_version"`
	AgentMinVersion string `yaml:"agent_min_version"`
}

type fileBackup struct {
	Enabled       *bool               `yaml:"enabled"`
	HourlyEnabled *bool               `yaml:"hourly_enabled"`
	Retention     fileBackupRetention `yaml:"retention"`
	Encryption    fileBackupEncrypt   `yaml:"encryption"`
}

type fileImport struct {
	MaxArchiveSize  string `yaml:"max_archive_size"`
	MaxExpandedSize string `yaml:"max_expanded_size"`
	MaxFiles        int    `yaml:"max_files"`
	MaxFileSize     string `yaml:"max_file_size"`
	MaxRatio        int    `yaml:"max_ratio"`
}

type fileBackupRetention struct {
	MaxBackups   *int   `yaml:"max_backups"`
	KeepWeekly   int    `yaml:"keep_weekly"`
	KeepMonthly  int    `yaml:"keep_monthly"`
	KeepYearly   int    `yaml:"keep_yearly"`
	MaxTotalSize string `yaml:"max_total_size"`
}

func (retention *fileBackupRetention) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode {
		return fmt.Errorf("server.backup.retention must be a YAML mapping")
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key, value := node.Content[index].Value, node.Content[index+1]
		switch key {
		case "max_backups", "keep_weekly", "keep_monthly", "keep_yearly":
			var number int
			if err := value.Decode(&number); err != nil {
				log.Printf("WARN: %s: invalid value, using default", key)
				continue
			}
			switch key {
			case "max_backups":
				retention.MaxBackups = &number
			case "keep_weekly":
				retention.KeepWeekly = number
			case "keep_monthly":
				retention.KeepMonthly = number
			case "keep_yearly":
				retention.KeepYearly = number
			}
		case "max_total_size":
			if err := value.Decode(&retention.MaxTotalSize); err != nil {
				log.Printf("WARN: max_total_size: invalid value, using default 10%%")
				retention.MaxTotalSize = "10%"
			}
		}
	}
	return nil
}

type fileBackupEncrypt struct {
	Enabled  bool   `yaml:"enabled"`
	Password string `yaml:"password,omitempty"`
}

type fileCluster struct {
	Enabled     bool   `yaml:"enabled"`
	NodeID      string `yaml:"node_id,omitempty"`
	DisplayName string `yaml:"display_name,omitempty"`
	PublicURL   string `yaml:"public_url,omitempty"`
	PruneAfter  string `yaml:"prune_after,omitempty"`
}

type fileTor struct {
	Enabled                   *bool  `yaml:"enabled"`
	Binary                    string `yaml:"binary"`
	Expose                    *bool  `yaml:"expose"`
	ContactEmail              string `yaml:"contact_email"`
	UseNetwork                *bool  `yaml:"use_network"`
	AllowUserPreference       *bool  `yaml:"allow_user_preference"`
	MaxCircuits               int    `yaml:"max_circuits"`
	StartupTimeout            int    `yaml:"startup_timeout"`
	CircuitTimeout            int    `yaml:"circuit_timeout"`
	BootstrapTimeout          int    `yaml:"bootstrap_timeout"`
	SafeLogging               *bool  `yaml:"safe_logging"`
	MaxStreamsPerCircuit      int    `yaml:"max_streams_per_circuit"`
	CloseCircuitOnStreamLimit *bool  `yaml:"close_circuit_on_stream_limit"`
	BandwidthRate             string `yaml:"bandwidth_rate"`
	BandwidthBurst            string `yaml:"bandwidth_burst"`
	MaxMonthlyBandwidth       string `yaml:"max_monthly_bandwidth"`
	NumIntroPoints            int    `yaml:"num_intro_points"`
	VirtualPort               int    `yaml:"virtual_port"`
}

type fileI2P struct {
	Enabled          *bool  `yaml:"enabled"`
	Expose           bool   `yaml:"expose"`
	Binary           string `yaml:"binary"`
	SAMAddress       string `yaml:"sam_address"`
	VirtualPort      *int   `yaml:"virtual_port"`
	InboundLength    *int   `yaml:"inbound_length"`
	OutboundLength   *int   `yaml:"outbound_length"`
	InboundQuantity  *int   `yaml:"inbound_quantity"`
	OutboundQuantity *int   `yaml:"outbound_quantity"`
	SignatureType    *int   `yaml:"signature_type"`
	BootstrapTimeout *int   `yaml:"bootstrap_timeout"`
}

func DefaultTorConfig() TorConfig {
	return TorConfig{
		Enabled:             true,
		AllowUserPreference: true, MaxCircuits: 32, StartupTimeout: 60,
		CircuitTimeout: 60, BootstrapTimeout: 180, SafeLogging: true,
		MaxStreamsPerCircuit: 100, CloseCircuitOnStreamLimit: true,
		BandwidthRate: "1 MB", BandwidthBurst: "2 MB",
		MaxMonthlyBandwidth: "100 GB", NumIntroPoints: 3, VirtualPort: 80,
	}
}

func DefaultI2PConfig() I2PConfig {
	return I2PConfig{
		Enabled:     applicationContainerDefault(),
		VirtualPort: 80, InboundLength: 3, OutboundLength: 3,
		InboundQuantity: 5, OutboundQuantity: 5, SignatureType: 7,
		BootstrapTimeout: 300,
	}
}

// applicationContainerDefault follows the server's service-manager precedence:
// an init/service manager makes a system container a host for defaults.
func applicationContainerDefault() bool {
	if runtime.GOOS != "linux" {
		return false
	}
	if os.Getenv("INVOCATION_ID") != "" || os.Getenv("RC_SVCNAME") != "" || os.Getenv("SVDIR") != "" || os.Getenv("S6_LOGGING") != "" {
		return false
	}
	if comm, err := os.ReadFile("/proc/1/comm"); err == nil {
		pid1 := strings.TrimSpace(string(comm))
		if pid1 == "systemd" || pid1 == "openrc-init" || (pid1 == "init" && pathExists("/run/openrc")) {
			return false
		}
	}
	for _, name := range []string{"/.dockerenv", "/run/.containerenv", "/dev/lxc"} {
		if _, err := os.Stat(name); err == nil {
			return true
		}
	}
	if os.Getenv("container") != "" || os.Getenv("KUBERNETES_SERVICE_HOST") != "" {
		return true
	}
	if parent, err := os.ReadFile(fmt.Sprintf("/proc/%d/comm", os.Getppid())); err == nil {
		switch strings.TrimSpace(string(parent)) {
		case "tini", "dumb-init", "s6-svscan", "runsv", "runsvdir", "catatonit", paths.ProjectName:
			return true
		}
	}
	if data, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		text := strings.ToLower(string(data))
		for _, marker := range []string{"docker", "kubepods", "lxc"} {
			if strings.Contains(text, marker) {
				return true
			}
		}
	}
	return false
}

func pathExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

type fileScheduler struct {
	Timezone      string                       `yaml:"timezone"`
	CatchUpWindow string                       `yaml:"catch_up_window"`
	Tasks         map[string]fileSchedulerTask `yaml:"-"`
}

func (s *fileScheduler) UnmarshalYAML(node *yaml.Node) error {
	if node.Kind != yaml.MappingNode || len(node.Content)%2 != 0 {
		return errors.New("scheduler must be a mapping")
	}
	if s.Tasks == nil {
		s.Tasks = make(map[string]fileSchedulerTask)
	}
	for index := 0; index < len(node.Content); index += 2 {
		key := node.Content[index].Value
		value := node.Content[index+1]
		switch key {
		case "timezone":
			if err := value.Decode(&s.Timezone); err != nil {
				return fmt.Errorf("scheduler.timezone: %w", err)
			}
		case "catch_up_window":
			if err := value.Decode(&s.CatchUpWindow); err != nil {
				return fmt.Errorf("scheduler.catch_up_window: %w", err)
			}
		case "tasks":
			if value.Kind != yaml.MappingNode || len(value.Content)%2 != 0 {
				return errors.New("scheduler.tasks must be a mapping")
			}
			for taskIndex := 0; taskIndex < len(value.Content); taskIndex += 2 {
				id := value.Content[taskIndex].Value
				task, err := decodeSchedulerTask(value.Content[taskIndex+1], id)
				if err != nil {
					return fmt.Errorf("scheduler.%s: %w", id, err)
				}
				s.Tasks[id] = task
			}
		default:
			task, err := decodeSchedulerTask(value, key)
			if err != nil {
				return fmt.Errorf("scheduler.%s: %w", key, err)
			}
			s.Tasks[key] = task
		}
	}
	return nil
}

func decodeSchedulerTask(node *yaml.Node, id string) (fileSchedulerTask, error) {
	if node.Kind != yaml.MappingNode || len(node.Content)%2 != 0 {
		return fileSchedulerTask{}, errors.New("task configuration must be a mapping")
	}
	allowed := map[string]bool{"enabled": true, "schedule": true, "retry_on_fail": true, "retry_delay": true, "timeout": true}
	warned := make(map[string]struct{})
	for index := 0; index < len(node.Content); index += 2 {
		key := node.Content[index].Value
		if allowed[key] {
			continue
		}
		if _, exists := warned[key]; !exists {
			log.Printf("WARN: config: unknown scheduler.%s.%s; ignoring", id, key)
			warned[key] = struct{}{}
		}
	}
	var task fileSchedulerTask
	if err := node.Decode(&task); err != nil {
		return fileSchedulerTask{}, err
	}
	return task, nil
}

func (s fileScheduler) MarshalYAML() (any, error) {
	values := make(map[string]any, len(s.Tasks)+2)
	if s.Timezone != "" {
		values["timezone"] = s.Timezone
	}
	if s.CatchUpWindow != "" {
		values["catch_up_window"] = s.CatchUpWindow
	}
	for id, task := range s.Tasks {
		values[id] = task
	}
	return values, nil
}

func mergeSchedulerConfig(legacy, canonical fileScheduler) fileScheduler {
	merged := legacy
	if canonical.Timezone != "" {
		merged.Timezone = canonical.Timezone
	}
	if canonical.CatchUpWindow != "" {
		merged.CatchUpWindow = canonical.CatchUpWindow
	}
	if merged.Tasks == nil {
		merged.Tasks = make(map[string]fileSchedulerTask)
	}
	for id, current := range canonical.Tasks {
		previous := merged.Tasks[id]
		if current.Schedule == "" {
			current.Schedule = previous.Schedule
		}
		if current.Enabled == nil {
			current.Enabled = previous.Enabled
		}
		if current.RetryOnFail == nil {
			current.RetryOnFail = previous.RetryOnFail
		}
		if current.RetryDelay == "" {
			current.RetryDelay = previous.RetryDelay
		}
		if current.Timeout == "" {
			current.Timeout = previous.Timeout
		}
		merged.Tasks[id] = current
	}
	return merged
}

type fileSchedulerTask struct {
	Schedule    string `yaml:"schedule"`
	Enabled     *bool  `yaml:"enabled"`
	RetryOnFail *bool  `yaml:"retry_on_fail"`
	RetryDelay  string `yaml:"retry_delay"`
	Timeout     string `yaml:"timeout"`
}

type fileUsers struct {
	Registration fileUserRegistration `yaml:"registration"`
	Auth         fileUserAuth         `yaml:"auth"`
	Roles        fileUserRoles        `yaml:"roles"`
}

type fileUserRoles struct {
	Available   []string            `yaml:"available"`
	Default     string              `yaml:"default"`
	Permissions map[string][]string `yaml:"permissions"`
}

func (r *fileUserRoles) UnmarshalYAML(node *yaml.Node) error {
	type plain fileUserRoles
	var decoded plain
	if err := node.Decode(&decoded); err != nil {
		return err
	}
	*r = fileUserRoles(decoded)
	if node.Kind != yaml.MappingNode {
		return nil
	}
	if r.Permissions == nil {
		r.Permissions = make(map[string][]string)
	}
	for index := 0; index+1 < len(node.Content); index += 2 {
		key := node.Content[index].Value
		if !strings.HasPrefix(key, "permissions_") || key == "permissions_" {
			continue
		}
		var permissions []string
		if err := node.Content[index+1].Decode(&permissions); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		r.Permissions[strings.TrimPrefix(key, "permissions_")] = permissions
	}
	return nil
}

type fileUserAuth struct {
	PartialSessionTTL string `yaml:"partial_session_ttl"`
}

type fileUserRegistration struct {
	Mode                     string `yaml:"mode"`
	RequireEmailVerification *bool  `yaml:"require_email_verification"`
	InviteExpiration         string `yaml:"invite_expiration"`
}

type filePages struct {
	Help    fileHelpPages   `yaml:"help,omitempty"`
	Contact fileContactPage `yaml:"contact,omitempty"`
}

type fileHelpPages struct {
	MCP     string           `yaml:"mcp,omitempty"`
	Content fileContentEntry `yaml:"content,omitempty"`
}

type fileContactPage struct {
	Enabled          *bool                `yaml:"enabled"`
	Captcha          string               `yaml:"captcha"`
	CaptchaSiteKey   string               `yaml:"captcha_site_key"`
	CaptchaSecretKey string               `yaml:"-"`
	Antispam         *fileContactAntispam `yaml:"antispam"`
}

type fileContact struct {
	Admin    fileContactRole `yaml:"admin"`
	Security fileContactRole `yaml:"security"`
	Abuse    fileContactRole `yaml:"abuse"`
	General  fileContactRole `yaml:"general"`
	DPO      fileDPOContact  `yaml:"dpo"`
}

type fileContactRole struct {
	Email            *string `yaml:"email"`
	WebhooksTelegram string  `yaml:"webhooks_telegram"`
	WebhooksDiscord  string  `yaml:"webhooks_discord"`
	WebhooksSlack    string  `yaml:"webhooks_slack"`
	WebhooksGeneric  string  `yaml:"webhooks_generic"`
}

type fileDPOContact struct {
	Name  string `yaml:"name"`
	Email string `yaml:"email"`
}

type fileContactAntispam struct {
	Honeypot             *bool    `yaml:"honeypot"`
	MinFillSeconds       *int     `yaml:"min_fill_seconds"`
	MaxAgeSeconds        *int     `yaml:"max_age_seconds"`
	PerIP                *int     `yaml:"per_ip"`
	PerEmail             *int     `yaml:"per_email"`
	Global               *int     `yaml:"global"`
	Window               string   `yaml:"window"`
	MaxLinks             *int     `yaml:"max_links"`
	RejectMarkup         *bool    `yaml:"reject_markup"`
	BlockedWords         []string `yaml:"blocked_words"`
	BlockedEmailDomains  []string `yaml:"blocked_email_domains"`
	Strikes              *int     `yaml:"strikes"`
	BanHours             *int     `yaml:"ban_hours"`
	ReviewMinSeconds     *int     `yaml:"review_min_seconds"`
	ReviewMaxSeconds     *int     `yaml:"review_max_seconds"`
	DuplicateWindowHours *int     `yaml:"duplicate_window_hours"`
}

type fileContentEntry struct {
	Format string `yaml:"format"`
	Body   any    `yaml:"body"`
}

// fileWeb is the `web:` block of server.yml.
type fileWeb struct {
	// CORS is a single origin, a comma-separated list, or "*"
	CORS          string               `yaml:"cors"`
	Security      fileWebSecurity      `yaml:"security"`
	Robots        fileWebRobots        `yaml:"robots"`
	Reports       fileWebReports       `yaml:"reports"`
	CSP           fileWebCSP           `yaml:"csp"`
	HSTS          fileWebHSTS          `yaml:"hsts"`
	Headers       fileWebHeaders       `yaml:"headers"`
	UI            fileWebUI            `yaml:"ui"`
	Announcements fileWebAnnouncements `yaml:"announcements"`
}

type fileWebAnnouncements struct {
	Enabled  bool               `yaml:"enabled"`
	Messages []fileAnnouncement `yaml:"messages"`
}

type fileAnnouncement struct {
	ID          string `yaml:"id"`
	Type        string `yaml:"type"`
	Title       string `yaml:"title"`
	Message     string `yaml:"message"`
	Start       string `yaml:"start"`
	End         string `yaml:"end"`
	Dismissible bool   `yaml:"dismissible"`
}

type fileWebHeaders struct {
	HonorSecGPC *bool `yaml:"honor_sec_gpc"`
	HonorDNT    bool  `yaml:"honor_dnt"`
}

type fileWebUI struct {
	Theme  string `yaml:"theme"`
	Accent string `yaml:"accent"`
}

type fileSEO struct {
	Keywords       []string          `yaml:"keywords"`
	Author         string            `yaml:"author"`
	OGImage        string            `yaml:"og_image"`
	TwitterHandle  string            `yaml:"twitter_handle"`
	TitleSeparator string            `yaml:"title_separator"`
	MetaTags       map[string]string `yaml:"meta_tags"`
	Canonical      string            `yaml:"canonical"`
	NoIndex        *bool             `yaml:"noindex"`
	Verification   fileVerification  `yaml:"verification"`
	Sitemap        fileSEOSitemap    `yaml:"sitemap"`
	Feed           fileSEOFeed       `yaml:"feed"`
	OpenGraph      fileOpenGraph     `yaml:"opengraph"`
	Twitter        fileTwitterCard   `yaml:"twitter"`
}

type fileSEOSitemap struct {
	MaxURLs       int  `yaml:"max_urls"`
	IncludeImages bool `yaml:"include_images"`
}

type fileSEOFeed struct {
	MaxItems int    `yaml:"max_items"`
	Title    string `yaml:"title"`
}

type fileVerification struct {
	Google    string                `yaml:"google"`
	Bing      string                `yaml:"bing"`
	Yandex    string                `yaml:"yandex"`
	Baidu     string                `yaml:"baidu"`
	Pinterest string                `yaml:"pinterest"`
	Facebook  string                `yaml:"facebook"`
	Custom    []fileVerificationTag `yaml:"custom"`
}

type fileVerificationTag struct {
	Name     string `yaml:"name"`
	Property string `yaml:"property"`
	Content  string `yaml:"content"`
}

type fileOpenGraph struct {
	Enabled  *bool  `yaml:"enabled"`
	Type     string `yaml:"type"`
	SiteName string `yaml:"site_name"`
}

type fileTwitterCard struct {
	Enabled *bool  `yaml:"enabled"`
	Card    string `yaml:"card"`
	Creator string `yaml:"creator"`
}

var seoMetaNamePattern = regexp.MustCompile(`^[a-z0-9:_.-]+$`)
var webUIAccentPattern = regexp.MustCompile(`^#[0-9A-Fa-f]{6}$`)
var (
	verificationGooglePattern   = regexp.MustCompile(`^[a-zA-Z0-9_-]+$`)
	verificationUpperHexPattern = regexp.MustCompile(`^[A-F0-9]+$`)
	verificationLowerHexPattern = regexp.MustCompile(`^[a-f0-9]+$`)
	verificationAlphaNumPattern = regexp.MustCompile(`^[a-zA-Z0-9]+$`)
	verificationFacebookPattern = regexp.MustCompile(`^[a-z0-9]+$`)
	verificationCustomName      = regexp.MustCompile(`^[A-Za-z0-9_:-]+$`)
)
var seoTokenPattern = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,31}$`)
var announcementIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$`)
var privacyPolicyVersionPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{1,32}$`)

type fileWebReports struct {
	RateLimitPerMinute  int `yaml:"rate_limit_per_minute"`
	RateLimitPerIPBurst int `yaml:"rate_limit_per_ip_burst"`
}

type fileWebCSP struct {
	Enabled           *bool    `yaml:"enabled"`
	ReportsSampleRate *float64 `yaml:"reports_sample_rate"`
}

type fileWebHSTS struct {
	Enabled           *bool `yaml:"enabled"`
	MaxAgeSeconds     *int  `yaml:"max_age_seconds"`
	IncludeSubdomains *bool `yaml:"include_subdomains"`
	Preload           *bool `yaml:"preload"`
}

type filePrivacy struct {
	HashReportIPs yaml.Node `yaml:"hash_report_ips"`
	Consent       yaml.Node `yaml:"consent"`
	Data          yaml.Node `yaml:"data"`
	Retention     yaml.Node `yaml:"retention"`
	Cookies       yaml.Node `yaml:"cookies"`
	ThirdParty    yaml.Node `yaml:"third_party"`
}

type fileWebRobots struct {
	Allow []string `yaml:"allow"`
	Deny  []string `yaml:"deny"`
}

// fileWebSecurity is the `web.security:` block of server.yml, which supplies
// the RFC 9116 security.txt fields.
type fileWebSecurity struct {
	// ReportURL is the primary contact: private vulnerability reporting
	ReportURL string `yaml:"report_url"`
	// Contact is the secondary CC address; the mailto: prefix is added here
	Contact string `yaml:"contact"`
	// Expires is an RFC 3339 timestamp, auto-renewed a year out when stale
	Expires    string   `yaml:"expires"`
	Keyservers []string `yaml:"keyservers"`
	Policy     *string  `yaml:"policy"`
}

// fileHealthz is the `server.healthz:` block of server.yml.
type fileHealthz struct {
	Root fileHealthzRoot `yaml:"root"`
}

// fileHealthzRoot is the `server.healthz.root:` block of server.yml.
type fileHealthzRoot struct {
	Enabled bool `yaml:"enabled"`
}

// fileBranding is the `server.branding:` block of server.yml.
type fileBranding struct {
	Title       string                      `yaml:"title"`
	Tagline     any                         `yaml:"tagline"`
	Description any                         `yaml:"description"`
	Favicon     string                      `yaml:"favicon"`
	Logo        string                      `yaml:"logo"`
	Content     map[string]fileContentEntry `yaml:"content"`
	SEO         *fileSEO                    `yaml:"seo"`
}

func localizedBrandingText(value any, key string) (string, map[string]string) {
	if text, ok := value.(string); ok {
		return text, nil
	}
	translations, ok := value.(map[string]any)
	if !ok {
		if value != nil {
			log.Printf("WARN: config: invalid %s; using the built-in default", key)
		}
		return "", nil
	}
	available := make(map[string]struct{})
	for _, locale := range i18n.SupportedLocales() {
		available[locale.Language] = struct{}{}
	}
	result := make(map[string]string, len(translations))
	for language, translated := range translations {
		language = strings.ToLower(strings.ReplaceAll(strings.TrimSpace(language), "_", "-"))
		if _, valid := available[language]; !valid {
			log.Printf("WARN: config: ignoring unknown language in %s", key)
			continue
		}
		text, valid := translated.(string)
		if !valid || len(text) > 4096 {
			log.Printf("WARN: config: ignoring invalid translation in %s", key)
			continue
		}
		result[language] = text
	}
	if text := result["en"]; text != "" {
		return text, result
	}
	languages := make([]string, 0, len(result))
	for language := range result {
		languages = append(languages, language)
	}
	sort.Strings(languages)
	if len(languages) > 0 {
		return result[languages[0]], result
	}
	return "", nil
}

func validatedPageContent(entries map[string]fileContentEntry) map[string]PageContent {
	if len(entries) == 0 {
		return nil
	}
	result := make(map[string]PageContent, len(entries))
	for name, entry := range entries {
		if name != "header" && name != "about" && name != "privacy" && name != "footer" && name != "terms" {
			log.Printf("config: ignoring unknown server.branding.content.%s", name)
			continue
		}
		format := entry.Format
		if format == "" {
			format = "md"
		}
		if (name == "header" || name == "footer") && format != "html" || (name != "header" && name != "footer" && format != "md" && format != "html" && format != "txt") {
			log.Printf("config: ignoring invalid server.branding.content.%s.format", name)
			continue
		}
		data, err := yaml.Marshal(entry.Body)
		if err != nil || len(data) > 256<<10 || !validPageContentBody(entry.Body) {
			log.Printf("config: ignoring invalid server.branding.content.%s.body", name)
			continue
		}
		result[name] = PageContent{Format: format, Body: entry.Body}
	}
	return result
}

func validPageContentBody(body any) bool {
	switch value := body.(type) {
	case string:
		return len(value) <= 256<<10
	case map[string]any:
		size := 0
		for language, translation := range value {
			text, ok := translation.(string)
			if language == "" || !ok {
				return false
			}
			size += len(text)
		}
		return size <= 256<<10
	default:
		return false
	}
}

func buildContactPageConfig(input fileContactPage) ContactPageConfig {
	enabled := true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	captcha := input.Captcha
	if captcha != "simple" && captcha != "recaptcha" && captcha != "hcaptcha" {
		if captcha != "" {
			log.Printf("warning: server.pages.contact.captcha is invalid; using simple CAPTCHA")
		}
		captcha = "simple"
	}
	if captcha == "recaptcha" || captcha == "hcaptcha" {
		if strings.TrimSpace(input.CaptchaSiteKey) == "" {
			log.Printf("warning: server.pages.contact.captcha_site_key is missing; using simple CAPTCHA")
			captcha = "simple"
		} else if strings.TrimSpace(input.CaptchaSecretKey) == "" {
			log.Printf("warning: server.pages.contact.captcha_secret_key is missing; using simple CAPTCHA")
			captcha = "simple"
		}
	}
	return ContactPageConfig{
		Enabled: enabled, Captcha: captcha, CaptchaSiteKey: input.CaptchaSiteKey,
		CaptchaSecretKey: input.CaptchaSecretKey, Antispam: buildContactAntispamConfig(input.Antispam),
	}
}

func buildContactAntispamConfig(input *fileContactAntispam) ContactAntispamConfig {
	if input == nil {
		input = &fileContactAntispam{}
	}
	getBool := func(value *bool, fallback bool) bool {
		if value == nil {
			return fallback
		}
		return *value
	}
	getInt := func(value *int, fallback int) int {
		if value == nil || *value < 0 {
			return fallback
		}
		return *value
	}
	window := time.Hour
	if strings.TrimSpace(input.Window) != "" {
		if parsed, err := time.ParseDuration(input.Window); err == nil && parsed > 0 {
			window = parsed
		} else {
			log.Printf("warning: server.pages.contact.antispam.window is invalid; using 1h")
		}
	}
	return ContactAntispamConfig{
		Honeypot:             getBool(input.Honeypot, true),
		MinFillSeconds:       getInt(input.MinFillSeconds, 3),
		MaxAgeSeconds:        getInt(input.MaxAgeSeconds, 43200),
		PerIP:                getInt(input.PerIP, 5),
		PerEmail:             getInt(input.PerEmail, 3),
		Global:               getInt(input.Global, 60),
		Window:               window,
		MaxLinks:             getInt(input.MaxLinks, 10),
		RejectMarkup:         getBool(input.RejectMarkup, true),
		BlockedWords:         normalizedContactRules(input.BlockedWords),
		BlockedEmailDomains:  normalizedContactRules(input.BlockedEmailDomains),
		Strikes:              getInt(input.Strikes, 3),
		BanHours:             getInt(input.BanHours, 24),
		ReviewMinSeconds:     getInt(input.ReviewMinSeconds, 2),
		ReviewMaxSeconds:     getInt(input.ReviewMaxSeconds, 900),
		DuplicateWindowHours: getInt(input.DuplicateWindowHours, 24),
	}
}

func normalizedContactRules(values []string) []string {
	seen := make(map[string]struct{}, len(values))
	result := make([]string, 0, len(values))
	for _, value := range values {
		normalized := strings.ToLower(strings.TrimSpace(value))
		if normalized == "" {
			continue
		}
		if _, exists := seen[normalized]; exists {
			continue
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	return result
}

func buildContactConfig(input fileContact, fqdn string) ContactConfig {
	role := func(value fileContactRole) ContactRoleConfig {
		result := ContactRoleConfig{Webhooks: make(map[string]string, 4)}
		if value.Email != nil {
			result.Email = strings.TrimSpace(*value.Email)
		}
		for name, endpoint := range map[string]string{
			"telegram": value.WebhooksTelegram,
			"discord":  value.WebhooksDiscord,
			"slack":    value.WebhooksSlack,
			"generic":  value.WebhooksGeneric,
		} {
			endpoint = strings.TrimSpace(endpoint)
			if endpoint != "" {
				result.Webhooks[name] = endpoint
			}
		}
		return result
	}
	security := role(input.Security)
	if input.Security.Email == nil && strings.TrimSpace(fqdn) != "" {
		security.Email = "security@" + strings.TrimSpace(fqdn)
	}
	return ContactConfig{
		Admin: role(input.Admin), Security: security, Abuse: role(input.Abuse), General: role(input.General),
		DPO: DPOContactConfig{Name: strings.TrimSpace(input.DPO.Name), Email: strings.TrimSpace(input.DPO.Email)},
	}
}

// fileSSL is the `server.ssl:` block of server.yml.
type fileSSL struct {
	Enabled bool `yaml:"enabled"`
	// Cert and Key are optional manual overrides for cert auto-detection
	Cert        string          `yaml:"cert"`
	Key         string          `yaml:"key"`
	MinVersion  string          `yaml:"min_version"`
	LetsEncrypt fileLetsEncrypt `yaml:"letsencrypt"`
}

type fileLetsEncrypt struct {
	Enabled        bool              `yaml:"enabled"`
	Challenge      string            `yaml:"challenge"`
	Email          string            `yaml:"email"`
	DNSProvider    string            `yaml:"dns_provider"`
	DNSCredentials map[string]string `yaml:"dns_credentials,omitempty"`
}

// fileSecurity is the `server.security:` block of server.yml.
type fileSecurity struct {
	EncryptionKey string `yaml:"encryption_key,omitempty"`
	// EncryptionKeyVersion starts at 1 and increments on every rotation
	EncryptionKeyVersion int `yaml:"encryption_key_version,omitempty"`
	// WebhookSecret is the shared secret inbound webhooks are verified against
	WebhookSecret  string               `yaml:"webhook_secret"`
	AccountLockout fileAccountLockout   `yaml:"account_lockout"`
	Password       filePasswordPolicy   `yaml:"password"`
	MFA            fileMFA              `yaml:"mfa"`
	IPBlock        fileIPBlock          `yaml:"ip_block"`
	Allowlist      []fileAllowlistEntry `yaml:"allowlist"`
	Blocklists     fileBlocklists       `yaml:"blocklists"`
}

type fileMFA struct {
	Enabled *bool    `yaml:"enabled"`
	Methods []string `yaml:"methods"`
}

type filePasswordPolicy struct {
	MinLength        *int  `yaml:"min_length"`
	RequireUppercase *bool `yaml:"require_uppercase"`
	RequireLowercase *bool `yaml:"require_lowercase"`
	RequireNumber    *bool `yaml:"require_number"`
	RequireSpecial   *bool `yaml:"require_special"`
	MaxAgeDays       *int  `yaml:"max_age_days"`
	HistoryCount     *int  `yaml:"history_count"`
}

type fileIPBlock struct {
	Enabled       *bool  `yaml:"enabled"`
	Escalation    *bool  `yaml:"escalation"`
	FirstDuration string `yaml:"first_duration"`
	MaxDuration   string `yaml:"max_duration"`
}

type fileRateLimit struct {
	Read         fileRateLimitClass        `yaml:"read"`
	Write        fileRateLimitClass        `yaml:"write"`
	Health       fileRateLimitClass        `yaml:"health"`
	Strict       fileRateLimitClass        `yaml:"strict"`
	AuthFailures fileAuthFailuresRateLimit `yaml:"auth_failures"`
	FileUpload   fileRateLimitClass        `yaml:"file_upload"`
	GlobalBurst  *int                      `yaml:"global_burst"`
}

type fileAuthFailuresRateLimit struct {
	Requests       *int `yaml:"requests"`
	Window         *int `yaml:"window"`
	PrefixRequests *int `yaml:"prefix_requests"`
	GlobalRequests *int `yaml:"global_requests"`
}

type fileRateLimitClass struct {
	Requests *int `yaml:"requests"`
	Window   *int `yaml:"window"`
}

type fileBlocklists struct {
	Enabled       *bool                 `yaml:"enabled"`
	AutoUpdate    *bool                 `yaml:"auto_update"`
	Action        string                `yaml:"action"`
	RejectMessage string                `yaml:"reject_message"`
	LogBlocked    *bool                 `yaml:"log_blocked"`
	ExtraSources  []fileBlocklistSource `yaml:"extra_sources"`
}

type fileBlocklistSource struct {
	ID      string `yaml:"id"`
	Type    string `yaml:"type"`
	URL     string `yaml:"url"`
	Format  string `yaml:"format"`
	Enabled *bool  `yaml:"enabled"`
}

type fileAllowlistEntry struct {
	CIDR        string `yaml:"cidr"`
	Description string `yaml:"description"`
}

type fileAccountLockout struct {
	SoftAttempts      *int   `yaml:"soft_lock_attempts"`
	SoftWindow        string `yaml:"soft_lock_window"`
	SoftDuration      string `yaml:"soft_lock_duration"`
	HardAttempts      *int   `yaml:"hard_lock_attempts"`
	HardWindow        string `yaml:"hard_lock_window"`
	HardDuration      string `yaml:"hard_lock_duration"`
	PermanentAttempts *int   `yaml:"permanent_lock_attempts"`
	PermanentWindow   string `yaml:"permanent_lock_window"`
}

// fileFooter is the `server.footer:` block of server.yml.
type fileFooter struct {
	CustomHTML      string `yaml:"custom_html"`
	CookieConsent   bool   `yaml:"cookie_consent"`
	CookieMessage   string `yaml:"cookie_message"`
	CookiePolicyURL string `yaml:"cookie_policy_url"`
}

type fileTracking struct {
	Type string `yaml:"type"`
	ID   string `yaml:"id"`
	URL  string `yaml:"url"`
}

// fileDatabase stores the top-level `db:` settings and the legacy
// `server.database:` settings still read during migration.
type fileDatabase struct {
	Driver      string                `yaml:"driver"`
	URL         string                `yaml:"url"`
	Token       string                `yaml:"token,omitempty"`
	Host        string                `yaml:"host"`
	Port        string                `yaml:"port"`
	Name        string                `yaml:"name"`
	Username    string                `yaml:"username"`
	Password    string                `yaml:"password,omitempty"`
	SSLMode     string                `yaml:"sslmode"`
	SSLCa       string                `yaml:"ssl_ca,omitempty"`
	SSLCert     string                `yaml:"ssl_cert"`
	SSLKey      string                `yaml:"ssl_key"`
	Cache       fileDatabaseMirror    `yaml:"cache"`
	Sync        fileDatabaseSync      `yaml:"sync"`
	Pool        fileDatabasePool      `yaml:"pool"`
	Replicas    []fileDatabaseReplica `yaml:"replicas"`
	MaxConns    int                   `yaml:"max_conns"`
	MaxIdle     int                   `yaml:"max_idle"`
	ReplicaURLs []string              `yaml:"replica_urls"`
}

type fileDatabaseMirror struct {
	Path         string `yaml:"path"`
	SyncInterval string `yaml:"sync_interval"`
	MaxAge       string `yaml:"max_age"`
}

type fileDatabaseSync struct {
	Enabled  *bool  `yaml:"enabled"`
	Interval string `yaml:"interval"`
}

type fileDatabasePool struct {
	MaxOpen     int    `yaml:"max_open"`
	MaxIdle     int    `yaml:"max_idle"`
	MaxLifetime string `yaml:"max_lifetime"`
	MaxIdleTime string `yaml:"max_idle_time"`
}

type fileDatabaseReplica struct {
	Name   string `yaml:"name"`
	Driver string `yaml:"driver"`
	URL    string `yaml:"url"`
}

type fileCache struct {
	Dir           string   `yaml:"dir"`
	Type          string   `yaml:"type"`
	URL           string   `yaml:"url"`
	Host          string   `yaml:"host"`
	Port          int      `yaml:"port"`
	Username      string   `yaml:"username"`
	Password      string   `yaml:"password,omitempty"`
	DB            int      `yaml:"db"`
	TLS           *bool    `yaml:"tls"`
	TLSSkipVerify *bool    `yaml:"tls_skip_verify"`
	TLSCA         string   `yaml:"tls_ca"`
	TLSCert       string   `yaml:"tls_cert"`
	TLSKey        string   `yaml:"tls_key"`
	PoolSize      int      `yaml:"pool_size"`
	MinIdle       int      `yaml:"min_idle"`
	Timeout       string   `yaml:"timeout"`
	Prefix        string   `yaml:"prefix"`
	TTL           string   `yaml:"ttl"`
	Cluster       bool     `yaml:"cluster"`
	ClusterNodes  []string `yaml:"cluster_nodes"`
}

// Default network and timeout values applied when nothing overrides them.
const (
	// defaultListenAddress binds every IPv4 and IPv6 interface
	defaultListenAddress = "[::]"
	defaultMode          = "production"
	defaultAdminPath     = "administration"
	defaultAPIVersion    = "v1"
	defaultTLSMinVersion = "TLS1.2"
	defaultCORS          = "*"
	defaultDatabase      = "sqlite"
	defaultReadTimeout   = 30 * time.Second
	defaultWriteTimeout  = 30 * time.Second
	defaultIdleTimeout   = 120 * time.Second
	defaultMaxConns      = 25
	defaultMaxIdleConns  = 5
	defaultCookieMessage = "This site uses cookies for functionality and analytics."
	defaultCookiePolicy  = "/server/privacy"
	randomPortBase       = 64000
	randomPortRange      = 1000
	encryptionKeyBytes   = 32
)

const DefaultMCPHelp = `TachyonCI tools cover the authenticated caller's projects, builds, security reports, notifications, and audit events. Administrator tokens also see server administration tools. Every tool uses the matching REST operation's authorization and ownership checks.

Examples:
- "List my projects" uses projects_list.
- "Show my account profile" uses user_profile_get; user_profile_update changes only the caller's email or password.
- "Show project 42 and its recent builds" uses project_get and project_builds_list with project_id 42.
- "Start a build for project 42" uses project_build_trigger with project_id 42 and the build inputs accepted by that project.
- "List my notifications" uses notifications_list.

Numeric resource IDs are required where shown in a tool's input schema. Build tools can start, cancel, or restart work; review the target project and build before invoking them. Tool calls return the REST response body as text. TachyonCI exposes no MCP resources or prompts.`

const MaxMCPHelpBytes = 64 * 1024

var configWriteMu sync.Mutex
var configSnapshotMu sync.Mutex
var warnLibSQLCAOnce sync.Once
var warnRateLimitMigrationOnce sync.Once
var warnRateLimitConflictOnce sync.Once
var rateLimitConfigDegraded atomic.Bool
var tlsConfigDegraded atomic.Bool
var warnTLSMigrationOnce sync.Once
var configFileSnapshots = make(map[string][]byte)

// Load parses process arguments and applies their environment overrides.
// File-backed settings are read later by the application after runtime setup.
func Load(args []string) (ServerConfig, error) {
	arguments, err := ParseArgs(args, buildVersion)
	if err != nil {
		return ServerConfig{}, err
	}
	if err := arguments.ApplyEnvironment(); err != nil {
		return ServerConfig{}, err
	}
	return ServerConfig{Arguments: arguments}, nil
}

// LoadRuntime reads file-backed configuration after paths and runtime identity are prepared.
func LoadRuntime() (*Config, error) {
	rateLimitConfigDegraded.Store(false)
	tlsConfigDegraded.Store(false)
	warnTLSMigrationOnce = sync.Once{}
	// Ensure required directories exist before any key material is written
	if err := ensureDirectories(); err != nil {
		return nil, fmt.Errorf("failed to create directories: %w", err)
	}

	stored, err := loadFileConfig()
	if err != nil {
		return nil, err
	}
	if stored.SecretsUnreadable {
		log.Printf("ERROR: secrets.yml:%d: file is unreadable; credentials are unavailable until it is repaired", stored.SecretsErrorLine)
		return loadRuntimeWithoutSecrets(stored)
	}
	removedGeoIPEnabled, err := removeDeprecatedGeoIPEnabled()
	if err != nil {
		return nil, err
	}

	// Init-only variables seed server.yml on first run and are ignored after
	// the corresponding value has been persisted
	changed, err := applyInitOnlyEnv(&stored)
	if err != nil {
		return nil, err
	}
	changed = changed || removedGeoIPEnabled

	if stored.Server.Security.EncryptionKey == "" {
		key, err := generateEncryptionKey()
		if err != nil {
			return nil, err
		}
		stored.Server.Security.EncryptionKey = key
		stored.Server.Security.EncryptionKeyVersion = 1
	}

	if err := validateEncryptionKey(stored.Server.Security.EncryptionKey); err != nil {
		return nil, fmt.Errorf("%s: server.security.encryption_key: %w", paths.ConfigFile(), err)
	}
	if stored.Server.Security.EncryptionKeyVersion < 1 {
		stored.Server.Security.EncryptionKeyVersion = 1
	}
	if err := saveEncryptionKey(stored.Server.Security.EncryptionKey, stored.Server.Security.EncryptionKeyVersion); err != nil {
		return nil, err
	}
	migratedWebhookSecrets, err := MigrateLegacyInboundWebhookSecret(stored.Server.Security.WebhookSecret, stored.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	if stored.Server.Security.WebhookSecret != "" {
		changed = true
	}
	stored.Server.Security.WebhookSecret = ""
	secretsMigrated, err := MigrateDatabaseCacheSecrets(&stored, stored.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	changed = changed || secretsMigrated
	if normalizeLibSQLDatabaseURL(&stored.Database) {
		changed = true
		secretsMigrated, err = MigrateDatabaseCacheSecrets(&stored, stored.Server.Security.EncryptionKey)
		if err != nil {
			return nil, err
		}
		changed = changed || secretsMigrated
	}
	stored.Server.Database = stored.Database
	tlsCredentials, tlsCredentialsFound, tlsCredentialsMigrated, tlsCredentialsErr := LoadTLSLetsEncryptCredentials(stored.Server.SSL.LetsEncrypt.DNSCredentials, stored.Server.Security.EncryptionKey)
	tlsCredentialsUnreadable := tlsCredentialsErr != nil
	if tlsCredentialsUnreadable {
		log.Printf("ERROR: ssl.letsencrypt.dns_credentials could not be migrated or decrypted; credential data was preserved")
		tlsCredentials = nil
		tlsCredentialsFound = false
	}
	if tlsCredentialsMigrated {
		changed = true
	}
	stored.Server.SSL.LetsEncrypt.DNSCredentials = tlsCredentials
	if !tlsCredentialsUnreadable && stored.Server.SSL.LetsEncrypt.Enabled && strings.EqualFold(strings.TrimSpace(stored.Server.SSL.LetsEncrypt.Challenge), ssl.ChallengeDNS01) {
		if err := ssl.ValidateDNSProvider(stored.Server.SSL.LetsEncrypt.DNSProvider, tlsCredentials); err != nil {
			return nil, fmt.Errorf("validate server.ssl.letsencrypt DNS provider: %w", err)
		}
	}
	firstStartOperatorToken := ""
	var startupHealthReasons []string
	if rateLimitConfigDegraded.Load() || tlsConfigDegraded.Load() {
		startupHealthReasons = append(startupHealthReasons, "config_conflict")
	}
	if tlsCredentialsUnreadable {
		startupHealthReasons = append(startupHealthReasons, "secrets_unreadable")
	}
	var operatorTokenHash [32]byte
	if stored.Server.Token == "" {
		stored.Server.Token, err = generateOperatorToken()
		if err != nil {
			return nil, fmt.Errorf("generate operator token: %w", err)
		}
		firstStartOperatorToken = stored.Server.Token
	}
	if !validOperatorToken(stored.Server.Token) {
		log.Printf("ERROR: server.token is invalid; operator authentication is disabled until it is repaired")
		startupHealthReasons = append(startupHealthReasons, "server_token_invalid")
		if err := saveInvalidOperatorToken(stored.Server.Token); err != nil {
			return nil, err
		}
	} else {
		if err := saveOperatorToken(stored.Server.Token); err != nil {
			return nil, err
		}
		operatorTokenHash = sha256.Sum256([]byte(stored.Server.Token))
	}
	stored.Server.Token = ""
	backupPassword, secretFound, err := LoadBackupEncryptionPassword(stored.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	emailPassword, emailSecretFound, err := LoadSMTPPassword(stored.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	buildProxyToken, buildProxySecretFound, err := LoadBuildEgressProxyToken(stored.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	legacyBuildProxyToken := stored.Server.Builds.EgressProxyToken
	if buildProxySecretFound {
		stored.Server.Builds.EgressProxyToken = buildProxyToken
		if legacyBuildProxyToken != "" {
			changed = true
		}
	} else if legacyBuildProxyToken != "" {
		if strings.HasPrefix(legacyBuildProxyToken, "enc:v1:") {
			buildProxyToken, err = decryptSecretAt(legacyBuildProxyToken, stored.Server.Security.EncryptionKey, buildEgressProxyTokenSecretPath)
			if err != nil {
				return nil, fmt.Errorf("decrypt legacy %s: %w", buildEgressProxyTokenSecretPath, err)
			}
		} else {
			buildProxyToken = legacyBuildProxyToken
		}
		if err := SaveBuildEgressProxyToken(buildProxyToken, stored.Server.Security.EncryptionKey); err != nil {
			return nil, err
		}
		stored.Server.Builds.EgressProxyToken = buildProxyToken
		changed = true
	}
	contactCaptchaSecret, _, err := LoadContactCaptchaSecret(stored.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	stored.Server.Pages.Contact.CaptchaSecretKey = contactCaptchaSecret
	inlineProviderSecrets := map[string]bool{
		"oidc": hasIdentityProviderSecret(stored.Server.Auth.OIDC.Providers, "client_secret"),
		"ldap": hasIdentityProviderSecret(stored.Server.Auth.LDAP.Providers, "bind_password"),
		"saml": hasIdentityProviderSecret(stored.Server.Auth.SAML.Providers, "sp_private_key_pem") || hasIdentityProviderSecret(stored.Server.Auth.SAML.Providers, "sp_private_key_pem_next"),
	}
	providerSecrets, _, err := LoadIdentityProviderSecrets(stored.Server.Security.EncryptionKey)
	if err != nil {
		return nil, err
	}
	mergeIdentityProviderSecrets(&stored.Server.Auth, providerSecrets)
	for kind, migrate := range inlineProviderSecrets {
		if migrate {
			var providers []map[string]any
			switch kind {
			case "oidc":
				providers = stored.Server.Auth.OIDC.Providers
			case "ldap":
				providers = stored.Server.Auth.LDAP.Providers
			case "saml":
				providers = stored.Server.Auth.SAML.Providers
			}
			if err := SaveIdentityProviders(kind, providers, stored.Server.Security.EncryptionKey); err != nil {
				return nil, fmt.Errorf("migrate %s provider secrets: %w", kind, err)
			}
		}
	}
	legacyEmailPassword := stored.Server.Notifications.Email.SMTP.Password
	if stored.Notify.Email.SMTPPassword != "" {
		legacyEmailPassword = stored.Notify.Email.SMTPPassword
	}
	if emailSecretFound {
		stored.Notify.Email.SMTPPassword = emailPassword
		if legacyEmailPassword != "" {
			changed = true
		}
	} else if legacyEmailPassword != "" {
		if strings.HasPrefix(legacyEmailPassword, "enc:v1:") {
			emailPassword, err = decryptSecretAt(legacyEmailPassword, stored.Server.Security.EncryptionKey, smtpPasswordSecretPath)
			if err != nil {
				return nil, fmt.Errorf("decrypt legacy %s: %w", smtpPasswordSecretPath, err)
			}
		} else {
			emailPassword = legacyEmailPassword
		}
		if err := SaveSMTPPassword(emailPassword, stored.Server.Security.EncryptionKey); err != nil {
			return nil, err
		}
		stored.Notify.Email.SMTPPassword = emailPassword
		changed = true
	}
	stored.Server.Notifications.Email = mergeNotifyEmail(stored.Server.Notifications.Email, stored.Notify.Email)
	legacyBackupPassword := stored.Server.Backup.Encryption.Password
	if secretFound {
		stored.Server.Backup.Encryption.Password = backupPassword
		stored.Backup.Encryption.Password = backupPassword
		if legacyBackupPassword != "" {
			changed = true
		}
	} else if legacyBackupPassword != "" {
		if strings.HasPrefix(legacyBackupPassword, "enc:v1:") {
			backupPassword, err = decryptSecret(legacyBackupPassword, stored.Server.Security.EncryptionKey)
			if err != nil {
				return nil, fmt.Errorf("decrypt legacy server.backup.encryption.password: %w", err)
			}
		} else {
			backupPassword = legacyBackupPassword
		}
		if err := SaveBackupEncryptionPassword(backupPassword, stored.Server.Security.EncryptionKey); err != nil {
			return nil, err
		}
		stored.Server.Backup.Encryption.Password = backupPassword
		changed = true
	}

	if changed {
		persisted := stored
		persisted.SSL = persisted.Server.SSL
		persisted.Server.Backup.Encryption.Password = ""
		persisted.Backup.Encryption.Password = ""
		persisted.Server.Notifications.Email.SMTP.Password = ""
		persisted.Notify.Email.SMTPPassword = ""
		persisted.Server.Builds.EgressProxyToken = ""
		persisted.Server.SSL.LetsEncrypt.DNSCredentials = nil
		persisted.SSL.LetsEncrypt.DNSCredentials = nil
		persisted.Server.Database.Token = ""
		persisted.Server.Database.Password = ""
		persisted.Database.Token = ""
		persisted.Database.Password = ""
		persisted.Cache.Password = ""
		if databaseURLHasCredential(persisted.Server.Database.URL) {
			persisted.Server.Database.URL = ""
		}
		if databaseURLHasCredential(persisted.Database.URL) {
			persisted.Database.URL = ""
		}
		if databaseURLHasCredential(persisted.Cache.URL) {
			persisted.Cache.URL = ""
		}
		if err := saveFileConfig(persisted); err != nil {
			return nil, err
		}
	}
	serverCfg, err := buildServerConfig(stored)
	if err != nil {
		return nil, err
	}
	if secretFound {
		serverCfg.Backup.Password = backupPassword
	}
	if serverCfg.Metrics.Enabled {
		metricsTokens, err := LoadOrCreateMetricsTokens(stored.Server.Security.EncryptionKey)
		if err != nil {
			return nil, err
		}
		serverCfg.Metrics.Tokens = metricsTokens
	}
	if tlsCredentialsFound {
		serverCfg.TLSLetsEncrypt.DNSCredentials = tlsCredentials
	}
	privacy := buildPrivacyConfig(stored.Server.Privacy)
	databaseConfig := buildDatabaseConfig(stored.Server.Database)

	return &Config{
		Server:   serverCfg,
		Output:   buildOutputPreferences(stored.Output),
		Privacy:  privacy,
		Database: databaseConfig,
		Cache:    buildCacheConfig(stored.Cache),
		Cluster: ClusterConfig{
			Enabled:     IsClusterDatabaseDriver(databaseConfig.Type),
			NodeID:      stored.Cluster.NodeID,
			DisplayName: stored.Cluster.DisplayName,
			PublicURL:   stored.Cluster.PublicURL,
			PruneAfter:  ParseClusterPruneAfter(stored.Cluster.PruneAfter),
		},
		CLI:                     buildCLIConfig(stored.CLI),
		EncryptionKey:           stored.Server.Security.EncryptionKey,
		EncryptionKeyVersion:    stored.Server.Security.EncryptionKeyVersion,
		OperatorTokenHash:       operatorTokenHash,
		FirstStartOperatorToken: firstStartOperatorToken,
		StartupHealthReasons:    startupHealthReasons,
		MigratedWebhookSecrets:  migratedWebhookSecrets,
	}, nil
}

func loadRuntimeWithoutSecrets(stored fileConfig) (*Config, error) {
	if _, err := applyInitOnlyEnv(&stored); err != nil {
		return nil, err
	}
	normalizeLibSQLDatabaseURL(&stored.Server.Database)
	if databaseURLHasCredential(stored.Server.Database.URL) {
		stored.Server.Database.URL = ""
	}
	stored.Server.Token = ""
	stored.Server.Security.EncryptionKey = ""
	stored.Server.Security.EncryptionKeyVersion = 0
	stored.Server.Security.WebhookSecret = ""
	stored.Server.Database.Token = ""
	stored.Server.Database.Password = ""
	stored.Database.Token = ""
	stored.Database.Password = ""
	stored.Cache.Password = ""
	if databaseURLHasCredential(stored.Database.URL) {
		stored.Database.URL = ""
	}
	if cacheURLHasCredential(stored.Cache.URL) {
		stored.Cache.URL = ""
	}
	stored.Server.Database.ReplicaURLs = nil
	stored.Server.Backup.Encryption.Password = ""
	stored.Server.Notifications.Email.SMTP.Password = ""
	stored.Notify.Email.SMTPPassword = ""
	stored.Server.Builds.EgressProxyToken = ""
	stored.Server.Pages.Contact.CaptchaSecretKey = ""
	stored.Server.SSL.LetsEncrypt.DNSCredentials = nil
	stored.SSL.LetsEncrypt.DNSCredentials = nil
	stored.Server.Auth.OIDC.Providers = removeIdentityProviderSecrets(stored.Server.Auth.OIDC.Providers, "client_secret")
	stored.Server.Auth.LDAP.Providers = removeIdentityProviderSecrets(stored.Server.Auth.LDAP.Providers, "bind_password")
	stored.Server.Auth.SAML.Providers = removeIdentityProviderSecrets(stored.Server.Auth.SAML.Providers, "sp_private_key_pem")
	stored.Server.Auth.SAML.Providers = removeIdentityProviderSecrets(stored.Server.Auth.SAML.Providers, "sp_private_key_pem_next")
	serverCfg, err := buildServerConfig(stored)
	if err != nil {
		return nil, err
	}
	databaseConfig := buildDatabaseConfig(stored.Server.Database)
	healthReasons := []string{"secrets_unreadable"}
	if rateLimitConfigDegraded.Load() || tlsConfigDegraded.Load() {
		healthReasons = append(healthReasons, "config_conflict")
	}
	return &Config{
		Server: serverCfg, Output: buildOutputPreferences(stored.Output), Privacy: buildPrivacyConfig(stored.Server.Privacy),
		Database: databaseConfig,
		Cache:    buildCacheConfig(stored.Cache),
		Cluster: ClusterConfig{
			Enabled: IsClusterDatabaseDriver(databaseConfig.Type), NodeID: stored.Cluster.NodeID,
			DisplayName: stored.Cluster.DisplayName, PublicURL: stored.Cluster.PublicURL,
			PruneAfter: ParseClusterPruneAfter(stored.Cluster.PruneAfter),
		},
		CLI: buildCLIConfig(stored.CLI), StartupHealthReasons: healthReasons,
	}, nil
}

func buildPrivacyConfig(stored filePrivacy) PrivacyConfig {
	privacy := PrivacyConfig{
		HashReportIPs: true, ConsentPolicyVersion: "1", ConsentShowUntilAcknowledged: true,
		ConsentShowPreferences: true, ConsentPolicyURL: "/server/privacy", DataStoredOnServer: true,
		RetentionPeriod:          "Account data is retained while your account is active. Upon account deletion, all personal data is permanently deleted within 30 days. Anonymized analytics data may be retained for up to 12 months.",
		RetentionExportAvailable: true, RetentionDeletionAvailable: true,
		CookieEssential:    PrivacyCookieCategory{Enabled: true, Description: "Required for the site to function. Includes session management, security tokens (CSRF), and authentication. These cookies are strictly necessary and cannot be disabled."},
		CookiePreferences:  PrivacyCookieCategory{Enabled: true, Description: "Remember your settings such as theme (dark/light), language, and UI preferences. Without it nothing is saved and the defaults apply on each visit."},
		CookieAnalytics:    PrivacyCookieCategory{Enabled: true, Description: "Help us understand how visitors use our site to improve the experience.", DescriptionSuffixNotSold: "Analytics data is anonymized and never sold.", DescriptionSuffixSold: "Analytics data may be shared with third parties."},
		ThirdPartyServices: []PrivacyThirdPartyService{},
		DataSharing: []PrivacyDataSharing{
			{Condition: "analytics", When: "Tracking configured (server.tracking.type set) AND user consents", Data: "Anonymized: page views, browser type, country"},
			{Condition: "email", When: "SMTP configured for sending emails", Data: "Email address, message content"},
			{Condition: "user_initiated", When: "User explicitly shares content (social buttons, exports)", Data: "Whatever user chooses to share"},
		},
	}
	consent := stored.Consent
	policy := privacyField(consent, "server.privacy.consent.policy")
	buttons := privacyField(consent, "server.privacy.consent.buttons")
	data := stored.Data
	retention := stored.Retention
	cookies := stored.Cookies
	privacy.HashReportIPs = privacyBool(stored.HashReportIPs, "server.privacy.hash_report_ips", privacy.HashReportIPs)
	privacy.ConsentShowUntilAcknowledged = privacyBool(privacyField(consent, "server.privacy.consent.show_until_acknowledged"), "server.privacy.consent.show_until_acknowledged", privacy.ConsentShowUntilAcknowledged)
	privacy.ConsentShowPreferences = privacyBool(privacyField(consent, "server.privacy.consent.show_preferences"), "server.privacy.consent.show_preferences", privacy.ConsentShowPreferences)
	privacy.DataSold = privacyBool(privacyField(data, "server.privacy.data.sold"), "server.privacy.data.sold", privacy.DataSold)
	privacy.DataStoredOnServer = privacyBool(privacyField(data, "server.privacy.data.stored_on_server"), "server.privacy.data.stored_on_server", privacy.DataStoredOnServer)
	privacy.ConsentMessage = privacyTextNode(privacyField(consent, "server.privacy.consent.message"), "server.privacy.consent.message", 2000, "")
	privacy.ConsentMessageIfSold = privacyTextNode(privacyField(consent, "server.privacy.consent.message_if_sold"), "server.privacy.consent.message_if_sold", 2000, "")
	privacy.ConsentPolicyText = privacyTextNode(privacyField(policy, "server.privacy.consent.policy.text"), "server.privacy.consent.policy.text", 80, "")
	privacy.ConsentDeclineText = privacyTextNode(privacyField(buttons, "server.privacy.consent.buttons.decline"), "server.privacy.consent.buttons.decline", 40, "")
	privacy.ConsentAcceptText = privacyTextNode(privacyField(buttons, "server.privacy.consent.buttons.accept"), "server.privacy.consent.buttons.accept", 40, "")
	privacy.ConsentPreferencesText = privacyTextNode(privacyField(consent, "server.privacy.consent.preferences_text"), "server.privacy.consent.preferences_text", 40, "")
	privacy.RetentionPeriod = privacyTextNode(privacyField(retention, "server.privacy.retention.period"), "server.privacy.retention.period", 2000, privacy.RetentionPeriod)
	privacy.RetentionExportAvailable = privacyBool(privacyField(retention, "server.privacy.retention.export_available"), "server.privacy.retention.export_available", privacy.RetentionExportAvailable)
	privacy.RetentionDeletionAvailable = privacyBool(privacyField(retention, "server.privacy.retention.deletion_available"), "server.privacy.retention.deletion_available", privacy.RetentionDeletionAvailable)
	cookieDefaults := map[string]PrivacyCookieCategory{
		"essential":   privacy.CookieEssential,
		"preferences": privacy.CookiePreferences,
		"analytics":   privacy.CookieAnalytics,
	}
	cookieCategories := buildPrivacyCookies(cookies, cookieDefaults)
	privacy.CookieEssential = cookieCategories["essential"]
	privacy.CookiePreferences = cookieCategories["preferences"]
	privacy.CookieAnalytics = cookieCategories["analytics"]
	privacy.DataSharing = buildPrivacySharing(privacyField(data, "server.privacy.data.sharing"), privacy.DataSharing)
	if stored.ThirdParty.Kind != 0 {
		privacy.ThirdPartyServices = buildPrivacyThirdParty(stored.ThirdParty)
	}
	if value := strings.TrimSpace(privacyTextNode(privacyField(policy, "server.privacy.consent.policy.url"), "server.privacy.consent.policy.url", 2048, "")); value != "" {
		if privacyPolicyURLValid(value) {
			privacy.ConsentPolicyURL = value
		} else {
			log.Printf("warning: invalid server.privacy.consent.policy.url; using default")
		}
	}
	if value := strings.TrimSpace(privacyTextNode(privacyField(policy, "server.privacy.consent.policy.version"), "server.privacy.consent.policy.version", 32, "")); value != "" {
		if privacyPolicyVersionPattern.MatchString(value) {
			privacy.ConsentPolicyVersion = value
		} else {
			log.Printf("warning: invalid server.privacy.consent.policy.version; using default")
		}
	}
	return privacy
}

func privacyField(parent yaml.Node, key string) yaml.Node {
	if parent.Kind == 0 {
		return yaml.Node{}
	}
	if parent.Kind != yaml.MappingNode {
		log.Printf("warning: invalid %s; using defaults", key)
		return yaml.Node{}
	}
	for index := 0; index+1 < len(parent.Content); index += 2 {
		field := key
		if separator := strings.LastIndex(field, "."); separator >= 0 {
			field = field[separator+1:]
		}
		if parent.Content[index].Value == field {
			return *parent.Content[index+1]
		}
	}
	return yaml.Node{}
}

func privacyTextNode(node yaml.Node, key string, maxRunes int, defaultValue string) string {
	if node.Kind == 0 || node.Tag == "!!null" {
		if node.Kind != 0 {
			log.Printf("warning: invalid %s; using default", key)
		}
		return defaultValue
	}
	if node.Kind != yaml.ScalarNode || node.Tag != "!!str" {
		log.Printf("warning: invalid %s; using default", key)
		return defaultValue
	}
	value := strings.TrimSpace(node.Value)
	if utf8.RuneCountInString(value) > maxRunes {
		log.Printf("warning: invalid %s; using default", key)
		return defaultValue
	}
	return value
}

func buildPrivacyCookies(node yaml.Node, defaults map[string]PrivacyCookieCategory) map[string]PrivacyCookieCategory {
	result := make(map[string]PrivacyCookieCategory, len(defaults))
	for category, fallback := range defaults {
		entry := privacyField(node, "server.privacy.cookies."+category)
		if category == "essential" {
			enabled := privacyBool(privacyField(entry, "server.privacy.cookies.essential.enabled"), "server.privacy.cookies.essential.enabled", true)
			if !enabled {
				log.Printf("warning: invalid server.privacy.cookies.essential.enabled; using default")
			}
			fallback.Enabled = true
		} else {
			fallback.Enabled = privacyBool(privacyField(entry, "server.privacy.cookies."+category+".enabled"), "server.privacy.cookies."+category+".enabled", fallback.Enabled)
		}
		fallback.Description = privacyTextNode(privacyField(entry, "server.privacy.cookies."+category+".description"), "server.privacy.cookies."+category+".description", 500, fallback.Description)
		fallback.DescriptionSuffixNotSold = privacyTextNode(privacyField(entry, "server.privacy.cookies."+category+".description_suffix_not_sold"), "server.privacy.cookies."+category+".description_suffix_not_sold", 500, fallback.DescriptionSuffixNotSold)
		fallback.DescriptionSuffixSold = privacyTextNode(privacyField(entry, "server.privacy.cookies."+category+".description_suffix_sold"), "server.privacy.cookies."+category+".description_suffix_sold", 500, fallback.DescriptionSuffixSold)
		result[category] = fallback
	}
	return result
}

func buildPrivacySharing(node yaml.Node, defaults []PrivacyDataSharing) []PrivacyDataSharing {
	if node.Kind == 0 {
		return defaults
	}
	if node.Kind != yaml.SequenceNode || len(node.Content) > 20 {
		log.Printf("warning: invalid server.privacy.data.sharing; using default")
		return defaults
	}
	result := make([]PrivacyDataSharing, 0, len(node.Content))
	for index, item := range node.Content {
		prefix := fmt.Sprintf("server.privacy.data.sharing[%d]", index)
		if item.Kind != yaml.MappingNode {
			log.Printf("warning: invalid %s; ignoring entry", prefix)
			continue
		}
		entry := *item
		value := PrivacyDataSharing{
			Condition: privacyTextNode(privacyField(entry, prefix+".condition"), prefix+".condition", 500, ""),
			When:      privacyTextNode(privacyField(entry, prefix+".when"), prefix+".when", 500, ""),
			Data:      privacyTextNode(privacyField(entry, prefix+".data"), prefix+".data", 500, ""),
		}
		if value.Condition == "" || value.When == "" || value.Data == "" {
			log.Printf("warning: invalid %s; ignoring entry", prefix)
			continue
		}
		result = append(result, value)
	}
	return result
}

func buildPrivacyThirdParty(node yaml.Node) []PrivacyThirdPartyService {
	if node.Kind == 0 {
		return nil
	}
	services := privacyField(node, "server.privacy.third_party.services")
	if services.Kind == 0 {
		return nil
	}
	if services.Kind != yaml.SequenceNode || len(services.Content) > 50 {
		log.Printf("warning: invalid server.privacy.third_party.services; using default")
		return nil
	}
	result := make([]PrivacyThirdPartyService, 0, len(services.Content))
	for index, item := range services.Content {
		prefix := fmt.Sprintf("server.privacy.third_party.services[%d]", index)
		if item.Kind != yaml.MappingNode {
			log.Printf("warning: invalid %s; ignoring entry", prefix)
			continue
		}
		entry := *item
		service := PrivacyThirdPartyService{
			Name:      privacyTextNode(privacyField(entry, prefix+".name"), prefix+".name", 200, ""),
			Purpose:   privacyTextNode(privacyField(entry, prefix+".purpose"), prefix+".purpose", 200, ""),
			DataSent:  privacyTextNode(privacyField(entry, prefix+".data_sent"), prefix+".data_sent", 200, ""),
			PolicyURL: privacyTextNode(privacyField(entry, prefix+".policy_url"), prefix+".policy_url", 2048, ""),
		}
		if service.Name == "" || service.Purpose == "" || service.DataSent == "" || !privacyPolicyURLValid(service.PolicyURL) || !strings.HasPrefix(service.PolicyURL, "https://") {
			log.Printf("warning: invalid %s; ignoring entry", prefix)
			continue
		}
		result = append(result, service)
	}
	return result
}

func privacyBool(value yaml.Node, key string, defaultValue bool) bool {
	if value.Kind == 0 {
		return defaultValue
	}
	if value.Kind != yaml.ScalarNode || value.Tag != "!!bool" {
		log.Printf("warning: invalid %s; using default", key)
		return defaultValue
	}
	switch strings.ToLower(value.Value) {
	case "true":
		return true
	case "false":
		return false
	default:
		log.Printf("warning: invalid %s; using default", key)
		return defaultValue
	}
}

func privacyPolicyURLValid(value string) bool {
	if strings.Contains(value, "\\") || strings.IndexFunc(value, unicode.IsSpace) >= 0 {
		return false
	}
	if strings.HasPrefix(value, "/") && !strings.HasPrefix(value, "//") {
		parsed, err := url.ParseRequestURI(value)
		return err == nil && parsed.Scheme == "" && parsed.Host == "" && strings.HasPrefix(parsed.Path, "/")
	}
	parsed, err := url.ParseRequestURI(value)
	return err == nil && parsed.Scheme == "https" && parsed.Host != "" && parsed.User == nil && parsed.Fragment == ""
}

func cloneBoolMap(source map[string]bool) map[string]bool {
	result := make(map[string]bool, len(source))
	for key, value := range source {
		result[key] = value
	}
	return result
}

// SetComplianceStandard persists one supported compliance standard in the
// canonical yaml.d/privacy.yml area file.
func SetComplianceStandard(standard string, enabled bool) error {
	supported := map[string]bool{"gdpr": true, "ccpa": true, "hipaa": true, "soc2": true, "pci_dss": true, "iso27001": true, "fedramp": true, "lgpd": true, "pipeda": true, "appi": true, "pdpa": true}
	if !supported[standard] {
		return fmt.Errorf("unsupported compliance standard")
	}
	return persistAreaConfig("privacy.yml", []string{"server", "compliance"}, map[string]*yaml.Node{standard: yamlScalar("!!bool", strconv.FormatBool(enabled))})
}

// SaveIdentityProviders stores provider definitions in server.yml and their
// credentials in secrets.yml, joining secret entries by provider name.
func SaveIdentityProviders(kind string, providers []map[string]any, encryptionKey string) error {
	if kind != "oidc" && kind != "ldap" && kind != "saml" {
		return fmt.Errorf("unsupported identity provider type %q", kind)
	}
	secretFields := map[string][]string{"oidc": {"client_secret"}, "ldap": {"bind_password"}, "saml": {"sp_private_key_pem", "sp_private_key_pem_next"}}[kind]
	clean := make([]map[string]any, 0, len(providers))
	secrets := make([]map[string]string, 0, len(providers))
	seen := make(map[string]struct{}, len(providers))
	for _, provider := range providers {
		copy := make(map[string]any, len(provider))
		for key, value := range provider {
			copy[key] = value
		}
		name, _ := copy["name"].(string)
		name = strings.TrimSpace(name)
		if name == "" || strings.ContainsAny(name, "\r\n\x00") {
			return fmt.Errorf("identity provider name is required")
		}
		if _, exists := seen[name]; exists {
			return fmt.Errorf("duplicate identity provider %q", name)
		}
		seen[name] = struct{}{}
		section, _ := copy[kind].(map[string]any)
		if section == nil {
			section = make(map[string]any)
			copy[kind] = section
		}
		secretEntry := map[string]string{"name": name}
		for _, secretField := range secretFields {
			if raw, ok := section[secretField].(string); ok && raw != "" {
				if err := validateEncryptionKey(encryptionKey); err != nil {
					return err
				}
				path := fmt.Sprintf("server.auth.%s.providers.%s.%s", kind, name, secretField)
				encrypted, err := encryptSecretAt(raw, encryptionKey, path)
				if err != nil {
					return err
				}
				secretEntry[secretField] = encrypted
			}
			delete(section, secretField)
		}
		if len(secretEntry) > 1 {
			secrets = append(secrets, secretEntry)
		}
		clean = append(clean, copy)
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	secretRoot, err := readYAMLDocument(filepath.Join(paths.ConfigDir(), "secrets.yml"))
	if err != nil {
		return err
	}
	secretGroup := yamlMappingChild(yamlMappingChild(yamlMappingChild(secretRoot.Content[0], "server"), "auth"), kind)
	secretNode, err := yamlNodeForValue(secrets)
	if err != nil {
		return err
	}
	setYAMLMappingValue(secretGroup, "providers", secretNode)
	secretData, err := yaml.Marshal(secretRoot)
	if err != nil {
		return err
	}
	if err := writeConfigFileAtomic(filepath.Join(paths.ConfigDir(), "secrets.yml"), secretData); err != nil {
		return err
	}
	configRoot, err := readYAMLDocument(paths.ConfigFile())
	if err != nil {
		return err
	}
	configGroup := yamlMappingChild(yamlMappingChild(yamlMappingChild(configRoot.Content[0], "server"), "auth"), kind)
	configNode, err := yamlNodeForValue(map[string]any{"providers": clean})
	if err != nil {
		return err
	}
	for i := 0; i+1 < len(configNode.Content); i += 2 {
		if configNode.Content[i].Value == "providers" {
			setYAMLMappingValue(configGroup, "providers", configNode.Content[i+1])
			break
		}
	}
	configData, err := yaml.Marshal(configRoot)
	if err != nil {
		return err
	}
	return writeConfigFileAtomic(paths.ConfigFile(), configData)
}

func readYAMLDocument(path string) (*yaml.Node, error) {
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return nil, fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("%s must contain a YAML mapping", path)
	}
	return root, nil
}

func yamlNodeForValue(value any) (*yaml.Node, error) {
	data, err := yaml.Marshal(value)
	if err != nil {
		return nil, err
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return nil, err
	}
	if len(root.Content) != 1 {
		return nil, fmt.Errorf("invalid YAML value")
	}
	return root.Content[0], nil
}

func mergeIdentityProviderSecrets(auth *fileAuth, secrets map[string][]map[string]any) {
	if auth == nil {
		return
	}
	for kind, secretEntries := range secrets {
		group := map[string]*fileAuthProviderGroup{"oidc": &auth.OIDC, "ldap": &auth.LDAP, "saml": &auth.SAML}[kind]
		if group == nil {
			continue
		}
		byName := make(map[string]map[string]any, len(secretEntries))
		for _, entry := range secretEntries {
			if name, ok := entry["name"].(string); ok {
				byName[name] = entry
			}
		}
		for _, provider := range group.Providers {
			if name, ok := provider["name"].(string); ok {
				if entry := byName[name]; entry != nil {
					section, _ := provider[kind].(map[string]any)
					if section == nil {
						section = make(map[string]any)
						provider[kind] = section
					}
					for key, value := range entry {
						if key != "name" {
							section[key] = value
						}
					}
				}
			}
		}
	}
}

func hasIdentityProviderSecret(providers []map[string]any, secretField string) bool {
	for _, provider := range providers {
		section, _ := provider[map[string]string{"client_secret": "oidc", "bind_password": "ldap", "sp_private_key_pem": "saml", "sp_private_key_pem_next": "saml"}[secretField]].(map[string]any)
		if value, ok := section[secretField].(string); ok && value != "" {
			return true
		}
	}
	return false
}

func buildCLIConfig(cfg fileCLI) CLIConfig {
	directory := strings.TrimSpace(cfg.BinaryDownload.Directory)
	if directory == "" {
		directory = filepath.Join(paths.DataDir(), "cli")
	} else {
		directory = strings.ReplaceAll(directory, "{data_dir}", paths.DataDir())
		if !filepath.IsAbs(directory) {
			directory = filepath.Join(paths.DataDir(), directory)
		}
	}
	return CLIConfig{BinaryDirectory: filepath.Clean(directory), RequireAuth: cfg.BinaryDownload.RequireAuth}
}

// applyInitOnlyEnv fills empty server.yml fields from the PART 5 init-only
// environment variables, or from generated defaults on first run. It reports
// whether server.yml needs to be rewritten.
func applyInitOnlyEnv(stored *fileConfig) (bool, error) {
	changed := false
	stored.Database = mergeFileDatabase(stored.Server.Database, stored.Database)
	stored.Server.Database = stored.Database
	srv := &stored.Server
	legacyEmail := &srv.Notifications.Email
	canonicalEmail := &stored.Notify.Email
	if canonicalEmail.SMTPHost == "" {
		canonicalEmail.SMTPHost = legacyEmail.SMTP.Host
	}
	if canonicalEmail.SMTPPort == 0 {
		canonicalEmail.SMTPPort = legacyEmail.SMTP.Port
	}
	if canonicalEmail.SMTPUsername == "" {
		canonicalEmail.SMTPUsername = legacyEmail.SMTP.Username
	}
	if canonicalEmail.SMTPPassword == "" {
		canonicalEmail.SMTPPassword = legacyEmail.SMTP.Password
	}
	if canonicalEmail.SMTPTLS == "" {
		canonicalEmail.SMTPTLS = legacyEmail.SMTP.TLS
	}
	if canonicalEmail.FromName == "" {
		canonicalEmail.FromName = legacyEmail.From.Name
	}
	if canonicalEmail.FromEmail == "" {
		canonicalEmail.FromEmail = legacyEmail.From.Email
	}
	if legacyEmail.SMTP.Host != "" || legacyEmail.SMTP.Port != 0 || legacyEmail.SMTP.Username != "" || legacyEmail.SMTP.Password != "" || legacyEmail.SMTP.TLS != "" || legacyEmail.From.Name != "" || legacyEmail.From.Email != "" {
		legacyEmail.SMTP = fileEmailSMTP{}
		legacyEmail.From = fileEmailFrom{}
		changed = true
	}
	if applySchedulerDefaults(&srv.Scheduler) {
		changed = true
	}
	if applyPIDFileDefault(srv) {
		changed = true
	}
	if applyBlocklistsDefaults(&srv.Security.Blocklists) {
		changed = true
	}
	if applyBackupDefaults(&srv.Backup) {
		changed = true
	}
	if normalizeBackupRetention(&srv.Backup.Retention) {
		changed = true
	}
	if strings.TrimSpace(srv.Update.Branch) == "" {
		srv.Update.Branch = "stable"
		changed = true
	}
	if strings.TrimSpace(srv.Pages.Help.MCP) == "" {
		srv.Pages.Help.MCP = DefaultMCPHelp
		changed = true
	}
	if stored.FirstRun {
		if fromEnv := strings.TrimSpace(os.Getenv("DATABASE_URL")); fromEnv != "" && srv.Database.URL == "" {
			srv.Database.URL = fromEnv
			changed = true
		}
		if fromURL := databaseDriverFromURL(srv.Database.URL); fromURL != "" {
			if srv.Database.Driver != "" && !sameDatabaseDriver(srv.Database.Driver, fromURL) {
				log.Printf("WARN: DB_TYPE disagrees with DATABASE_URL; using the URL scheme")
			}
			if srv.Database.Driver != fromURL {
				srv.Database.Driver = fromURL
				changed = true
			}
		}
		if srv.Database.Driver == "" {
			if fromEnv := strings.TrimSpace(os.Getenv("DB_TYPE")); fromEnv != "" {
				srv.Database.Driver = fromEnv
				changed = true
			} else if fromEnv := strings.TrimSpace(os.Getenv("DATABASE_DRIVER")); fromEnv != "" {
				srv.Database.Driver = fromEnv
				changed = true
			}
		}
		if srv.Database.URL == "" {
			for _, field := range []struct {
				env    string
				target *string
			}{
				{"DB_HOST", &srv.Database.Host}, {"DB_PORT", &srv.Database.Port},
				{"DB_NAME", &srv.Database.Name}, {"DB_USER", &srv.Database.Username},
				{"DB_PASSWORD", &srv.Database.Password}, {"DB_TOKEN", &srv.Database.Token},
			} {
				if *field.target == "" {
					if value, exists := os.LookupEnv(field.env); exists && value != "" {
						*field.target = value
						changed = true
					}
				}
			}
		}
		if cacheEnvironmentSeeds(&stored.Cache) {
			changed = true
		}
		if fromEnv := strings.TrimSpace(os.Getenv("DATABASE_URL")); fromEnv != "" && srv.Database.URL != "" && fromEnv != srv.Database.URL {
			log.Printf("WARN: DATABASE_URL differs from the saved connection; ignoring DATABASE_URL")
		}
		if fromEnv := strings.TrimSpace(os.Getenv("DATABASE_DRIVER")); fromEnv != "" && srv.Database.Driver != "" && !sameDatabaseDriver(fromEnv, srv.Database.Driver) {
			log.Printf("WARN: DATABASE_DRIVER differs from the saved driver; ignoring DATABASE_DRIVER")
		}
		if applySMTPEnvironment(&stored.Notify.Email) {
			changed = true
		}
		if srv.I2P.Enabled == nil {
			if raw, exists := os.LookupEnv("I2P_ENABLED"); exists && strings.TrimSpace(raw) != "" {
				enabled, err := ParseBool(raw, false)
				if err != nil {
					log.Printf("WARN: config: invalid I2P_ENABLED; using configured default")
				} else {
					srv.I2P.Enabled = &enabled
					changed = true
				}
			}
		}
	}

	configuredPorts, err := parsePortSetting(srv.Port)
	if err != nil {
		log.Printf("WARN: config: invalid server.port; using default")
		srv.Port = 0
		configuredPorts = listenerPorts{}
		changed = true
	}
	if configuredPorts.HTTP == 0 {
		port, err := initialPort()
		if err != nil {
			return false, err
		}
		srv.Port = storedPortSetting(port)
		changed = true
	}

	if stored.FirstRun && strings.TrimSpace(srv.Branding.Title) == "" {
		if title := strings.TrimSpace(os.Getenv("APPLICATION_NAME")); title != "" {
			srv.Branding.Title = title
			changed = true
		}
	}
	defaults := []struct {
		field *string
		env   string
		value string
	}{
		{&srv.Address, "", defaultListenAddress},
		{&srv.Branding.Title, "", "TachyonCI"},
		{&srv.AdminPath, "", defaultAdminPath},
		{&srv.APIVersion, "", defaultAPIVersion},
		{&srv.SSL.MinVersion, "", defaultTLSMinVersion},
		{&stored.Web.CORS, "", defaultCORS},
		{&srv.Footer.CookieMessage, "", defaultCookieMessage},
		{&srv.Footer.CookiePolicyURL, "", defaultCookiePolicy},
		{&srv.SSL.Cert, "", filepath.Join(paths.SSLDir(), "local", "server.crt")},
		{&srv.SSL.Key, "", filepath.Join(paths.SSLDir(), "local", "server.key")},
	}

	for _, d := range defaults {
		if *d.field != "" {
			continue
		}
		value := d.value
		if value == "" {
			continue
		}
		*d.field = value
		changed = true
	}
	if stored.FirstRun {
		if tagline, ok := srv.Branding.Tagline.(string); !ok || strings.TrimSpace(tagline) == "" {
			if value := strings.TrimSpace(os.Getenv("APPLICATION_TAGLINE")); value != "" {
				srv.Branding.Tagline = value
				changed = true
			}
		}
	}

	if srv.Mode == "" {
		srv.Mode = defaultMode
		changed = true
	}
	if strings.TrimSpace(srv.Database.Driver) == "" {
		driver := ""
		if stored.FirstRun {
			driver = strings.TrimSpace(os.Getenv("DB_TYPE"))
			if driver == "" {
				driver = strings.TrimSpace(os.Getenv("DATABASE_DRIVER"))
			}
		}
		if fromURL := databaseDriverFromURL(srv.Database.URL); fromURL != "" {
			if driver != "" && !sameDatabaseDriver(driver, fromURL) {
				log.Printf("WARN: DATABASE_DRIVER disagrees with DATABASE_URL; using the URL scheme")
			}
			driver = fromURL
		}
		if driver == "" && strings.TrimSpace(srv.Database.Host) != "" {
			if strings.HasPrefix(srv.Database.Host, "file:") || filepath.IsAbs(srv.Database.Host) {
				driver = "sqlite"
				srv.Database.URL = srv.Database.Host
				srv.Database.Host = ""
			} else {
				log.Printf("ERROR: DB_HOST requires DB_TYPE for a remote database connection")
				driver = "invalid"
			}
		}
		if driver == "" {
			driver = defaultDatabase
		}
		srv.Database.Driver = driver
		changed = true
	}

	if stored.Web.Security.ReportURL == "" {
		stored.Web.Security.ReportURL = fmt.Sprintf(
			"https://github.com/%s/%s/security/advisories/new", paths.ProjectOrg, paths.ProjectName)
		changed = true
	}

	// security.txt is invalid once Expires passes, so a stale stamp is renewed
	// rather than published as-is
	if expiry, err := time.Parse(time.RFC3339, stored.Web.Security.Expires); err != nil || expiry.Before(time.Now()) {
		stored.Web.Security.Expires = time.Now().AddDate(1, 0, 0).UTC().Format(time.RFC3339)
		changed = true
	}

	if srv.Database.MaxConns == 0 {
		srv.Database.MaxConns = defaultMaxConns
		changed = true
	}

	if srv.Database.MaxIdle == 0 {
		srv.Database.MaxIdle = defaultMaxIdleConns
		changed = true
	}
	stored.Database = srv.Database

	return changed, nil
}

func cacheEnvironmentSeeds(cache *fileCache) bool {
	if strings.TrimSpace(cache.URL) != "" {
		return false
	}
	changed := false
	if value := strings.TrimSpace(os.Getenv("CACHE_URL")); value != "" {
		cache.URL = value
		return true
	}
	for _, field := range []struct {
		env    string
		target *string
	}{
		{"CACHE_TYPE", &cache.Type}, {"CACHE_HOST", &cache.Host},
		{"CACHE_USER", &cache.Username}, {"CACHE_PASSWORD", &cache.Password},
	} {
		if *field.target == "" {
			if value, exists := os.LookupEnv(field.env); exists && value != "" {
				*field.target = value
				changed = true
			}
		}
	}
	if cache.Host != "" && cache.Type == "" {
		cache.Type = "valkey"
		changed = true
	}
	if value, exists := os.LookupEnv("CACHE_PORT"); exists && cache.Port == 0 {
		if port, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && port > 0 && port <= 65535 {
			cache.Port = port
			changed = true
		}
	}
	if value, exists := os.LookupEnv("CACHE_DB"); exists && cache.DB == 0 {
		if database, err := strconv.Atoi(strings.TrimSpace(value)); err == nil && database >= 0 {
			cache.DB = database
			changed = true
		}
	}
	return changed
}

func applyPIDFileDefault(server *fileServer) bool {
	if server.PID != nil || server.PIDFile != nil {
		return false
	}
	enabled := true
	server.PIDFile = &enabled
	return true
}

func configuredPIDFile(server fileServer) bool {
	if server.PID != nil {
		return *server.PID
	}
	return server.PIDFile == nil || *server.PIDFile
}

func applyBlocklistsDefaults(blocklists *fileBlocklists) bool {
	changed := false
	if blocklists.Enabled == nil {
		value := true
		blocklists.Enabled = &value
		changed = true
	}
	if blocklists.AutoUpdate == nil {
		value := true
		blocklists.AutoUpdate = &value
		changed = true
	}
	if blocklists.LogBlocked == nil {
		value := true
		blocklists.LogBlocked = &value
		changed = true
	}
	if strings.TrimSpace(blocklists.Action) == "" {
		blocklists.Action = "reject"
		changed = true
	}
	for index := range blocklists.ExtraSources {
		if blocklists.ExtraSources[index].Enabled == nil {
			value := true
			blocklists.ExtraSources[index].Enabled = &value
			changed = true
		}
	}
	return changed
}

func applySchedulerDefaults(scheduler *fileScheduler) bool {
	changed := false
	if scheduler.Timezone == "" {
		scheduler.Timezone = "America/New_York"
		changed = true
	}
	if scheduler.CatchUpWindow == "" {
		scheduler.CatchUpWindow = "1h"
		changed = true
	}
	if scheduler.Tasks == nil {
		scheduler.Tasks = make(map[string]fileSchedulerTask)
		changed = true
	}
	if legacy, ok := scheduler.Tasks["user_data_requests"]; ok {
		if _, exists := scheduler.Tasks["privacy_request_worker"]; !exists {
			scheduler.Tasks["privacy_request_worker"] = legacy
		}
		delete(scheduler.Tasks, "user_data_requests")
		changed = true
	}
	for id, defaults := range defaultSchedulerTasks() {
		task, exists := scheduler.Tasks[id]
		if !exists {
			if defaults.Timeout == "" {
				defaults.Timeout = "1h"
			}
			scheduler.Tasks[id] = defaults
			changed = true
			continue
		}
		if task.Schedule == "" {
			task.Schedule = defaults.Schedule
			changed = true
		}
		if task.Enabled == nil {
			task.Enabled = defaults.Enabled
			changed = true
		}
		if task.RetryOnFail == nil {
			task.RetryOnFail = defaults.RetryOnFail
			changed = true
		}
		if task.RetryDelay == "" {
			task.RetryDelay = defaults.RetryDelay
			changed = true
		}
		if task.Timeout == "" {
			task.Timeout = defaults.Timeout
			if task.Timeout == "" {
				task.Timeout = "1h"
			}
			changed = true
		}
		scheduler.Tasks[id] = task
	}
	return changed
}

func applyBackupDefaults(backup *fileBackup) bool {
	changed := false
	if backup.Enabled == nil {
		value := true
		backup.Enabled = &value
		changed = true
	}
	if backup.HourlyEnabled == nil {
		value := false
		backup.HourlyEnabled = &value
		changed = true
	}
	if backup.Retention.MaxBackups == nil {
		value := 1
		backup.Retention.MaxBackups = &value
		changed = true
	}
	if backup.Retention.MaxTotalSize == "" {
		backup.Retention.MaxTotalSize = "10%"
		changed = true
	}
	return changed
}

func normalizeBackupRetention(retention *fileBackupRetention) bool {
	changed := false
	if retention.MaxBackups == nil || *retention.MaxBackups <= 0 {
		invalid := 0
		if retention.MaxBackups != nil {
			invalid = *retention.MaxBackups
		}
		log.Printf("WARN: max_backups: %d invalid, using default 1", invalid)
		value := 1
		retention.MaxBackups = &value
		changed = true
	} else if *retention.MaxBackups > 7 {
		log.Printf("WARN: max_backups: %d exceeds recommended 7", *retention.MaxBackups)
	}
	for _, field := range []struct {
		name  string
		value *int
		limit int
	}{{"keep_weekly", &retention.KeepWeekly, 8}, {"keep_monthly", &retention.KeepMonthly, 12}, {"keep_yearly", &retention.KeepYearly, 2}} {
		if *field.value < 0 {
			log.Printf("WARN: %s: %d invalid, using default 0", field.name, *field.value)
			*field.value = 0
			changed = true
		} else if *field.value > field.limit {
			log.Printf("WARN: %s: %d exceeds recommended %d", field.name, *field.value, field.limit)
		}
	}
	if err := backup.ValidateMaxTotalSize(retention.MaxTotalSize); err != nil {
		log.Printf("WARN: max_total_size: invalid value, using default 10%%: %v", err)
		retention.MaxTotalSize = "10%"
		changed = true
	}
	return changed
}

func defaultSchedulerTasks() map[string]fileSchedulerTask {
	return map[string]fileSchedulerTask{
		"ssl_renewal":             {Schedule: "0 3 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m", Timeout: "1h"},
		"geoip_update":            {Schedule: "0 3 * * 0", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"blocklist_update":        {Schedule: "0 4 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(true), RetryDelay: "1h"},
		"security_cleanup":        {Schedule: "30 3 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"temp_cleanup":            {Schedule: "0 4 * * 0", Enabled: boolValue(true), RetryOnFail: boolValue(true), RetryDelay: "1h"},
		"privacy_request_worker":  {Schedule: "@every 1m", Enabled: boolValue(true), RetryOnFail: boolValue(true), RetryDelay: "1m"},
		"privacy_request_cleanup": {Schedule: "45 3 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(true), RetryDelay: "5m"},
		"keyserver_retry":         {Schedule: "@every 15m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"cve_update":              {Schedule: "0 5 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(true), RetryDelay: "5m"},
		"update_check":            {Schedule: "0 6 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"public_ip_refresh":       {Schedule: "@every 12h", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"session_cleanup":         {Schedule: "@every 15m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"token_cleanup":           {Schedule: "@every 15m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"ip_block_cleanup":        {Schedule: "@every 1m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"log_rotation":            {Schedule: "0 0 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"backup_daily":            {Schedule: "0 2 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"backup_hourly":           {Schedule: "@hourly", Enabled: boolValue(false), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"healthcheck_self":        {Schedule: "@every 5m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"health_probe":            {Schedule: "@every 30s", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"cookie_key_rotation":     {Schedule: "20 3 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"saml_cert_rotation":      {Schedule: "30 3 * * *", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"database_check":          {Schedule: "@every 1m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"disk_check":              {Schedule: "@every 5m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"tor_health":              {Schedule: "@every 10m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"i2p_health":              {Schedule: "@every 10m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"cluster_heartbeat":       {Schedule: "@every 30s", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
		"cluster_prune":           {Schedule: "@every 1m", Enabled: boolValue(true), RetryOnFail: boolValue(false), RetryDelay: "5m"},
	}
}

func boolValue(value bool) *bool { return &value }

// initialPort returns the port for a first run: PORT when set, otherwise a
// random unused port in the 64000-64999 range.
type listenerPorts struct {
	HTTP  int
	HTTPS int
}

func initialPort() (listenerPorts, error) {
	if val := os.Getenv("PORT"); val != "" {
		ports, err := parsePortSetting(val)
		if err == nil {
			return ports, nil
		}
		log.Printf("WARN: config: invalid PORT; using random default")
	}

	port, err := randomPort()
	if err != nil {
		return listenerPorts{}, err
	}
	return listenerPorts{HTTP: port}, nil
}

func parsePortSetting(value any) (listenerPorts, error) {
	if value == nil {
		return listenerPorts{}, nil
	}
	var text string
	switch port := value.(type) {
	case int:
		if port == 0 {
			return listenerPorts{}, nil
		}
		text = strconv.Itoa(port)
	case int64:
		text = strconv.FormatInt(port, 10)
	case uint64:
		text = strconv.FormatUint(port, 10)
	case string:
		text = strings.TrimSpace(port)
	default:
		return listenerPorts{}, fmt.Errorf("must be a port or a comma-separated HTTP,HTTPS pair")
	}
	parts := strings.Split(text, ",")
	if len(parts) < 1 || len(parts) > 2 {
		return listenerPorts{}, fmt.Errorf("must be a port or a comma-separated HTTP,HTTPS pair")
	}
	ports := listenerPorts{}
	values := []*int{&ports.HTTP, &ports.HTTPS}
	for index, part := range parts {
		part = strings.TrimSpace(part)
		parsed, err := strconv.Atoi(part)
		if err != nil || parsed < 1 || parsed > 65535 {
			return listenerPorts{}, fmt.Errorf("port %q must be between 1 and 65535", part)
		}
		*values[index] = parsed
	}
	if len(parts) == 2 && ports.HTTP == ports.HTTPS {
		return listenerPorts{}, fmt.Errorf("HTTP and HTTPS ports must be different")
	}
	return ports, nil
}

func storedPortSetting(ports listenerPorts) any {
	if ports.HTTPS > 0 {
		return fmt.Sprintf("%d,%d", ports.HTTP, ports.HTTPS)
	}
	return ports.HTTP
}

// buildServerConfig merges the persisted server block with the runtime
// environment variables that are re-read on every start.
func buildServerConfig(cfg fileConfig) (ServerSettings, error) {
	cfg.Server.Scheduler = mergeSchedulerConfig(cfg.Server.Scheduler, cfg.Scheduler)
	cfg.Server.Backup = mergeBackupConfig(cfg.Server.Backup, cfg.Backup)
	if cfg.Backup.Encryption.Password != "" {
		cfg.Server.Backup.Encryption.Password = cfg.Backup.Encryption.Password
	}
	if address := strings.TrimSpace(os.Getenv("LISTEN")); address != "" {
		cfg.Server.Address = address
	}
	cfg.Server.RateLimit = mergeRateLimitInputs(cfg.Server.RateLimit, cfg.Server.Limits, cfg.LegacyRateLimit, cfg.LegacyLimits, cfg.Limit)
	cfg.Server.Logs = mergeLogInputs(cfg.Server.Logs, cfg.Log)
	for attempt := 0; attempt < 24; attempt++ {
		settings, err := buildServerConfigValidated(cfg)
		if err == nil {
			return settings, nil
		}
		key := configurationErrorKey(err)
		if !resetInvalidConfigGroup(&cfg, key) {
			log.Printf("WARN: config: invalid %s; using configuration defaults", key)
			return buildServerConfigValidated(fileConfig{})
		}
		log.Printf("WARN: config: invalid %s; using default", key)
	}
	return buildServerConfigValidated(fileConfig{})
}

func buildOutputPreferences(stored fileOutput) OutputPreferences {
	color := string(stored.Color)
	if color == "" {
		color = "auto"
	}
	if envValue := Environment("TACHYONCI_OUTPUT_COLOR"); envValue != "" {
		color = envValue
	}
	normalizedColor, err := NormalizeColor(color)
	if err != nil {
		log.Printf("WARN: config: invalid output.color; using auto")
		normalizedColor = "auto"
	}
	preferences := OutputPreferences{Color: normalizedColor}
	preferences.Emoji = stored.Emoji.Pointer()
	if envValue := Environment("TACHYONCI_OUTPUT_EMOJI"); envValue != "" {
		emoji, parseErr := ParseBool(envValue, false)
		if parseErr != nil {
			log.Printf("WARN: config: invalid output.emoji; using auto")
			preferences.Emoji = nil
		} else {
			preferences.Emoji = BoolPreference{Value: emoji, Set: true}.Pointer()
		}
	}
	return preferences
}

// ReadOutputPreferences reads output settings without applying startup migrations.
func ReadOutputPreferences() (OutputPreferences, error) {
	stored, err := loadFileConfig()
	if err != nil {
		return OutputPreferences{}, err
	}
	return buildOutputPreferences(stored.Output), nil
}

func buildSEOConfig(stored fileSEO, applicationName string) SEOConfig {
	result := SEOConfig{
		Keywords:       make([]string, 0, len(stored.Keywords)),
		Author:         strings.TrimSpace(stored.Author),
		OpenGraphImage: normalizeBrandImage(stored.OGImage, "server.seo.og_image"),
		TwitterHandle:  strings.TrimSpace(stored.TwitterHandle),
		TitleSeparator: stored.TitleSeparator,
		MetaTags:       make(map[string]string),
		Canonical:      strings.TrimSpace(stored.Canonical),
		Verification:   buildVerificationMetaTags(stored.Verification),
		Sitemap:        SEOSitemapConfig{MaxURLs: stored.Sitemap.MaxURLs, IncludeImages: stored.Sitemap.IncludeImages},
		Feed:           SEOFeedConfig{MaxItems: stored.Feed.MaxItems, Title: strings.TrimSpace(stored.Feed.Title)},
		OpenGraph: OpenGraphConfig{
			Enabled:  stored.OpenGraph.Enabled == nil || *stored.OpenGraph.Enabled,
			Type:     strings.TrimSpace(stored.OpenGraph.Type),
			SiteName: strings.TrimSpace(stored.OpenGraph.SiteName),
		},
		Twitter: TwitterCardConfig{
			Enabled: stored.Twitter.Enabled == nil || *stored.Twitter.Enabled,
			Card:    strings.TrimSpace(stored.Twitter.Card),
			Creator: strings.TrimSpace(stored.Twitter.Creator),
		},
	}
	if result.Sitemap.MaxURLs == 0 {
		result.Sitemap.MaxURLs = 50000
	} else if result.Sitemap.MaxURLs < 1 || result.Sitemap.MaxURLs > 50000 {
		log.Printf("WARN: config: invalid server.seo.sitemap.max_urls; using default")
		result.Sitemap.MaxURLs = 50000
	}
	if result.Feed.MaxItems == 0 {
		result.Feed.MaxItems = 50
	} else if result.Feed.MaxItems < 1 || result.Feed.MaxItems > 200 {
		log.Printf("WARN: config: invalid server.seo.feed.max_items; using default")
		result.Feed.MaxItems = 50
	}
	if result.Feed.Title == "" {
		result.Feed.Title = applicationName
	}
	for _, keyword := range stored.Keywords {
		if value := strings.TrimSpace(keyword); value != "" {
			result.Keywords = append(result.Keywords, value)
		}
	}
	if stored.NoIndex != nil {
		result.NoIndex = *stored.NoIndex
	}
	if result.TitleSeparator == "" {
		result.TitleSeparator = " - "
	} else if utf8.RuneCountInString(result.TitleSeparator) > 8 {
		log.Printf("WARN: config: invalid server.seo.title_separator; using default")
		result.TitleSeparator = " - "
	}
	if result.Canonical != "" {
		canonical, err := url.Parse(result.Canonical)
		if err != nil || !strings.EqualFold(canonical.Scheme, "https") || canonical.Hostname() == "" || canonical.User != nil || canonical.Fragment != "" || canonical.RawQuery != "" || canonical.Opaque != "" {
			log.Printf("WARN: config: invalid server.seo.canonical; using request origin")
			result.Canonical = ""
		} else {
			canonical.Scheme = "https"
			result.Canonical = strings.TrimSuffix(canonical.String(), "/")
		}
	}
	if result.OpenGraph.Type == "" {
		result.OpenGraph.Type = "website"
	} else if !seoTokenPattern.MatchString(result.OpenGraph.Type) {
		log.Printf("WARN: config: invalid server.seo.opengraph.type; using default")
		result.OpenGraph.Type = "website"
	}
	if result.OpenGraph.SiteName == "" {
		result.OpenGraph.SiteName = applicationName
	}
	if result.Twitter.Card == "" {
		result.Twitter.Card = "summary_large_image"
	} else if result.Twitter.Card != "summary" && result.Twitter.Card != "summary_large_image" {
		log.Printf("WARN: config: invalid server.seo.twitter.card; using default")
		result.Twitter.Card = "summary_large_image"
	}
	if result.Twitter.Creator == "" {
		result.Twitter.Creator = result.TwitterHandle
	}
	reserved := map[string]struct{}{"description": {}, "keywords": {}, "author": {}, "robots": {}, "viewport": {}}
	names := make([]string, 0, len(stored.MetaTags))
	for name := range stored.MetaTags {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		if !seoMetaNamePattern.MatchString(name) {
			log.Printf("WARN: config: ignoring invalid server.seo.meta_tags name")
			continue
		}
		if _, exists := reserved[name]; exists {
			continue
		}
		if len(result.MetaTags) == 20 {
			log.Printf("WARN: config: ignoring server.seo.meta_tags entries beyond the 20-entry limit")
			break
		}
		result.MetaTags[name] = stored.MetaTags[name]
	}
	return result
}

func buildVerificationMetaTags(stored fileVerification) []VerificationMetaTag {
	tags := make([]VerificationMetaTag, 0, 6+len(stored.Custom))
	providers := []struct {
		key     string
		name    string
		value   string
		max     int
		pattern *regexp.Regexp
	}{
		{"google", "google-site-verification", stored.Google, 43, verificationGooglePattern},
		{"bing", "msvalidate.01", stored.Bing, 32, verificationUpperHexPattern},
		{"yandex", "yandex-verification", stored.Yandex, 32, verificationLowerHexPattern},
		{"baidu", "baidu-site-verification", stored.Baidu, 32, verificationAlphaNumPattern},
		{"pinterest", "p:domain_verify", stored.Pinterest, 32, verificationLowerHexPattern},
		{"facebook", "", stored.Facebook, 64, verificationFacebookPattern},
	}
	for _, provider := range providers {
		value := strings.TrimSpace(provider.value)
		if value == "" {
			continue
		}
		if utf8.RuneCountInString(value) > provider.max || !provider.pattern.MatchString(value) {
			log.Printf("WARN: config: ignoring invalid server.seo.verification.%s", provider.key)
			continue
		}
		if provider.key == "facebook" {
			tags = append(tags, VerificationMetaTag{Property: "fb:domain_verification", Content: value})
			continue
		}
		tags = append(tags, VerificationMetaTag{Name: provider.name, Content: value})
	}
	for _, custom := range stored.Custom {
		name := strings.TrimSpace(custom.Name)
		property := strings.TrimSpace(custom.Property)
		content := strings.TrimSpace(custom.Content)
		if (name == "") == (property == "") || content == "" || utf8.RuneCountInString(content) > 256 || (name != "" && !verificationCustomName.MatchString(name)) || (property != "" && !verificationCustomName.MatchString(property)) {
			log.Printf("WARN: config: ignoring invalid custom server.seo.verification tag")
			continue
		}
		tags = append(tags, VerificationMetaTag{Name: name, Property: property, Content: content})
	}
	return tags
}

func normalizeBrandImage(value, key string) string {
	value = strings.TrimSpace(value)
	if value == "" {
		return ""
	}
	if strings.HasPrefix(strings.ToLower(value), "data:") {
		if validImageDataURI(value) {
			return value
		}
		log.Printf("WARN: config: invalid %s; using embedded default", key)
		return ""
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Scheme != "" {
		if strings.EqualFold(parsed.Scheme, "https") && parsed.Hostname() != "" && parsed.User == nil && parsed.Fragment == "" {
			parsed.Scheme = "https"
			return parsed.String()
		}
		log.Printf("WARN: config: invalid %s; using embedded default", key)
		return ""
	}
	if value == "." || value == ".." || filepath.Base(value) != value || strings.ContainsAny(value, `/\\`) {
		log.Printf("WARN: config: invalid %s; using embedded default", key)
		return ""
	}
	if !supportedBrandImageExtension(filepath.Ext(value)) {
		log.Printf("WARN: config: invalid %s; using embedded default", key)
		return ""
	}
	directory := filepath.Join(paths.DataDir(), "assets")
	dirInfo, err := os.Lstat(directory)
	if err != nil || dirInfo.Mode()&os.ModeSymlink != 0 || !dirInfo.IsDir() || dirInfo.Mode().Perm() != 0o700 {
		log.Printf("WARN: config: invalid %s; using embedded default", key)
		return ""
	}
	assetPath := filepath.Join(directory, value)
	assetInfo, err := os.Lstat(assetPath)
	if err != nil || assetInfo.Mode()&os.ModeSymlink != 0 || !assetInfo.Mode().IsRegular() || assetInfo.Size() > paths.BrandAssetMaxSize || assetInfo.Mode().Perm() != 0o600 {
		log.Printf("WARN: config: invalid %s; using embedded default", key)
		return ""
	}
	return "/assets/" + url.PathEscape(value)
}

func supportedBrandImageExtension(extension string) bool {
	switch strings.ToLower(extension) {
	case ".ico", ".jpg", ".png", ".svg", ".webp":
		return true
	default:
		return false
	}
}

func validImageDataURI(value string) bool {
	if len(value) > 512*1024 {
		return false
	}
	header, payload, found := strings.Cut(value, ",")
	if !found || payload == "" {
		return false
	}
	parts := strings.Split(strings.TrimPrefix(strings.ToLower(header), "data:"), ";")
	if len(parts) == 0 {
		return false
	}
	switch parts[0] {
	case "image/png", "image/jpeg", "image/webp", "image/x-icon", "image/svg+xml":
	default:
		return false
	}
	encoded := false
	for _, part := range parts[1:] {
		if part == "base64" {
			encoded = true
		}
	}
	if encoded {
		decoded, err := base64.StdEncoding.DecodeString(payload)
		return err == nil && len(decoded) > 0 && int64(len(decoded)) <= paths.BrandAssetMaxSize
	}
	decoded, err := url.PathUnescape(payload)
	return err == nil && decoded != "" && int64(len(decoded)) <= paths.BrandAssetMaxSize
}

func configurationErrorKey(err error) string {
	message := err.Error()
	start := strings.Index(message, "server.")
	if schedulerStart := strings.Index(message, "scheduler."); schedulerStart >= 0 && (start < 0 || schedulerStart < start) {
		start = schedulerStart
	}
	if webStart := strings.Index(message, "web."); webStart >= 0 && (start < 0 || webStart < start) {
		start = webStart
	}
	if userStart := strings.Index(message, "user."); userStart >= 0 && (start < 0 || userStart < start) {
		start = userStart
	}
	if start < 0 {
		return "configuration"
	}
	message = message[start:]
	if end := strings.Index(message, ": "); end >= 0 {
		message = message[:end]
	}
	return message
}

func resetInvalidConfigGroup(cfg *fileConfig, key string) bool {
	switch {
	case strings.HasPrefix(key, "server.builds."):
		cfg.Server.Builds = fileBuilds{}
	case strings.HasPrefix(key, "limit."):
		cfg.Limit = fileRateLimit{}
		cfg.LegacyRateLimit = fileRateLimit{}
		cfg.LegacyLimits = fileRateLimit{}
		cfg.Server.RateLimit = fileRateLimit{}
		cfg.Server.Limits = fileRateLimit{}
	case strings.HasPrefix(key, "server.rate_limit."):
		cfg.Server.RateLimit = fileRateLimit{}
	case strings.HasPrefix(key, "server.maintenance."):
		cfg.Server.Maintenance = fileMaintenance{}
	case strings.HasPrefix(key, "server.security.account_lockout"):
		cfg.Server.Security.AccountLockout = fileAccountLockout{}
	case strings.HasPrefix(key, "server.security.mfa."):
		cfg.Server.Security.MFA = fileMFA{}
	case strings.HasPrefix(key, "server.scheduler."):
		cfg.Server.Scheduler = fileScheduler{}
	case strings.HasPrefix(key, "scheduler."):
		cfg.Scheduler = fileScheduler{}
		cfg.Server.Scheduler = fileScheduler{}
	case strings.HasPrefix(key, "server.logs."):
		cfg.Server.Logs = fileLogs{}
	case strings.HasPrefix(key, "server.metrics."):
		cfg.Server.Metrics = fileMetrics{}
	case strings.HasPrefix(key, "server.admin_path"):
		cfg.Server.AdminPath = defaultAdminPath
	case strings.HasPrefix(key, "server.port"):
		cfg.Server.Port = 0
	case strings.HasPrefix(key, "user.registration.mode"):
		cfg.User.Registration.Mode = "open"
		cfg.Server.Users.Registration.Mode = "open"
	case strings.HasPrefix(key, "user.registration.invite_expiration"):
		cfg.User.Registration.InviteExpiration = ""
		cfg.Server.Users.Registration.InviteExpiration = ""
	case strings.HasPrefix(key, "user.auth."):
		cfg.User.Auth = fileUserAuth{}
		cfg.Server.Users.Auth = fileUserAuth{}
	case strings.HasPrefix(key, "user.roles."):
		cfg.User.Roles = fileUserRoles{}
		cfg.Server.Users.Roles = fileUserRoles{}
	case strings.HasPrefix(key, "server.users.registration.mode"):
		cfg.Server.Users.Registration.Mode = "open"
	case strings.HasPrefix(key, "server.users.registration.invite_expiration"):
		cfg.Server.Users.Registration.InviteExpiration = ""
	case strings.HasPrefix(key, "server.users.auth."):
		cfg.Server.Users.Auth = fileUserAuth{}
	case strings.HasPrefix(key, "server.users.roles."):
		cfg.Server.Users.Roles = fileUserRoles{}
	case strings.HasPrefix(key, "web.robots.allow"):
		cfg.Web.Robots.Allow = nil
	case strings.HasPrefix(key, "web.robots.deny"):
		cfg.Web.Robots.Deny = nil
	case strings.HasPrefix(key, "server.update.branch"):
		cfg.Server.Update.Branch = "stable"
	case strings.HasPrefix(key, "server.update.defer_days"):
		cfg.Server.Update.DeferDays = 0
	case strings.HasPrefix(key, "server.trusted_proxies."):
		cfg.Server.TrustedProxies = fileTrustedProxies{}
	case strings.HasPrefix(key, "server.geoip."):
		cfg.Server.GeoIP = fileGeoIP{}
	case strings.HasPrefix(key, "server.security.blocklists."):
		cfg.Server.Security.Blocklists = fileBlocklists{}
	case strings.HasPrefix(key, "server.security.ip_block."):
		cfg.Server.Security.IPBlock = fileIPBlock{}
	default:
		return false
	}
	return true
}

const DefaultBuildHelperImage = "local/tachyonci-build-helper:trivy-0.77.0-gitleaks-8.30.1-syft-1.57.2-go-licenses-2.0.1"
const defaultBuilderImage = DefaultBuildHelperImage

func buildDataConfig(input fileData) (DataConfig, error) {
	cveSource := strings.TrimSpace(input.CVE.Source)
	if cveSource == "" {
		cveSource = "https://services.nvd.nist.gov/rest/json/cves/2.0"
	}
	parsedCVE, err := url.Parse(cveSource)
	if err != nil || parsedCVE.Scheme != "https" || parsedCVE.Host == "" || parsedCVE.User != nil || parsedCVE.Fragment != "" {
		return DataConfig{}, fmt.Errorf("data.cve.source: must be an HTTPS URL without credentials or fragment")
	}
	apiKey := strings.TrimSpace(input.CVE.APIKey)
	if strings.ContainsAny(apiKey, "\r\n\x00") {
		return DataConfig{}, fmt.Errorf("data.cve.api_key: contains an invalid character")
	}
	trivySource := strings.TrimSpace(input.Trivy.Source)
	if trivySource == "" {
		trivySource = "ghcr.io/aquasecurity/trivy-db:2"
	}
	if trivySource != "ghcr.io/aquasecurity/trivy-db:2" {
		return DataConfig{}, fmt.Errorf("data.trivy.source: must use the supported Trivy database source")
	}
	trivyEnabled := input.Trivy.Enabled != nil && *input.Trivy.Enabled
	return DataConfig{
		CVE:   CVEDataConfig{Source: cveSource, APIKey: apiKey},
		Trivy: TrivyDataConfig{Enabled: trivyEnabled, Source: trivySource},
	}, nil
}

func buildExecutionConfig(input fileBuilds) (BuildExecutionConfig, error) {
	image := strings.TrimSpace(input.BuilderImage)
	if image == "" {
		image = defaultBuilderImage
	}
	if image != defaultBuilderImage && !isDigestPinnedImage(image) {
		return BuildExecutionConfig{}, fmt.Errorf("server.builds.builder_image: must include a sha256 digest")
	}
	memory, err := parseBuildSize(input.Memory, 2<<30, "server.builds.memory")
	if err != nil {
		return BuildExecutionConfig{}, err
	}
	disk, err := parseBuildSize(input.Disk, 4<<30, "server.builds.disk")
	if err != nil {
		return BuildExecutionConfig{}, err
	}
	cpu := input.CPU
	if cpu == 0 {
		cpu = 1
	}
	if cpu < 0.1 || cpu > 64 {
		return BuildExecutionConfig{}, fmt.Errorf("server.builds.cpu: value must be between 0.1 and 64")
	}
	processes := input.Processes
	if processes == 0 {
		processes = 512
	}
	if processes < 1 || processes > 65536 {
		return BuildExecutionConfig{}, fmt.Errorf("server.builds.processes: value must be between 1 and 65536")
	}
	timeout := 15 * time.Minute
	if configured := strings.TrimSpace(input.Timeout); configured != "" {
		timeout, err = time.ParseDuration(configured)
		if err != nil || timeout < time.Second || timeout > 24*time.Hour {
			return BuildExecutionConfig{}, fmt.Errorf("server.builds.timeout: value must be between 1s and 24h")
		}
	}
	proxy := strings.TrimSpace(input.EgressProxy)
	if proxy != "" {
		parsed, parseErr := url.Parse(proxy)
		if parseErr != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || (parsed.Path != "" && parsed.Path != "/") || parsed.RawQuery != "" {
			return BuildExecutionConfig{}, fmt.Errorf("server.builds.egress_proxy: must be an HTTP or HTTPS upstream URL without embedded credentials")
		}
		if strings.TrimSpace(input.EgressProxyToken) == "" || strings.ContainsAny(input.EgressProxyToken, "\r\n\x00") {
			return BuildExecutionConfig{}, fmt.Errorf("server.builds.egress_proxy_token: required when an egress proxy is configured")
		}
	} else if strings.TrimSpace(input.EgressProxyToken) != "" {
		return BuildExecutionConfig{}, fmt.Errorf("server.builds.egress_proxy_token: requires server.builds.egress_proxy")
	}
	return BuildExecutionConfig{
		BuilderImage: image, MemoryBytes: memory, CPUCount: cpu, DiskBytes: disk,
		MaxProcesses: processes, Timeout: timeout, EgressProxy: proxy,
		EgressProxyToken: input.EgressProxyToken,
	}, nil
}

func parseBuildSize(value string, fallback int64, key string) (int64, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return fallback, nil
	}
	multiplier := int64(1)
	suffixes := []struct {
		suffix string
		factor int64
	}{
		{"gib", 1 << 30}, {"gb", 1_000_000_000}, {"g", 1 << 30},
		{"mib", 1 << 20}, {"mb", 1_000_000}, {"m", 1 << 20},
		{"kib", 1 << 10}, {"kb", 1_000}, {"k", 1 << 10}, {"b", 1},
	}
	for _, suffix := range suffixes {
		if strings.HasSuffix(value, suffix.suffix) {
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix.suffix))
			multiplier = suffix.factor
			break
		}
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount <= 0 || amount > (1<<50)/multiplier {
		return 0, fmt.Errorf("%s: must be a positive size up to 1 PiB", key)
	}
	return amount * multiplier, nil
}

func isDigestPinnedImage(value string) bool {
	index := strings.LastIndex(value, "@sha256:")
	if index <= 0 || len(value)-index != len("@sha256:")+64 {
		return false
	}
	for _, digit := range value[index+len("@sha256:"):] {
		if digit < '0' || (digit > '9' && digit < 'a') || digit > 'f' {
			return false
		}
	}
	return true
}

func buildSessionSettings(input fileSession) (SessionSettings, error) {
	adminMax, err := parseSessionLifetime(input.Admin.MaxAge, "session.admin.max_age", 30*24*time.Hour)
	if err != nil {
		return SessionSettings{}, err
	}
	adminIdle, err := parseSessionLifetime(input.Admin.IdleTimeout, "session.admin.idle_timeout", 24*time.Hour)
	if err != nil {
		return SessionSettings{}, err
	}
	userMax, err := parseSessionLifetime(input.User.MaxAge, "session.user.max_age", 7*24*time.Hour)
	if err != nil {
		return SessionSettings{}, err
	}
	userIdle, err := parseSessionLifetime(input.User.IdleTimeout, "session.user.idle_timeout", 24*time.Hour)
	if err != nil {
		return SessionSettings{}, err
	}
	extend := input.ExtendOnActivity == nil || *input.ExtendOnActivity
	return SessionSettings{
		Admin:            SessionRoleSettings{MaxAge: adminMax, IdleTimeout: adminIdle},
		User:             SessionRoleSettings{MaxAge: userMax, IdleTimeout: userIdle},
		ExtendOnActivity: extend,
	}, nil
}

func parseSessionLifetime(value, key string, fallback time.Duration) (time.Duration, error) {
	value = strings.TrimSpace(strings.ToLower(value))
	if value == "" {
		return fallback, nil
	}
	var parsed time.Duration
	var err error
	if strings.HasSuffix(value, "d") {
		days, parseErr := strconv.ParseInt(strings.TrimSuffix(value, "d"), 10, 64)
		if parseErr != nil || days < 1 || days > int64((1<<63-1)/int64(24*time.Hour)) {
			return 0, fmt.Errorf("%s: must be a positive duration", key)
		}
		parsed = time.Duration(days) * 24 * time.Hour
	} else {
		parsed, err = time.ParseDuration(value)
		if err != nil || parsed <= 0 {
			return 0, fmt.Errorf("%s: must be a positive duration", key)
		}
	}
	return parsed, nil
}

func buildServerConfigValidated(cfg fileConfig) (ServerSettings, error) {
	srv := cfg.Server
	if strings.TrimSpace(srv.APIVersion) == "" {
		srv.APIVersion = defaultAPIVersion
	}
	users := cfg.User
	if reflect.DeepEqual(users, fileUsers{}) {
		users = srv.Users
	}
	urlDetection, err := buildURLDetectionSettings(srv.URLDetection)
	if err != nil {
		return ServerSettings{}, err
	}
	ports, err := parsePortSetting(srv.Port)
	if err != nil {
		return ServerSettings{}, fmt.Errorf("server.port: %w", err)
	}
	if configured := strings.TrimSpace(os.Getenv("PORT")); configured != "" {
		configuredPorts, portErr := parsePortSetting(configured)
		if portErr != nil {
			log.Printf("WARN: config: invalid PORT; using server.port or the default")
		} else {
			ports = configuredPorts
		}
	}
	if ports.HTTP == 0 {
		port, err := randomPort()
		if err != nil {
			return ServerSettings{}, err
		}
		ports.HTTP = port
	}
	if ports.HTTPS > 0 && !srv.SSL.Enabled {
		return ServerSettings{}, fmt.Errorf("server.port: dual-port configuration requires server.ssl.enabled")
	}
	tlsEnabled := srv.SSL.Enabled || (ports.HTTPS == 0 && ports.HTTP == 443)
	baseURL, err := SafeBaseURL(srv.BaseURL)
	if err != nil {
		log.Printf("WARN: config: invalid server.baseurl; using default /")
		baseURL = "/"
	}
	buildsConfig, err := buildExecutionConfig(srv.Builds)
	if err != nil {
		return ServerSettings{}, err
	}
	dataConfig, err := buildDataConfig(cfg.Data)
	if err != nil {
		return ServerSettings{}, err
	}
	maintenance, err := buildMaintenanceConfig(srv.Maintenance)
	if err != nil {
		return ServerSettings{}, err
	}
	restore := buildRestoreConfig(srv.Restore)
	accountLockout, err := buildAccountLockoutConfig(srv.Security.AccountLockout)
	if err != nil {
		return ServerSettings{}, err
	}
	passwordPolicy, err := buildPasswordPolicyConfig(srv.Security.Password, srv.Compliance)
	if err != nil {
		return ServerSettings{}, err
	}
	mfaConfig, err := buildMFAConfig(srv.Security.MFA)
	if err != nil {
		return ServerSettings{}, err
	}
	schedulerConfig, err := buildSchedulerConfig(srv.Scheduler)
	if err != nil {
		return ServerSettings{}, err
	}

	mode := srv.Mode
	tracking := TrackingConfig{Type: strings.ToLower(strings.TrimSpace(srv.Tracking.Type)), ID: strings.TrimSpace(srv.Tracking.ID), URL: strings.TrimSpace(srv.Tracking.URL)}
	if err := ValidateTracking(tracking); err != nil {
		return ServerSettings{}, err
	}
	if fromEnv := os.Getenv("MODE"); fromEnv != "" {
		mode = fromEnv
	}
	switch strings.ToLower(strings.TrimSpace(mode)) {
	case "", "prod", "production":
		mode = "production"
	case "dev", "devel", "development":
		mode = "development"
	case "debug":
		mode = "debug"
	default:
		log.Printf("WARN: config: invalid server.mode; using default")
		mode = defaultMode
	}
	logging, err := buildLoggingConfig(srv.Logs, mode)
	if err != nil {
		return ServerSettings{}, err
	}
	metricsConfig, err := buildMetricsConfig(srv.Metrics)
	if err != nil {
		return ServerSettings{}, err
	}
	notifications := buildNotificationConfig(srv.Notifications)
	notifications.RetentionDays, err = buildNotificationRetentionDays(cfg.Notify)
	if err != nil {
		return ServerSettings{}, err
	}
	diskLowNotification, err := buildDiskLowNotificationConfig(cfg.Notify.DiskLow)
	if err != nil {
		return ServerSettings{}, err
	}
	databaseErrorNotification, err := buildDatabaseErrorNotificationConfig(cfg.Notify.DatabaseError)
	if err != nil {
		return ServerSettings{}, err
	}
	domain := srv.FQDN
	publicOrigin := strings.TrimSpace(srv.PublicOrigin)
	if err := ValidatePublicOrigin(publicOrigin); err != nil {
		log.Printf("WARN: config: invalid server.public_origin; treating it as unset")
		publicOrigin = ""
	}
	var urlDomains []string
	if fromEnv := os.Getenv("DOMAIN"); fromEnv != "" {
		domain = ""
		seenDomains := make(map[string]struct{})
		for _, value := range strings.Split(fromEnv, ",") {
			if strings.TrimSpace(value) == "" {
				continue
			}
			cleaned, changed, valid := urlresolve.NormalizeDomainEntry(value)
			if !valid {
				log.Printf("WARN: config: invalid DOMAIN entry ignored")
				continue
			}
			normalizedHost, valid := urlresolve.NormalizeHostname(cleaned, mode == "development" || mode == "debug")
			if !valid {
				log.Printf("WARN: config: invalid DOMAIN entry ignored")
				continue
			}
			if changed {
				log.Printf("INFO: config: normalized DOMAIN entry %q to %q", strings.TrimSpace(value), normalizedHost)
			}
			if _, exists := seenDomains[normalizedHost]; exists {
				continue
			}
			seenDomains[normalizedHost] = struct{}{}
			urlDomains = append(urlDomains, normalizedHost)
			if domain == "" {
				domain = normalizedHost
			}
		}
	}
	requireEmailVerification := true
	if users.Registration.RequireEmailVerification != nil {
		requireEmailVerification = *users.Registration.RequireEmailVerification
	}
	emailConfig := buildEmailConfig(mergeNotifyEmail(srv.Notifications.Email, cfg.Notify.Email), strings.TrimSpace(domain), strings.TrimSpace(srv.Branding.Title), requireEmailVerification)
	emailConfig.EventsSSLExpiring = true
	emailConfig.SSLExpiringDays = 7
	if cfg.Notify.Email.EventsSSLExpiring != nil {
		emailConfig.EventsSSLExpiring = *cfg.Notify.Email.EventsSSLExpiring
	}
	if configured := cfg.Notify.Email.SSLExpiringDays; configured != nil {
		if *configured == 7 || *configured == 3 || *configured == 1 {
			emailConfig.SSLExpiringDays = *configured
		} else {
			log.Printf("WARN: config: invalid notify.email.ssl_expiring_days; using default 7")
		}
	}
	emailConfig.NotificationEmailDefaults = notificationEmailDefaults(cfg.Notify.Email)
	reportConfig, cspConfig := buildWebReportConfig(cfg.Web)

	adminPath, err := SafeAdminPath(srv.AdminPath)
	if err != nil {
		return ServerSettings{}, fmt.Errorf("%s: server.admin_path: %w", paths.ConfigFile(), err)
	}
	registrationMode := strings.ToLower(strings.TrimSpace(users.Registration.Mode))
	if registrationMode == "" {
		registrationMode = "open"
	}
	if registrationMode != "open" && registrationMode != "private" {
		return ServerSettings{}, fmt.Errorf("user.registration.mode: unsupported value %q", registrationMode)
	}
	defaultUserRole, userRoleOptions, userRoles, err := buildUserRoleSettings(users.Roles)
	if err != nil {
		return ServerSettings{}, err
	}
	inviteExpiration := 7 * 24 * time.Hour
	if configured := strings.TrimSpace(users.Registration.InviteExpiration); configured != "" {
		expirationChoices := map[string]time.Duration{
			"1h": time.Hour, "6h": 6 * time.Hour, "24h": 24 * time.Hour,
			"48h": 48 * time.Hour, "7d": 7 * 24 * time.Hour,
		}
		var ok bool
		inviteExpiration, ok = expirationChoices[configured]
		if !ok {
			return ServerSettings{}, fmt.Errorf("user.registration.invite_expiration: unsupported value %q", configured)
		}
	}
	partialSessionTTL := 5 * time.Minute
	if configured := strings.TrimSpace(users.Auth.PartialSessionTTL); configured != "" {
		parsed, parseErr := time.ParseDuration(configured)
		if parseErr != nil || parsed < time.Minute || parsed > 15*time.Minute {
			return ServerSettings{}, fmt.Errorf("user.auth.partial_session_ttl: value must be between 1m and 15m")
		}
		partialSessionTTL = parsed
	}
	sessionSettings, err := buildSessionSettings(cfg.Session)
	if err != nil {
		return ServerSettings{}, err
	}
	robotsAllow := append([]string(nil), cfg.Web.Robots.Allow...)
	if len(robotsAllow) == 0 {
		robotsAllow = []string{"/", "/api"}
	}
	robotsDeny := append([]string(nil), cfg.Web.Robots.Deny...)
	if cfg.Web.Security.Policy != nil && (len(*cfg.Web.Security.Policy) > 65536 || !utf8.ValidString(*cfg.Web.Security.Policy)) {
		return ServerSettings{}, fmt.Errorf("web.security.policy must be valid UTF-8 and at most 65536 bytes")
	}
	keyservers, err := normalizeKeyserverHosts(cfg.Web.Security.Keyservers)
	if err != nil {
		return ServerSettings{}, err
	}
	cfg.Web.Security.Keyservers = keyservers
	if len(robotsDeny) == 0 {
		robotsDeny = []string{"/server/" + adminPath}
	}
	if err := validateRobotsRules("web.robots.allow", robotsAllow); err != nil {
		return ServerSettings{}, err
	}
	if err := validateRobotsRules("web.robots.deny", robotsDeny); err != nil {
		return ServerSettings{}, err
	}
	maxBackups := 1
	if srv.Backup.Retention.MaxBackups != nil && *srv.Backup.Retention.MaxBackups > 0 {
		maxBackups = *srv.Backup.Retention.MaxBackups
	}
	maxTotalSize := strings.TrimSpace(srv.Backup.Retention.MaxTotalSize)
	if maxTotalSize == "" {
		maxTotalSize = "10%"
	}
	update := srv.Update
	updateBranch, err := normalizeUpdateBranch(update.Branch)
	if err != nil {
		return ServerSettings{}, err
	}
	if update.DeferDays < 0 || update.DeferDays > 365 {
		return ServerSettings{}, fmt.Errorf("server.update.defer_days: value must be between 0 and 365")
	}
	if err := validateUpdateMinimumVersions(updateBranch, update.CLIMinVersion, update.AgentMinVersion); err != nil {
		return ServerSettings{}, err
	}
	allowlist, err := buildTrustedIPConfig(srv.Security.Allowlist)
	if err != nil {
		return ServerSettings{}, err
	}
	trustedProxies, err := buildTrustedProxyConfig(srv.TrustedProxies, srv.Address)
	if err != nil {
		return ServerSettings{}, err
	}
	geoipConfig, err := buildGeoIPConfig(srv.GeoIP)
	if err != nil {
		return ServerSettings{}, err
	}
	blocklistsConfig, err := buildBlocklistsConfig(srv.Security.Blocklists)
	if err != nil {
		return ServerSettings{}, err
	}
	ipBlockConfig, err := buildIPBlockConfig(srv.Security.IPBlock)
	if err != nil {
		return ServerSettings{}, err
	}
	rateLimitConfig, err := buildRateLimitConfig(srv.RateLimit)
	if err != nil {
		return ServerSettings{}, err
	}
	torConfig := buildTorConfig(srv.Tor)
	i2pConfig := buildI2PConfig(srv.I2P)
	storedSEO := fileSEO{}
	if srv.SEO != nil {
		storedSEO = *srv.SEO
	}
	if srv.Branding.SEO != nil {
		storedSEO = *srv.Branding.SEO
	}
	seoConfig := buildSEOConfig(storedSEO, srv.Branding.Title)
	tagline, taglineTranslations := localizedBrandingText(srv.Branding.Tagline, "server.branding.tagline")
	description, descriptionTranslations := localizedBrandingText(srv.Branding.Description, "server.branding.description")

	return ServerSettings{
		Host:                            srv.Address,
		Port:                            ports.HTTP,
		HTTPSPort:                       ports.HTTPS,
		BaseURL:                         baseURL,
		PIDFileEnabled:                  configuredPIDFile(srv),
		Mode:                            mode,
		Domain:                          domain,
		URLDomains:                      urlDomains,
		PublicOrigin:                    publicOrigin,
		URLDetection:                    urlDetection,
		ApplicationName:                 srv.Branding.Title,
		Tagline:                         tagline,
		TaglineTranslations:             taglineTranslations,
		BrandingDescription:             description,
		BrandingDescriptionTranslations: descriptionTranslations,
		BrandingFavicon:                 normalizeBrandImage(srv.Branding.Favicon, "server.branding.favicon"),
		BrandingLogo:                    normalizeBrandImage(srv.Branding.Logo, "server.branding.logo"),
		SEO:                             seoConfig,
		UI:                              buildWebUIConfig(cfg.Web.UI),
		Announcements:                   buildWebAnnouncementsConfig(cfg.Web.Announcements),
		PageContent:                     validatedPageContent(srv.Branding.Content),
		ContactPage:                     buildContactPageConfig(srv.Pages.Contact),
		Contact:                         buildContactConfig(srv.Contact, strings.TrimSpace(domain)),
		AccountLockout:                  accountLockout,
		PasswordPolicy:                  passwordPolicy,
		MFA:                             mfaConfig,
		IPBlock:                         ipBlockConfig,
		RateLimit:                       rateLimitConfig,
		Allowlist:                       allowlist,
		TrustedProxies:                  trustedProxies,
		GeoIP:                           geoipConfig,
		Blocklists:                      blocklistsConfig,
		Tor:                             torConfig,
		I2P:                             i2pConfig,
		AdminPath:                       adminPath,
		APIVersion:                      srv.APIVersion,
		HealthzRootEnabled:              srv.Healthz.Root.Enabled,
		TLSEnabled:                      tlsEnabled,
		TLSCertPath:                     srv.SSL.Cert,
		TLSKeyPath:                      srv.SSL.Key,
		TLSMinVersion:                   srv.SSL.MinVersion,
		TLSLetsEncrypt: TLSLetsEncryptConfig{
			Enabled: srv.SSL.LetsEncrypt.Enabled, Challenge: srv.SSL.LetsEncrypt.Challenge,
			Email: srv.SSL.LetsEncrypt.Email, DNSProvider: srv.SSL.LetsEncrypt.DNSProvider,
			DNSCredentials: srv.SSL.LetsEncrypt.DNSCredentials,
		},
		ReadTimeout:  defaultReadTimeout,
		WriteTimeout: defaultWriteTimeout,
		IdleTimeout:  defaultIdleTimeout,
		Footer: FooterConfig{
			CookieConsent: CookieConsentConfig{
				Enabled:   srv.Footer.CookieConsent,
				Message:   srv.Footer.CookieMessage,
				PolicyURL: srv.Footer.CookiePolicyURL,
			},
			CustomHTML: srv.Footer.CustomHTML,
		},
		Tracking:    tracking,
		Compliance:  cloneBoolMap(srv.Compliance),
		CORS:        cfg.Web.CORS,
		Robots:      WebRobotsConfig{Allow: robotsAllow, Deny: robotsDeny},
		HonorSecGPC: cfg.Web.Headers.HonorSecGPC == nil || *cfg.Web.Headers.HonorSecGPC,
		HonorDNT:    cfg.Web.Headers.HonorDNT,
		Security: SecurityContactConfig{
			ReportURL: cfg.Web.Security.ReportURL,
			Contact:   cfg.Web.Security.Contact,
			Expires:   cfg.Web.Security.Expires,
			Keyservers: func() []string {
				if cfg.Web.Security.Keyservers == nil {
					return []string{"keys.openpgp.org"}
				}
				return append([]string(nil), cfg.Web.Security.Keyservers...)
			}(),
		},
		SecurityPolicy: func() string {
			if cfg.Web.Security.Policy == nil {
				return ""
			}
			return *cfg.Web.Security.Policy
		}(),
		SecurityPolicyConfigured:  cfg.Web.Security.Policy != nil,
		Metrics:                   metricsConfig,
		Email:                     emailConfig,
		Notifications:             notifications,
		DiskLowNotification:       diskLowNotification,
		DatabaseErrorNotification: databaseErrorNotification,
		WebUINotifications:        buildWebUINotificationConfig(srv.Notifications.WebUI),
		EmailConfigured:           emailConfig.Configured,
		RequireEmailVerification:  emailConfig.RequireEmailVerification,
		Reports:                   reportConfig,
		CSP:                       cspConfig,
		CSPConfigured:             true,
		HSTS:                      buildWebHSTSConfig(cfg.Web.HSTS),
		MCPHelp:                   srv.Pages.Help.MCP,
		UsersEnabled:              true,
		RegistrationMode:          registrationMode,
		DefaultUserRole:           defaultUserRole,
		UserRoleOptions:           userRoleOptions,
		UserRoles:                 userRoles,
		InviteExpiration:          inviteExpiration,
		PartialSessionTTL:         partialSessionTTL,
		Session:                   sessionSettings,
		IdentityProviders: map[string][]map[string]any{
			"oidc": srv.Auth.OIDC.Providers,
			"ldap": srv.Auth.LDAP.Providers,
			"saml": srv.Auth.SAML.Providers,
		},
		Scheduler:   schedulerConfig,
		Maintenance: maintenance,
		Restore:     restore,
		I2PEnabled:  i2pConfig.Enabled,
		Backup: BackupConfig{
			Enabled:       srv.Backup.Enabled == nil || *srv.Backup.Enabled,
			HourlyEnabled: srv.Backup.HourlyEnabled != nil && *srv.Backup.HourlyEnabled,
			Schedule:      schedulerConfig.Tasks["backup_daily"].Schedule,
			Retention: BackupRetentionConfig{
				MaxBackups:   maxBackups,
				KeepWeekly:   srv.Backup.Retention.KeepWeekly,
				KeepMonthly:  srv.Backup.Retention.KeepMonthly,
				KeepYearly:   srv.Backup.Retention.KeepYearly,
				MaxTotalSize: maxTotalSize,
			},
			EncryptionEnabled: srv.Backup.Encryption.Enabled,
			Password:          srv.Backup.Encryption.Password,
		},
		Import: buildImportConfig(srv.Import),
		Builds: buildsConfig,
		Data:   dataConfig,
		Update: UpdateConfig{Branch: updateBranch, AutoInstall: update.AutoInstall, DeferDays: update.DeferDays, CLIMinVersion: update.CLIMinVersion, AgentMinVersion: update.AgentMinVersion},
		Logs:   logging,
	}, nil
}

func buildUserRoleSettings(stored fileUserRoles) (string, []string, []UserRoleDefinition, error) {
	available := append([]string(nil), stored.Available...)
	if len(available) == 0 {
		available = []string{"admin", "moderator", "user"}
	}
	allowedPermissions := map[string]bool{"read": true, "write": true, "delete": true, "moderate": true}
	builtins := map[string][]string{
		"admin":     {"read", "write", "delete", "moderate"},
		"moderator": {"read", "write", "moderate"},
		"user":      {"read"},
	}
	definitions := make([]UserRoleDefinition, 0, len(available)+3)
	seen := make(map[string]bool, len(available))
	for index, name := range available {
		name = strings.TrimSpace(name)
		if name != strings.ToLower(name) || !regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}[a-z0-9]$|^[a-z]$`).MatchString(name) {
			return "", nil, nil, fmt.Errorf("user.roles.available[%d]: invalid role slug %q", index, name)
		}
		if seen[name] {
			return "", nil, nil, fmt.Errorf("user.roles.available: duplicate role %q", name)
		}
		seen[name] = true
		if permissions, builtin := builtins[name]; builtin {
			definitions = append(definitions, UserRoleDefinition{Name: name, Permissions: append([]string(nil), permissions...), Builtin: true})
			continue
		}
		configured := stored.Permissions[name]
		if len(configured) == 0 {
			return "", nil, nil, fmt.Errorf("user.roles.permissions_%s: custom role requires at least one permission", name)
		}
		permissions := make([]string, 0, len(configured))
		permissionSet := make(map[string]bool, len(configured))
		for _, permission := range configured {
			permission = strings.TrimSpace(permission)
			if !allowedPermissions[permission] || permissionSet[permission] {
				return "", nil, nil, fmt.Errorf("user.roles.permissions_%s: unknown or duplicate permission %q", name, permission)
			}
			permissionSet[permission] = true
			permissions = append(permissions, permission)
		}
		sort.Strings(permissions)
		definitions = append(definitions, UserRoleDefinition{Name: name, Permissions: permissions})
	}
	for name, permissions := range builtins {
		if !seen[name] {
			definitions = append(definitions, UserRoleDefinition{Name: name, Permissions: append([]string(nil), permissions...), Builtin: true})
		}
	}
	defaultRole := strings.TrimSpace(stored.Default)
	if defaultRole == "" {
		defaultRole = "user"
	}
	if !seen[defaultRole] {
		return "", nil, nil, fmt.Errorf("server.users.roles.default: role %q is not in user.roles.available", defaultRole)
	}
	return defaultRole, available, definitions, nil
}

func buildImportConfig(input fileImport) ImportConfig {
	result := ImportConfig(input)
	if result.MaxArchiveSize == "" {
		result.MaxArchiveSize = "1G"
	}
	if result.MaxExpandedSize == "" {
		result.MaxExpandedSize = "4G"
	}
	if result.MaxFiles == 0 {
		result.MaxFiles = 10000
	}
	if result.MaxFileSize == "" {
		result.MaxFileSize = "512M"
	}
	if result.MaxRatio == 0 {
		result.MaxRatio = 100
	}
	return result
}

// DefaultImportConfig returns the documented import-limit defaults.
func DefaultImportConfig() ImportConfig {
	return buildImportConfig(fileImport{})
}

func buildNotificationConfig(input fileNotifications) NotificationConfig {
	settings := NotificationConfig{
		RetentionDays: 30, BackupSuccess: false, BackupFailure: true, SSLExpiring: true,
		SSLExpiringDays: 7, SSLRenewalFailure: true,
		SecurityAlerts: true, UpdateAvailable: false,
	}
	if input.BackupSuccess != nil {
		settings.BackupSuccess = *input.BackupSuccess
	}
	if input.BackupFailure != nil {
		settings.BackupFailure = *input.BackupFailure
	}
	if input.SSLExpiring != nil {
		settings.SSLExpiring = *input.SSLExpiring
	}
	if input.SSLExpiringDays != nil {
		settings.SSLExpiringDays = *input.SSLExpiringDays
	}
	if input.SSLRenewalFailure != nil {
		settings.SSLRenewalFailure = *input.SSLRenewalFailure
	}
	if input.SecurityAlerts != nil {
		settings.SecurityAlerts = *input.SecurityAlerts
	}
	if input.UpdateAvailable != nil {
		settings.UpdateAvailable = *input.UpdateAvailable
	}
	return settings
}

func buildNotificationRetentionDays(input fileNotify) (int, error) {
	if input.RetentionDays == nil {
		return 30, nil
	}
	if *input.RetentionDays < 1 || *input.RetentionDays > 3650 {
		return 0, fmt.Errorf("notify.retention_days: must be between 1 and 3650")
	}
	return *input.RetentionDays, nil
}

func buildDiskLowNotificationConfig(input fileDiskLowNotify) (DiskLowNotificationConfig, error) {
	settings := DiskLowNotificationConfig{Enabled: true, ThresholdPercent: 85, Repeat: 24 * time.Hour}
	if input.Enabled != nil {
		settings.Enabled = *input.Enabled
	}
	if input.ThresholdPercent != nil {
		settings.ThresholdPercent = *input.ThresholdPercent
	}
	if input.Repeat != "" {
		repeat, err := time.ParseDuration(input.Repeat)
		if err != nil || repeat <= 0 {
			log.Printf("WARN: config: invalid notify.disk_low.repeat; using default 24h")
		} else {
			settings.Repeat = repeat
		}
	}
	if settings.ThresholdPercent < 1 || settings.ThresholdPercent > 100 {
		log.Printf("WARN: config: invalid notify.disk_low.threshold_percent; using default 85")
		settings.ThresholdPercent = 85
	}
	return settings, nil
}

func buildDatabaseErrorNotificationConfig(input fileDatabaseErrorNotify) (DatabaseErrorNotificationConfig, error) {
	settings := DatabaseErrorNotificationConfig{Enabled: true, Failures: 3, Repeat: 24 * time.Hour}
	if input.Enabled != nil {
		settings.Enabled = *input.Enabled
	}
	if input.Failures != nil {
		settings.Failures = *input.Failures
	}
	if input.Repeat != "" {
		repeat, err := time.ParseDuration(input.Repeat)
		if err != nil || repeat <= 0 {
			log.Printf("WARN: config: invalid notify.database_error.repeat; using default 24h")
		} else {
			settings.Repeat = repeat
		}
	}
	if settings.Failures < 1 {
		log.Printf("WARN: config: invalid notify.database_error.failures; using default 3")
		settings.Failures = 3
	}
	return settings, nil
}

func buildWebUINotificationConfig(input fileNotificationWebUI) WebUINotificationConfig {
	settings := WebUINotificationConfig{Position: "top-right", Duration: 3, WarningDuration: 5}
	switch input.Position {
	case "", "top-right":
	case "top-left", "bottom-right", "bottom-left":
		settings.Position = input.Position
	default:
		log.Printf("WARN: config: invalid server.notifications.webui.position; using default")
	}
	if input.Duration != nil {
		if *input.Duration < 0 {
			log.Printf("WARN: config: invalid server.notifications.webui.duration; using default")
		} else {
			settings.Duration = *input.Duration
		}
	}
	if input.WarningDuration != nil {
		if *input.WarningDuration < 0 {
			log.Printf("WARN: config: invalid server.notifications.webui.warning_duration; using default")
		} else {
			settings.WarningDuration = *input.WarningDuration
		}
	}
	return settings
}

// SetNotificationSettings validates and persists the server-wide event policy.
func SetNotificationSettings(settings NotificationConfig) error {
	if settings.SSLExpiringDays < 1 {
		return fmt.Errorf("server.notifications.ssl_expiring_days: value must be at least 1")
	}
	return persistNotificationSettings(settings)
}

func SetMetricsAdminSettings(settings MetricsAdminSettings) error {
	return persistAreaConfigs(areaConfigUpdate{
		filename: "server.yml",
		parents:  []string{"server", "metrics"},
		values: map[string]*yaml.Node{
			"enabled":         yamlScalar("!!bool", strconv.FormatBool(settings.Enabled)),
			"include_system":  yamlScalar("!!bool", strconv.FormatBool(settings.IncludeSystem)),
			"include_runtime": yamlScalar("!!bool", strconv.FormatBool(settings.IncludeRuntime)),
		},
		nestedValues: map[string]map[string]*yaml.Node{
			"root": {"enabled": yamlScalar("!!bool", strconv.FormatBool(settings.RootEnabled))},
			"auth": {"allow_unauthenticated": yamlScalar("!!bool", strconv.FormatBool(settings.AllowUnauthenticated))},
		},
	})
}

// SetRobotsConfig validates and persists the crawler path policy in web.yml.
func SetRobotsConfig(settings WebRobotsConfig) error {
	for _, group := range []struct {
		name  string
		rules *[]string
	}{{"allow", &settings.Allow}, {"deny", &settings.Deny}} {
		normalized := make([]string, 0, len(*group.rules))
		for index, rule := range *group.rules {
			rule = strings.TrimSpace(rule)
			if !strings.HasPrefix(rule, "/") || strings.ContainsAny(rule, "\r\n\t ") {
				return fmt.Errorf("web.robots.%s[%d]: must be an absolute path without whitespace", group.name, index)
			}
			normalized = append(normalized, rule)
		}
		*group.rules = normalized
	}

	return persistAreaConfig("web.yml", []string{"web", "robots"}, map[string]*yaml.Node{
		"allow": yamlStringSequence(settings.Allow),
		"deny":  yamlStringSequence(settings.Deny),
	})
}

func SetWebAnnouncementsConfig(settings WebAnnouncementsConfig) error {
	if len(settings.Messages) > 50 {
		return fmt.Errorf("web.announcements.messages may contain at most 50 entries")
	}
	file := fileWebAnnouncements{Enabled: settings.Enabled}
	for index, message := range settings.Messages {
		message.ID = strings.TrimSpace(message.ID)
		message.Type = strings.ToLower(strings.TrimSpace(message.Type))
		message.Title = strings.TrimSpace(message.Title)
		message.Message = strings.TrimSpace(message.Message)
		_, startOffset := message.Start.Zone()
		_, endOffset := message.End.Zone()
		if !announcementIDPattern.MatchString(message.ID) {
			return fmt.Errorf("web.announcements.messages[%d].id is invalid", index)
		}
		if message.Type != "info" && message.Type != "warning" && message.Type != "error" && message.Type != "success" {
			return fmt.Errorf("web.announcements.messages[%d].type is invalid", index)
		}
		if message.Title == "" || message.Message == "" {
			return fmt.Errorf("web.announcements.messages[%d] requires a title and message", index)
		}
		if startOffset != 0 || endOffset != 0 || !message.Start.Before(message.End) {
			return fmt.Errorf("web.announcements.messages[%d] requires an increasing UTC start and end", index)
		}
		file.Messages = append(file.Messages, fileAnnouncement{
			ID: message.ID, Type: message.Type, Title: message.Title, Message: message.Message,
			Start: message.Start.UTC().Format(time.RFC3339), End: message.End.UTC().Format(time.RFC3339), Dismissible: message.Dismissible,
		})
	}
	node, err := yamlNodeForValue(file)
	if err != nil {
		return fmt.Errorf("encode web announcements: %w", err)
	}
	values := make(map[string]*yaml.Node, len(node.Content)/2)
	for index := 0; index+1 < len(node.Content); index += 2 {
		values[node.Content[index].Value] = node.Content[index+1]
	}
	return persistAreaConfig("web.yml", []string{"web", "announcements"}, values)
}

func ValidateWebAdminSettings(settings WebAdminSettings) error {
	settings.CORS = strings.TrimSpace(settings.CORS)
	if len(settings.CORS) > 4096 {
		return fmt.Errorf("web.cors exceeds 4096 bytes")
	}
	if settings.CORS != "" && settings.CORS != "*" {
		origins := strings.Split(settings.CORS, ",")
		if len(origins) > 128 {
			return fmt.Errorf("web.cors may contain at most 128 origins")
		}
		for index, origin := range origins {
			origin = strings.TrimSpace(origin)
			parsed, err := url.Parse(origin)
			if err != nil || parsed.Host == "" || parsed.User != nil || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Path != "" || (parsed.Scheme != "http" && parsed.Scheme != "https") {
				return fmt.Errorf("web.cors origin %d must be an HTTP or HTTPS origin", index+1)
			}
		}
	} else if strings.Contains(settings.CORS, "*") && settings.CORS != "*" {
		return fmt.Errorf("web.cors wildcard must be the only origin")
	}
	if math.IsNaN(settings.ReportsSampleRate) || math.IsInf(settings.ReportsSampleRate, 0) || settings.ReportsSampleRate < 0 || settings.ReportsSampleRate > 1 {
		return fmt.Errorf("web.csp.reports_sample_rate must be between 0 and 1")
	}
	if settings.ReportsRatePerMinute < 1 || settings.ReportsRatePerMinute > 10000 {
		return fmt.Errorf("web.reports.rate_limit_per_minute must be between 1 and 10000")
	}
	if settings.ReportsIPBurst < 1 || settings.ReportsIPBurst > settings.ReportsRatePerMinute {
		return fmt.Errorf("web.reports.rate_limit_per_ip_burst must be between 1 and the per-minute limit")
	}
	return nil
}

func SetWebAdminSettings(settings WebAdminSettings) error {
	settings.CORS = strings.TrimSpace(settings.CORS)
	if err := ValidateWebAdminSettings(settings); err != nil {
		return err
	}
	return persistAreaConfigs(areaConfigUpdate{
		filename: "web.yml",
		parents:  []string{"web"},
		values:   map[string]*yaml.Node{"cors": yamlScalar("!!str", settings.CORS)},
		nestedValues: map[string]map[string]*yaml.Node{
			"headers": {
				"honor_sec_gpc": yamlScalar("!!bool", strconv.FormatBool(settings.HonorSecGPC)),
				"honor_dnt":     yamlScalar("!!bool", strconv.FormatBool(settings.HonorDNT)),
			},
			"csp": {"reports_sample_rate": yamlScalar("!!float", strconv.FormatFloat(settings.ReportsSampleRate, 'f', -1, 64))},
			"reports": {
				"rate_limit_per_minute":   yamlScalar("!!int", strconv.Itoa(settings.ReportsRatePerMinute)),
				"rate_limit_per_ip_burst": yamlScalar("!!int", strconv.Itoa(settings.ReportsIPBurst)),
			},
		},
	}, areaConfigUpdate{
		filename: "app.yml",
		parents:  []string{"server", "healthz", "root"},
		values:   map[string]*yaml.Node{"enabled": yamlScalar("!!bool", strconv.FormatBool(settings.HealthzRootEnabled))},
	})
}

// SetURLSettings validates and persists the URL detection policy and public origin.
func SetURLSettings(settings URLDetectionSettings, publicOrigin string) error {
	if settings.MinSamples < 1 {
		return fmt.Errorf("server.url_detection.min_samples: must be at least 1")
	}
	if settings.SampleWindow <= 0 {
		return fmt.Errorf("server.url_detection.sample_window: must be a positive duration")
	}
	publicOrigin = strings.TrimSpace(publicOrigin)
	if err := ValidatePublicOrigin(publicOrigin); err != nil {
		return fmt.Errorf("server.public_origin: %w", err)
	}
	return persistAreaConfigs(areaConfigUpdate{
		filename: "url.yml",
		parents:  []string{"server"},
		values:   map[string]*yaml.Node{"public_origin": yamlScalar("!!str", publicOrigin)},
		nestedValues: map[string]map[string]*yaml.Node{
			"url_detection": {
				"learning":      yamlScalar("!!bool", strconv.FormatBool(settings.Learning)),
				"min_samples":   yamlScalar("!!int", strconv.Itoa(settings.MinSamples)),
				"sample_window": yamlScalar("!!str", settings.SampleWindow.String()),
				"log_changes":   yamlScalar("!!bool", strconv.FormatBool(settings.LogChanges)),
				"live_reload":   yamlScalar("!!bool", strconv.FormatBool(settings.LiveReload)),
			},
		},
	})
}

// ValidatePublicOrigin enforces the origin-only URL setting contract.
func ValidatePublicOrigin(value string) error {
	if value == "" {
		return nil
	}
	parsed, err := url.Parse(value)
	if err != nil || parsed.Scheme == "" || parsed.Host == "" || parsed.User != nil || parsed.Path != "" || parsed.RawPath != "" || parsed.RawQuery != "" || parsed.Fragment != "" || parsed.Opaque != "" {
		return fmt.Errorf("must be an absolute origin without path, query, fragment, or user information")
	}
	scheme := strings.ToLower(parsed.Scheme)
	if scheme != "http" && scheme != "https" {
		return fmt.Errorf("must use HTTP or HTTPS")
	}
	host := strings.TrimSuffix(strings.ToLower(parsed.Hostname()), ".")
	if host == "" {
		return fmt.Errorf("must include a valid host")
	}
	if port := parsed.Port(); port != "" {
		portNumber, parseErr := strconv.Atoi(port)
		if parseErr != nil || portNumber < 1 || portNumber > 65535 {
			return fmt.Errorf("must use a valid port")
		}
	}
	overlay := strings.HasSuffix(host, ".onion") || strings.HasSuffix(host, ".i2p")
	local := overlay
	if overlay {
		if strings.ContainsAny(host, "/\\:@[]\r\n\t ") || len(host) > 253 {
			return fmt.Errorf("must include a valid overlay hostname")
		}
	} else if address, parseErr := netip.ParseAddr(host); parseErr == nil {
		local = local || address.IsLoopback() || address.IsPrivate() || address.IsLinkLocalUnicast()
		if !local {
			if interfaces, interfaceErr := net.InterfaceAddrs(); interfaceErr == nil {
				for _, iface := range interfaces {
					prefix, prefixErr := netip.ParsePrefix(iface.String())
					if prefixErr == nil && prefix.Addr().Unmap() == address.Unmap() {
						local = true
						break
					}
				}
			}
		}
		if !local {
			return fmt.Errorf("IP origins must be loopback, private, or assigned to this node")
		}
	} else if normalized, valid := urlresolve.NormalizeHostname(host, true); !valid || normalized != host {
		return fmt.Errorf("must include a valid hostname or IP address")
	}
	if scheme != "https" && !local {
		return fmt.Errorf("clearnet origins must use HTTPS")
	}
	return nil
}

// ValidateTracking enforces the provider-specific analytics configuration.
func ValidateTracking(settings TrackingConfig) error {
	settings.Type = strings.ToLower(strings.TrimSpace(settings.Type))
	settings.ID = strings.TrimSpace(settings.ID)
	settings.URL = strings.TrimSpace(settings.URL)
	if settings.Type == "" || settings.Type == "none" {
		if settings.ID != "" || settings.URL != "" {
			return fmt.Errorf("server.tracking.id and url must be empty when tracking is disabled")
		}
		return nil
	}
	urlRequired := false
	switch settings.Type {
	case "google":
		if !regexp.MustCompile(`^(UA-[0-9]+-[0-9]+|G-[A-Z0-9]+)$`).MatchString(settings.ID) {
			return fmt.Errorf("server.tracking.id must be a valid Google Analytics ID")
		}
	case "matomo", "piwik":
		if siteID, err := strconv.Atoi(settings.ID); err != nil || siteID < 1 {
			return fmt.Errorf("server.tracking.id must be a positive integer for %s", settings.Type)
		}
		urlRequired = true
	case "owa":
		if settings.ID == "" {
			return fmt.Errorf("server.tracking.id is required for owa")
		}
		urlRequired = true
	case "fathom", "plausible":
		if settings.ID == "" {
			return fmt.Errorf("server.tracking.id is required for %s", settings.Type)
		}
	case "umami":
		if !regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`).MatchString(settings.ID) {
			return fmt.Errorf("server.tracking.id must be a UUID for umami")
		}
		urlRequired = true
	case "simple":
		if settings.ID != "" || settings.URL != "" {
			return fmt.Errorf("server.tracking.id and url are unused for simple analytics")
		}
	case "cloudflare":
		if settings.ID == "" {
			return fmt.Errorf("server.tracking.id is required for cloudflare")
		}
	default:
		return fmt.Errorf("unknown server.tracking.type %q", settings.Type)
	}
	if urlRequired && settings.URL == "" {
		return fmt.Errorf("server.tracking.url is required for %s", settings.Type)
	}
	if settings.URL != "" {
		parsed, err := url.ParseRequestURI(settings.URL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" || parsed.RawQuery != "" {
			return fmt.Errorf("server.tracking.url must be an HTTPS origin or base path without credentials, query, or fragment")
		}
	}
	if settings.Type == "plausible" && !regexp.MustCompile(`^(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)(?:\.(?i:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?))+$`).MatchString(settings.ID) {
		return fmt.Errorf("server.tracking.id must be a valid domain for plausible")
	}
	return nil
}

// SetTrackingConfig validates and persists the canonical server.tracking block.
func SetTrackingConfig(settings TrackingConfig) error {
	settings.Type = strings.ToLower(strings.TrimSpace(settings.Type))
	settings.ID = strings.TrimSpace(settings.ID)
	settings.URL = strings.TrimRight(strings.TrimSpace(settings.URL), "/")
	if err := ValidateTracking(settings); err != nil {
		return err
	}
	return persistAreaConfig("privacy.yml", []string{"server", "tracking"}, map[string]*yaml.Node{
		"type": yamlScalar("!!str", settings.Type),
		"id":   yamlScalar("!!str", settings.ID),
		"url":  yamlScalar("!!str", settings.URL),
	})
}

func ValidatePrivacyConfig(settings PrivacyConfig) error {
	if utf8.RuneCountInString(settings.ConsentMessage) > 2000 || utf8.RuneCountInString(settings.ConsentMessageIfSold) > 2000 {
		return fmt.Errorf("server.privacy.consent messages must be at most 2000 characters")
	}
	if utf8.RuneCountInString(settings.ConsentPolicyText) > 80 {
		return fmt.Errorf("server.privacy.consent.policy.text must be at most 80 characters")
	}
	if utf8.RuneCountInString(settings.ConsentDeclineText) > 40 || utf8.RuneCountInString(settings.ConsentAcceptText) > 40 || utf8.RuneCountInString(settings.ConsentPreferencesText) > 40 {
		return fmt.Errorf("server.privacy.consent button and preferences labels must be at most 40 characters")
	}
	if !privacyPolicyVersionPattern.MatchString(settings.ConsentPolicyVersion) {
		return fmt.Errorf("server.privacy.consent.policy.version must be 1–32 characters from [A-Za-z0-9._-]")
	}
	if !privacyPolicyURLValid(settings.ConsentPolicyURL) {
		return fmt.Errorf("server.privacy.consent.policy.url must be a relative path or an HTTPS URL")
	}
	if utf8.RuneCountInString(settings.ConsentPolicyURL) > 2048 {
		return fmt.Errorf("server.privacy.consent.policy.url must be at most 2048 characters")
	}
	if utf8.RuneCountInString(settings.RetentionPeriod) > 2000 {
		return fmt.Errorf("server.privacy.retention.period must be at most 2000 characters")
	}
	if !settings.CookieEssential.Enabled {
		return fmt.Errorf("server.privacy.cookies.essential.enabled must always be true")
	}
	for key, category := range map[string]PrivacyCookieCategory{"preferences": settings.CookiePreferences, "analytics": settings.CookieAnalytics, "essential": settings.CookieEssential} {
		for field, value := range map[string]string{"description": category.Description, "description_suffix_not_sold": category.DescriptionSuffixNotSold, "description_suffix_sold": category.DescriptionSuffixSold} {
			if utf8.RuneCountInString(value) > 500 {
				return fmt.Errorf("server.privacy.cookies.%s.%s must be at most 500 characters", key, field)
			}
		}
	}
	if len(settings.DataSharing) > 20 {
		return fmt.Errorf("server.privacy.data.sharing must contain at most 20 entries")
	}
	for index, entry := range settings.DataSharing {
		if strings.TrimSpace(entry.Condition) == "" || strings.TrimSpace(entry.When) == "" || strings.TrimSpace(entry.Data) == "" {
			return fmt.Errorf("server.privacy.data.sharing[%d] requires condition, when, and data", index)
		}
		for field, value := range map[string]string{"condition": entry.Condition, "when": entry.When, "data": entry.Data} {
			if utf8.RuneCountInString(value) > 500 {
				return fmt.Errorf("server.privacy.data.sharing[%d].%s must be at most 500 characters", index, field)
			}
		}
	}
	if len(settings.ThirdPartyServices) > 50 {
		return fmt.Errorf("server.privacy.third_party.services must contain at most 50 entries")
	}
	for index, service := range settings.ThirdPartyServices {
		if strings.TrimSpace(service.Name) == "" || strings.TrimSpace(service.Purpose) == "" || strings.TrimSpace(service.DataSent) == "" {
			return fmt.Errorf("server.privacy.third_party.services[%d] requires name, purpose, and data_sent", index)
		}
		for field, value := range map[string]string{"name": service.Name, "purpose": service.Purpose, "data_sent": service.DataSent} {
			if utf8.RuneCountInString(value) > 200 {
				return fmt.Errorf("server.privacy.third_party.services[%d].%s must be at most 200 characters", index, field)
			}
		}
		if !privacyPolicyURLValid(service.PolicyURL) || !strings.HasPrefix(service.PolicyURL, "https://") || utf8.RuneCountInString(service.PolicyURL) > 2048 {
			return fmt.Errorf("server.privacy.third_party.services[%d].policy_url must be an HTTPS URL", index)
		}
	}
	return nil
}

func privacySharingNode(entries []PrivacyDataSharing) *yaml.Node {
	nodes := make([]*yaml.Node, 0, len(entries))
	for _, entry := range entries {
		nodes = append(nodes, yamlMapping(map[string]*yaml.Node{
			"condition": yamlScalar("!!str", entry.Condition),
			"when":      yamlScalar("!!str", entry.When),
			"data":      yamlScalar("!!str", entry.Data),
		}))
	}
	return yamlSequenceNodes(nodes)
}

func privacyCookieNode(category PrivacyCookieCategory) *yaml.Node {
	return yamlMapping(map[string]*yaml.Node{
		"enabled":                     yamlScalar("!!bool", strconv.FormatBool(category.Enabled)),
		"description":                 yamlScalar("!!str", category.Description),
		"description_suffix_not_sold": yamlScalar("!!str", category.DescriptionSuffixNotSold),
		"description_suffix_sold":     yamlScalar("!!str", category.DescriptionSuffixSold),
	})
}

func privacyThirdPartyNode(entries []PrivacyThirdPartyService) *yaml.Node {
	nodes := make([]*yaml.Node, 0, len(entries))
	for _, service := range entries {
		nodes = append(nodes, yamlMapping(map[string]*yaml.Node{
			"name":       yamlScalar("!!str", service.Name),
			"purpose":    yamlScalar("!!str", service.Purpose),
			"data_sent":  yamlScalar("!!str", service.DataSent),
			"policy_url": yamlScalar("!!str", service.PolicyURL),
		}))
	}
	return yamlSequenceNodes(nodes)
}

func SetPrivacyConfig(settings PrivacyConfig) error {
	settings.ConsentPolicyVersion = strings.TrimSpace(settings.ConsentPolicyVersion)
	settings.ConsentPolicyText = strings.TrimSpace(settings.ConsentPolicyText)
	settings.ConsentPolicyURL = strings.TrimSpace(settings.ConsentPolicyURL)
	settings.ConsentMessage = strings.TrimSpace(settings.ConsentMessage)
	settings.ConsentMessageIfSold = strings.TrimSpace(settings.ConsentMessageIfSold)
	settings.ConsentDeclineText = strings.TrimSpace(settings.ConsentDeclineText)
	settings.ConsentAcceptText = strings.TrimSpace(settings.ConsentAcceptText)
	settings.ConsentPreferencesText = strings.TrimSpace(settings.ConsentPreferencesText)
	if settings.ConsentPolicyVersion == "" {
		settings.ConsentPolicyVersion = "1"
	}
	if settings.ConsentPolicyURL == "" {
		settings.ConsentPolicyURL = "/server/privacy"
	}
	if err := ValidatePrivacyConfig(settings); err != nil {
		return err
	}
	return persistAreaConfigs(areaConfigUpdate{
		filename: "privacy.yml",
		parents:  []string{"server", "privacy"},
		values: map[string]*yaml.Node{
			"hash_report_ips": yamlScalar("!!bool", strconv.FormatBool(settings.HashReportIPs)),
		},
		nestedValues: map[string]map[string]*yaml.Node{
			"data": {
				"sold":             yamlScalar("!!bool", strconv.FormatBool(settings.DataSold)),
				"stored_on_server": yamlScalar("!!bool", strconv.FormatBool(settings.DataStoredOnServer)),
				"sharing":          privacySharingNode(settings.DataSharing),
			},
			"retention": {
				"period":             yamlScalar("!!str", settings.RetentionPeriod),
				"export_available":   yamlScalar("!!bool", strconv.FormatBool(settings.RetentionExportAvailable)),
				"deletion_available": yamlScalar("!!bool", strconv.FormatBool(settings.RetentionDeletionAvailable)),
			},
			"cookies": {
				"essential":   privacyCookieNode(settings.CookieEssential),
				"preferences": privacyCookieNode(settings.CookiePreferences),
				"analytics":   privacyCookieNode(settings.CookieAnalytics),
			},
			"third_party": {"services": privacyThirdPartyNode(settings.ThirdPartyServices)},
			"consent": {
				"show_until_acknowledged": yamlScalar("!!bool", strconv.FormatBool(settings.ConsentShowUntilAcknowledged)),
				"message":                 yamlScalar("!!str", settings.ConsentMessage),
				"message_if_sold":         yamlScalar("!!str", settings.ConsentMessageIfSold),
				"show_preferences":        yamlScalar("!!bool", strconv.FormatBool(settings.ConsentShowPreferences)),
				"preferences_text":        yamlScalar("!!str", settings.ConsentPreferencesText),
				"policy": yamlMapping(map[string]*yaml.Node{
					"version": yamlScalar("!!str", settings.ConsentPolicyVersion),
					"text":    yamlScalar("!!str", settings.ConsentPolicyText),
					"url":     yamlScalar("!!str", settings.ConsentPolicyURL),
				}),
				"buttons": yamlMapping(map[string]*yaml.Node{
					"decline": yamlScalar("!!str", settings.ConsentDeclineText),
					"accept":  yamlScalar("!!str", settings.ConsentAcceptText),
				}),
			},
		},
	})
}

// SetSecurityTxtSettings persists the public reporting URL, security contact,
// and RFC 9116 expiry in their authoritative area files.
func SetSecurityTxtSettings(reportURL, email, expiresDate string) error {
	return setSecurityTxtSettings(reportURL, email, expiresDate, nil)
}

// SetSecurityTxtSettingsWithKeyservers persists security.txt fields and the
// configured PGP publication hosts in their authoritative area files.
func SetSecurityTxtSettingsWithKeyservers(reportURL, email, expiresDate string, keyservers []string) error {
	normalized, err := normalizeKeyserverHosts(keyservers)
	if err != nil {
		return err
	}
	return setSecurityTxtSettings(reportURL, email, expiresDate, normalized)
}

func setSecurityTxtSettings(reportURL, email, expiresDate string, keyservers []string) error {
	reportURL = strings.TrimSpace(reportURL)
	email = strings.TrimSpace(email)
	expiresDate = strings.TrimSpace(expiresDate)
	expiry, err := time.Parse(time.RFC3339, expiresDate)
	if err != nil {
		expiry, err = time.Parse("2006-01-02", expiresDate)
	}
	if err != nil || !expiry.After(time.Now().UTC()) {
		return fmt.Errorf("web.security.expires must be a future date")
	}
	if reportURL != "" {
		parsed, err := url.ParseRequestURI(reportURL)
		if err != nil || parsed.Scheme != "https" || parsed.Host == "" || parsed.User != nil || parsed.Fragment != "" {
			return fmt.Errorf("web.security.report_url must be an HTTPS URL without user information or a fragment")
		}
	}
	if email != "" {
		parsed, err := mail.ParseAddress(email)
		if err != nil || parsed.Address != email {
			return fmt.Errorf("server.contact.security.email must be a valid email address")
		}
	}
	values := map[string]*yaml.Node{
		"report_url": yamlScalar("!!str", reportURL),
		"expires":    yamlScalar("!!str", expiry.UTC().Format(time.RFC3339)),
	}
	if keyservers != nil {
		items := make([]*yaml.Node, 0, len(keyservers))
		for _, host := range keyservers {
			items = append(items, yamlScalar("!!str", host))
		}
		values["keyservers"] = yamlSequenceNodes(items)
	}
	return persistAreaConfigs(
		areaConfigUpdate{filename: "web.yml", parents: []string{"web", "security"}, values: values},
		areaConfigUpdate{filename: "contact.yml", parents: []string{"server", "contact", "security"}, values: map[string]*yaml.Node{
			"email": yamlScalar("!!str", email),
		}},
	)
}

func normalizeKeyserverHosts(hosts []string) ([]string, error) {
	if hosts == nil {
		return nil, nil
	}
	result := make([]string, 0, len(hosts))
	seen := make(map[string]struct{}, len(hosts))
	for index, host := range hosts {
		host = strings.TrimSpace(host)
		if host == "" {
			continue
		}
		if strings.ContainsAny(host, ":/@?#\\") || net.ParseIP(host) != nil {
			return nil, fmt.Errorf("web.security.keyservers entry %d must be a bare public host name", index+1)
		}
		normalized, valid := urlresolve.NormalizeHostname(host, false)
		if !valid {
			return nil, fmt.Errorf("web.security.keyservers entry %d is not a valid host name", index+1)
		}
		if _, duplicate := seen[normalized]; duplicate {
			return nil, fmt.Errorf("web.security.keyservers contains duplicate host %q", normalized)
		}
		seen[normalized] = struct{}{}
		result = append(result, normalized)
	}
	return result, nil
}

// ValidateAndNormalizeKeyserverHosts checks the stored host-only keyserver list.
func ValidateAndNormalizeKeyserverHosts(hosts []string) ([]string, error) {
	return normalizeKeyserverHosts(hosts)
}

func SetSecurityPolicy(markdown string) error {
	if len(markdown) > 65536 || !utf8.ValidString(markdown) {
		return fmt.Errorf("web.security.policy must be valid UTF-8 and at most 65536 bytes")
	}
	return persistAreaConfig("server.yml", []string{"web", "security"}, map[string]*yaml.Node{
		"policy": yamlScalar("!!str", markdown),
	})
}

func persistAreaConfig(filename string, parents []string, values map[string]*yaml.Node) error {
	return persistAreaConfigs(areaConfigUpdate{filename: filename, parents: parents, values: values})
}

type areaConfigUpdate struct {
	filename       string
	parents        []string
	values         map[string]*yaml.Node
	topLevelValues map[string]*yaml.Node
	nestedValues   map[string]map[string]*yaml.Node
}

type preparedAreaConfig struct {
	path    string
	data    []byte
	oldData []byte
	existed bool
}

func persistAreaConfigs(updates ...areaConfigUpdate) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	directory := paths.ConfigDropInDir()
	if info, err := os.Lstat(directory); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
		return fmt.Errorf("config drop-in path is not a directory: %s", directory)
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect config drop-in directory: %w", err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create config drop-in directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("secure config drop-in directory: %w", err)
	}
	prepared := make([]preparedAreaConfig, 0, len(updates))
	seen := make(map[string]struct{}, len(updates))
	for _, update := range updates {
		filename := update.filename
		if filepath.Base(filename) != filename || filename == "." || filename == ".." {
			return fmt.Errorf("invalid configuration area filename")
		}
		if _, duplicate := seen[filename]; duplicate {
			return fmt.Errorf("duplicate configuration area update: %s", filename)
		}
		seen[filename] = struct{}{}
		path := filepath.Join(directory, filename)
		var oldData []byte
		info, err := os.Lstat(path)
		existed := err == nil
		if existed && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
			return fmt.Errorf("config drop-in is not a regular file: %s", filename)
		}
		if err != nil && !os.IsNotExist(err) {
			return fmt.Errorf("inspect config drop-in %s: %w", filename, err)
		}
		root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
		if existed {
			oldData, err = os.ReadFile(path)
			if err != nil {
				return fmt.Errorf("read config drop-in %s: %w", filename, err)
			}
			if err := yaml.Unmarshal(oldData, root); err != nil {
				return fmt.Errorf("parse config drop-in %s: %w", filename, err)
			}
		}
		if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
			return fmt.Errorf("config drop-in %s must contain a YAML mapping", filename)
		}
		for key, value := range update.topLevelValues {
			setYAMLMappingValue(root.Content[0], key, value)
		}
		target := root.Content[0]
		for _, key := range update.parents {
			if existing := yamlMappingExistingChild(target, key); existing != nil && existing.Kind != yaml.MappingNode {
				return fmt.Errorf("config drop-in %s has a non-mapping %s section", filename, key)
			}
			target = yamlMappingChild(target, key)
		}
		for key, value := range update.values {
			setYAMLMappingValue(target, key, value)
		}
		for section, values := range update.nestedValues {
			if existing := yamlMappingExistingChild(target, section); existing != nil && existing.Kind != yaml.MappingNode {
				return fmt.Errorf("config drop-in %s has a non-mapping %s section", filename, section)
			}
			nested := yamlMappingChild(target, section)
			for key, value := range values {
				setYAMLMappingValue(nested, key, value)
			}
		}
		data, err := yaml.Marshal(root)
		if err != nil {
			return fmt.Errorf("encode config drop-in %s: %w", filename, err)
		}
		prepared = append(prepared, preparedAreaConfig{path: path, data: data, oldData: oldData, existed: existed})
	}
	sort.Slice(prepared, func(i, j int) bool { return prepared[i].path < prepared[j].path })
	for index, update := range prepared {
		if err := writeConfigFileAtomic(update.path, update.data); err != nil {
			rollbackErrs := []error{fmt.Errorf("write config drop-in: %w", err)}
			for rollbackIndex := index; rollbackIndex >= 0; rollbackIndex-- {
				previous := prepared[rollbackIndex]
				if previous.existed {
					if restoreErr := writeConfigFileAtomic(previous.path, previous.oldData); restoreErr != nil {
						rollbackErrs = append(rollbackErrs, fmt.Errorf("restore config drop-in %s: %w", filepath.Base(previous.path), restoreErr))
					}
				} else if removeErr := os.Remove(previous.path); removeErr != nil && !os.IsNotExist(removeErr) {
					rollbackErrs = append(rollbackErrs, fmt.Errorf("remove new config drop-in %s: %w", filepath.Base(previous.path), removeErr))
				}
			}
			return errors.Join(rollbackErrs...)
		}
	}
	return nil
}

func persistNotificationSettings(settings NotificationConfig) error {
	encoded, err := yaml.Marshal(settings)
	if err != nil {
		return fmt.Errorf("encode server.notifications: %w", err)
	}
	var values yaml.Node
	if err := yaml.Unmarshal(encoded, &values); err != nil || len(values.Content) == 0 || values.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("encode server.notifications: expected a YAML mapping")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	directory := paths.ConfigDropInDir()
	if info, err := os.Lstat(directory); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
		return fmt.Errorf("config drop-in path is not a directory: %s", directory)
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect config drop-in directory: %w", err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create config drop-in directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("secure config drop-in directory: %w", err)
	}
	path := filepath.Join(directory, "notifications.yml")
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return fmt.Errorf("notification config drop-in is not a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect notification config drop-in: %w", err)
	}
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse notification config drop-in: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read notification config drop-in: %w", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("notification config drop-in must contain a YAML mapping")
	}
	notifications := yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "notifications")
	for index := 0; index+1 < len(values.Content[0].Content); index += 2 {
		setYAMLMappingValue(notifications, values.Content[0].Content[index].Value, values.Content[0].Content[index+1])
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode notification config drop-in: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

func buildTorConfig(input fileTor) TorConfig {
	defaults := DefaultTorConfig()
	value := TorConfig{
		Enabled: defaults.Enabled,
		Binary:  strings.TrimSpace(input.Binary), ContactEmail: strings.TrimSpace(input.ContactEmail),
		MaxCircuits: input.MaxCircuits, StartupTimeout: input.StartupTimeout,
		CircuitTimeout: input.CircuitTimeout, BootstrapTimeout: input.BootstrapTimeout,
		MaxStreamsPerCircuit: input.MaxStreamsPerCircuit, BandwidthRate: strings.TrimSpace(input.BandwidthRate),
		BandwidthBurst: strings.TrimSpace(input.BandwidthBurst), MaxMonthlyBandwidth: strings.TrimSpace(input.MaxMonthlyBandwidth),
		NumIntroPoints: input.NumIntroPoints, VirtualPort: input.VirtualPort,
	}
	if input.Enabled != nil {
		value.Enabled = *input.Enabled
	}
	if input.Expose != nil {
		value.Expose = *input.Expose
	}
	if input.UseNetwork != nil {
		value.UseNetwork = *input.UseNetwork
	}
	if input.AllowUserPreference != nil {
		value.AllowUserPreference = *input.AllowUserPreference
	} else {
		value.AllowUserPreference = defaults.AllowUserPreference
	}
	if input.SafeLogging != nil {
		value.SafeLogging = *input.SafeLogging
	} else {
		value.SafeLogging = defaults.SafeLogging
	}
	if input.CloseCircuitOnStreamLimit != nil {
		value.CloseCircuitOnStreamLimit = *input.CloseCircuitOnStreamLimit
	} else {
		value.CloseCircuitOnStreamLimit = defaults.CloseCircuitOnStreamLimit
	}
	defaultInt := func(v, fallback int, key string) int {
		if v == 0 {
			return fallback
		}
		return v
	}
	value.MaxCircuits = defaultInt(value.MaxCircuits, defaults.MaxCircuits, "max_circuits")
	value.StartupTimeout = defaultInt(value.StartupTimeout, defaults.StartupTimeout, "startup_timeout")
	value.CircuitTimeout = defaultInt(value.CircuitTimeout, defaults.CircuitTimeout, "circuit_timeout")
	value.BootstrapTimeout = defaultInt(value.BootstrapTimeout, defaults.BootstrapTimeout, "bootstrap_timeout")
	value.MaxStreamsPerCircuit = defaultInt(value.MaxStreamsPerCircuit, defaults.MaxStreamsPerCircuit, "max_streams_per_circuit")
	value.NumIntroPoints = defaultInt(value.NumIntroPoints, defaults.NumIntroPoints, "num_intro_points")
	value.VirtualPort = defaultInt(value.VirtualPort, defaults.VirtualPort, "virtual_port")
	defaultString := func(v, fallback string) string {
		if v == "" {
			return fallback
		}
		return v
	}
	value.BandwidthRate = defaultString(value.BandwidthRate, defaults.BandwidthRate)
	value.BandwidthBurst = defaultString(value.BandwidthBurst, defaults.BandwidthBurst)
	value.MaxMonthlyBandwidth = defaultString(value.MaxMonthlyBandwidth, defaults.MaxMonthlyBandwidth)
	for _, field := range []struct {
		key      string
		value    *int
		min, max int
	}{
		{"max_circuits", &value.MaxCircuits, 1, 128}, {"startup_timeout", &value.StartupTimeout, 10, 300},
		{"circuit_timeout", &value.CircuitTimeout, 10, 300}, {"bootstrap_timeout", &value.BootstrapTimeout, 30, 600},
		{"max_streams_per_circuit", &value.MaxStreamsPerCircuit, 10, 500}, {"num_intro_points", &value.NumIntroPoints, 3, 10},
		{"virtual_port", &value.VirtualPort, 1, 65535},
	} {
		if *field.value < field.min || *field.value > field.max {
			log.Printf("WARN: config: invalid server.tor.%s; using default", field.key)
			*field.value = torDefaultInt(defaults, field.key)
		}
	}
	if !validBandwidth(value.BandwidthRate, "KB", "MB") {
		log.Printf("WARN: config: invalid server.tor.bandwidth_rate; using default")
		value.BandwidthRate = defaults.BandwidthRate
	}
	if !validBandwidth(value.BandwidthBurst, "KB", "MB") {
		log.Printf("WARN: config: invalid server.tor.bandwidth_burst; using default")
		value.BandwidthBurst = defaults.BandwidthBurst
	}
	if !bandwidthAtLeast(value.BandwidthBurst, value.BandwidthRate) {
		log.Printf("WARN: config: invalid server.tor.bandwidth_burst; using default")
		value.BandwidthBurst = defaults.BandwidthBurst
	}
	if !validBandwidth(value.MaxMonthlyBandwidth, "GB", "TB") && value.MaxMonthlyBandwidth != "unlimited" {
		log.Printf("WARN: config: invalid server.tor.max_monthly_bandwidth; using default")
		value.MaxMonthlyBandwidth = defaults.MaxMonthlyBandwidth
	}
	if value.ContactEmail != "" {
		if _, err := mail.ParseAddress(value.ContactEmail); err != nil {
			log.Printf("WARN: config: invalid server.tor.contact_email; using default")
			value.ContactEmail = defaults.ContactEmail
		}
	}
	return value
}

func torDefaultInt(defaults TorConfig, key string) int {
	switch key {
	case "max_circuits":
		return defaults.MaxCircuits
	case "startup_timeout":
		return defaults.StartupTimeout
	case "circuit_timeout":
		return defaults.CircuitTimeout
	case "bootstrap_timeout":
		return defaults.BootstrapTimeout
	case "max_streams_per_circuit":
		return defaults.MaxStreamsPerCircuit
	case "num_intro_points":
		return defaults.NumIntroPoints
	case "virtual_port":
		return defaults.VirtualPort
	default:
		return 0
	}
}

func validBandwidth(value string, units ...string) bool {
	fields := strings.Fields(strings.ToUpper(strings.TrimSpace(value)))
	if len(fields) != 2 {
		return false
	}
	amount, err := strconv.ParseUint(fields[0], 10, 64)
	if err != nil || amount == 0 {
		return false
	}
	for _, unit := range units {
		if fields[1] == unit {
			return true
		}
	}
	return false
}

func bandwidthAtLeast(value, minimum string) bool {
	toKB := func(raw string) (uint64, bool) {
		fields := strings.Fields(strings.ToUpper(strings.TrimSpace(raw)))
		if len(fields) != 2 {
			return 0, false
		}
		n, err := strconv.ParseUint(fields[0], 10, 64)
		if err != nil {
			return 0, false
		}
		if fields[1] == "MB" {
			if n > ^uint64(0)/1024 {
				return 0, false
			}
			n *= 1024
		} else if fields[1] != "KB" {
			return 0, false
		}
		return n, true
	}
	a, aok := toKB(value)
	b, bok := toKB(minimum)
	return aok && bok && a >= b
}

func buildI2PConfig(input fileI2P) I2PConfig {
	defaults := DefaultI2PConfig()
	value := I2PConfig{
		Expose: input.Expose, Binary: strings.TrimSpace(input.Binary), SAMAddress: strings.TrimSpace(input.SAMAddress),
		VirtualPort:      configInt(input.VirtualPort, defaults.VirtualPort),
		InboundLength:    configInt(input.InboundLength, defaults.InboundLength),
		OutboundLength:   configInt(input.OutboundLength, defaults.OutboundLength),
		InboundQuantity:  configInt(input.InboundQuantity, defaults.InboundQuantity),
		OutboundQuantity: configInt(input.OutboundQuantity, defaults.OutboundQuantity),
		SignatureType:    configInt(input.SignatureType, defaults.SignatureType),
		BootstrapTimeout: configInt(input.BootstrapTimeout, defaults.BootstrapTimeout),
	}
	if input.Enabled != nil {
		value.Enabled = *input.Enabled
	} else {
		value.Enabled = defaults.Enabled
	}
	value.SAMAddress = strings.TrimSpace(value.SAMAddress)
	if value.SAMAddress == "" {
		value.SAMAddress = defaults.SAMAddress
	}
	fields := []struct {
		key      string
		value    *int
		min, max int
		fallback int
	}{
		{"virtual_port", &value.VirtualPort, 1, 65535, defaults.VirtualPort},
		{"inbound_length", &value.InboundLength, 0, 7, defaults.InboundLength},
		{"outbound_length", &value.OutboundLength, 0, 7, defaults.OutboundLength},
		{"inbound_quantity", &value.InboundQuantity, 1, 16, defaults.InboundQuantity},
		{"outbound_quantity", &value.OutboundQuantity, 1, 16, defaults.OutboundQuantity},
		{"bootstrap_timeout", &value.BootstrapTimeout, 30, 600, defaults.BootstrapTimeout},
	}
	for _, field := range fields {
		if *field.value < field.min || *field.value > field.max {
			log.Printf("WARN: config: invalid server.i2p.%s; using default", field.key)
			*field.value = field.fallback
		}
	}
	if value.SignatureType != 0 && value.SignatureType != 7 {
		log.Printf("WARN: config: invalid server.i2p.signature_type; using default")
		value.SignatureType = defaults.SignatureType
	}
	if value.SAMAddress != "" {
		if host, portText, err := net.SplitHostPort(value.SAMAddress); err != nil || host == "" || !validTCPPort(portText) {
			log.Printf("WARN: config: invalid server.i2p.sam_address; using default")
			value.SAMAddress = defaults.SAMAddress
		}
	}
	return value
}

func configInt(value *int, fallback int) int {
	if value == nil {
		return fallback
	}
	return *value
}

func validTCPPort(value string) bool {
	port, err := strconv.Atoi(value)
	return err == nil && port >= 1 && port <= 65535
}

func buildIPBlockConfig(input fileIPBlock) (IPBlockConfig, error) {
	enabled, escalation := true, true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	if input.Escalation != nil {
		escalation = *input.Escalation
	}
	firstDuration, maxDuration := time.Hour, 7*24*time.Hour
	for _, item := range []struct {
		raw    string
		target *time.Duration
		name   string
	}{
		{input.FirstDuration, &firstDuration, "first_duration"},
		{input.MaxDuration, &maxDuration, "max_duration"},
	} {
		if strings.TrimSpace(item.raw) == "" {
			continue
		}
		parsed, err := time.ParseDuration(strings.TrimSpace(item.raw))
		if err != nil || parsed <= 0 || parsed > 365*24*time.Hour {
			return IPBlockConfig{}, fmt.Errorf("server.security.ip_block.%s: duration must be positive and no longer than 365 days", item.name)
		}
		*item.target = parsed
	}
	if maxDuration < firstDuration {
		return IPBlockConfig{}, fmt.Errorf("server.security.ip_block.max_duration: must be at least first_duration")
	}
	return IPBlockConfig{Enabled: enabled, Escalation: escalation, FirstDuration: firstDuration, MaxDuration: maxDuration}, nil
}

func buildRateLimitConfig(input fileRateLimit) (RateLimitConfig, error) {
	result := RateLimitConfig{
		Read:         RateLimitClassConfig{Requests: 120, Window: time.Minute},
		Write:        RateLimitClassConfig{Requests: 10, Window: time.Minute},
		Health:       RateLimitClassConfig{Requests: 120, Window: time.Minute},
		Strict:       RateLimitClassConfig{Requests: 10, Window: 900 * time.Second},
		AuthFailures: AuthFailuresRateLimitConfig{Requests: 5, Window: 900 * time.Second, PrefixRequests: 20, GlobalRequests: 1000},
		FileUpload:   RateLimitClassConfig{Requests: 10, Window: time.Hour},
		GlobalBurst:  configInt(input.GlobalBurst, 240),
	}
	if result.GlobalBurst < 1 || result.GlobalBurst > 1_000_000 {
		return RateLimitConfig{}, fmt.Errorf("limit.global_burst: must be between 1 and 1000000")
	}
	for _, item := range []struct {
		name   string
		input  fileRateLimitClass
		target *RateLimitClassConfig
	}{
		{"read", input.Read, &result.Read},
		{"write", input.Write, &result.Write},
		{"health", input.Health, &result.Health},
		{"strict", input.Strict, &result.Strict},
		{"file_upload", input.FileUpload, &result.FileUpload},
	} {
		if item.input.Requests != nil {
			if *item.input.Requests < 1 || *item.input.Requests > 1_000_000 {
				return RateLimitConfig{}, fmt.Errorf("limit.%s.requests: must be between 1 and 1000000", item.name)
			}
			item.target.Requests = *item.input.Requests
		}
		if item.input.Window != nil {
			if *item.input.Window < 1 || *item.input.Window > 86_400 {
				return RateLimitConfig{}, fmt.Errorf("limit.%s.window: must be between 1 and 86400 seconds", item.name)
			}
			item.target.Window = time.Duration(*item.input.Window) * time.Second
		}
	}
	auth := input.AuthFailures
	for _, item := range []struct {
		name   string
		value  *int
		target *int
	}{{"requests", auth.Requests, &result.AuthFailures.Requests}, {"prefix_requests", auth.PrefixRequests, &result.AuthFailures.PrefixRequests}, {"global_requests", auth.GlobalRequests, &result.AuthFailures.GlobalRequests}} {
		if item.value != nil {
			if *item.value < 1 || *item.value > 1_000_000 {
				return RateLimitConfig{}, fmt.Errorf("limit.auth_failures.%s: must be between 1 and 1000000", item.name)
			}
			*item.target = *item.value
		}
	}
	if auth.Window != nil {
		if *auth.Window < 1 || *auth.Window > 86_400 {
			return RateLimitConfig{}, fmt.Errorf("limit.auth_failures.window: must be between 1 and 86400 seconds")
		}
		result.AuthFailures.Window = time.Duration(*auth.Window) * time.Second
	}
	return result, nil
}

// SaveRateLimitConfig validates and atomically persists request-rate policy.
func SaveRateLimitConfig(settings RateLimitConfig) error {
	applyRateLimitDefaults(&settings)
	for _, duration := range []time.Duration{settings.Read.Window, settings.Write.Window, settings.Health.Window, settings.Strict.Window, settings.AuthFailures.Window, settings.FileUpload.Window} {
		if duration%time.Second != 0 {
			return fmt.Errorf("limit window: must be an integer number of seconds")
		}
	}
	seconds := func(duration time.Duration) string {
		return strconv.FormatInt(int64(duration/time.Second), 10)
	}
	input := fileRateLimit{
		Read:         fileRateLimitClass{Requests: rateLimitIntPointer(settings.Read.Requests), Window: rateLimitIntPointer(int(settings.Read.Window / time.Second))},
		Write:        fileRateLimitClass{Requests: rateLimitIntPointer(settings.Write.Requests), Window: rateLimitIntPointer(int(settings.Write.Window / time.Second))},
		Health:       fileRateLimitClass{Requests: rateLimitIntPointer(settings.Health.Requests), Window: rateLimitIntPointer(int(settings.Health.Window / time.Second))},
		Strict:       fileRateLimitClass{Requests: rateLimitIntPointer(settings.Strict.Requests), Window: rateLimitIntPointer(int(settings.Strict.Window / time.Second))},
		AuthFailures: fileAuthFailuresRateLimit{Requests: rateLimitIntPointer(settings.AuthFailures.Requests), Window: rateLimitIntPointer(int(settings.AuthFailures.Window / time.Second)), PrefixRequests: rateLimitIntPointer(settings.AuthFailures.PrefixRequests), GlobalRequests: rateLimitIntPointer(settings.AuthFailures.GlobalRequests)},
		FileUpload:   fileRateLimitClass{Requests: rateLimitIntPointer(settings.FileUpload.Requests), Window: rateLimitIntPointer(int(settings.FileUpload.Window / time.Second))},
		GlobalBurst:  rateLimitIntPointer(settings.GlobalBurst),
	}
	validated, err := buildRateLimitConfig(input)
	if err != nil {
		return err
	}
	classNode := func(policy RateLimitClassConfig) *yaml.Node {
		return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
			yamlScalar("!!str", "requests"), yamlScalar("!!int", strconv.Itoa(policy.Requests)),
			yamlScalar("!!str", "window"), yamlScalar("!!int", seconds(policy.Window)),
		}}
	}
	rateLimit := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		yamlScalar("!!str", "read"), classNode(validated.Read),
		yamlScalar("!!str", "write"), classNode(validated.Write),
		yamlScalar("!!str", "health"), classNode(validated.Health),
		yamlScalar("!!str", "strict"), classNode(validated.Strict),
		yamlScalar("!!str", "auth_failures"), authFailureNode(validated.AuthFailures),
		yamlScalar("!!str", "file_upload"), classNode(validated.FileUpload),
		yamlScalar("!!str", "global_burst"), yamlScalar("!!int", strconv.Itoa(validated.GlobalBurst)),
	}}
	return persistTopLevelSettings(map[string]*yaml.Node{"limit": rateLimit})
}

func applyRateLimitDefaults(settings *RateLimitConfig) {
	defaults, _ := buildRateLimitConfig(fileRateLimit{})
	if settings.Strict == (RateLimitClassConfig{}) {
		settings.Strict = defaults.Strict
	}
	if settings.AuthFailures == (AuthFailuresRateLimitConfig{}) {
		settings.AuthFailures = defaults.AuthFailures
	}
	if settings.FileUpload == (RateLimitClassConfig{}) {
		settings.FileUpload = defaults.FileUpload
	}
}

func authFailureNode(policy AuthFailuresRateLimitConfig) *yaml.Node {
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		yamlScalar("!!str", "requests"), yamlScalar("!!int", strconv.Itoa(policy.Requests)),
		yamlScalar("!!str", "window"), yamlScalar("!!int", strconv.FormatInt(int64(policy.Window/time.Second), 10)),
		yamlScalar("!!str", "prefix_requests"), yamlScalar("!!int", strconv.Itoa(policy.PrefixRequests)),
		yamlScalar("!!str", "global_requests"), yamlScalar("!!int", strconv.Itoa(policy.GlobalRequests)),
	}}
}

func rateLimitYAMLNode(policy RateLimitConfig) *yaml.Node {
	classNode := func(value RateLimitClassConfig) *yaml.Node {
		return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
			yamlScalar("!!str", "requests"), yamlScalar("!!int", strconv.Itoa(value.Requests)),
			yamlScalar("!!str", "window"), yamlScalar("!!int", strconv.FormatInt(int64(value.Window/time.Second), 10)),
		}}
	}
	return &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
		yamlScalar("!!str", "read"), classNode(policy.Read),
		yamlScalar("!!str", "write"), classNode(policy.Write),
		yamlScalar("!!str", "health"), classNode(policy.Health),
		yamlScalar("!!str", "strict"), classNode(policy.Strict),
		yamlScalar("!!str", "auth_failures"), authFailureNode(policy.AuthFailures),
		yamlScalar("!!str", "file_upload"), classNode(policy.FileUpload),
		yamlScalar("!!str", "global_burst"), yamlScalar("!!int", strconv.Itoa(policy.GlobalBurst)),
	}}
}

func mergeRateLimitInputs(inputs ...fileRateLimit) fileRateLimit {
	var result fileRateLimit
	for _, input := range inputs {
		mergeClass := func(target *fileRateLimitClass, source fileRateLimitClass) {
			if source.Requests != nil {
				target.Requests = source.Requests
			}
			if source.Window != nil {
				target.Window = source.Window
			}
		}
		mergeClass(&result.Read, input.Read)
		mergeClass(&result.Write, input.Write)
		mergeClass(&result.Health, input.Health)
		mergeClass(&result.Strict, input.Strict)
		mergeClass(&result.FileUpload, input.FileUpload)
		if input.GlobalBurst != nil {
			result.GlobalBurst = input.GlobalBurst
		}
		if input.AuthFailures.Requests != nil {
			result.AuthFailures.Requests = input.AuthFailures.Requests
		}
		if input.AuthFailures.Window != nil {
			result.AuthFailures.Window = input.AuthFailures.Window
		}
		if input.AuthFailures.PrefixRequests != nil {
			result.AuthFailures.PrefixRequests = input.AuthFailures.PrefixRequests
		}
		if input.AuthFailures.GlobalRequests != nil {
			result.AuthFailures.GlobalRequests = input.AuthFailures.GlobalRequests
		}
	}
	return result
}

func rateLimitIntPointer(value int) *int { return &value }

func buildMaintenanceConfig(input fileMaintenance) (MaintenanceConfig, error) {
	retryInterval := 30 * time.Second
	if value := strings.TrimSpace(input.SelfHealing.RetryInterval); value != "" {
		parsed, err := time.ParseDuration(value)
		if err != nil || parsed < time.Second {
			return MaintenanceConfig{}, fmt.Errorf("server.maintenance.self_healing.retry_interval: must be a duration of at least 1s")
		}
		retryInterval = parsed
	}
	if input.SelfHealing.MaxAttempts < 0 {
		return MaintenanceConfig{}, fmt.Errorf("server.maintenance.self_healing.max_attempts: must be zero or greater")
	}
	diskThreshold := input.Cleanup.DiskThreshold
	if diskThreshold == 0 {
		diskThreshold = 90
	}
	if diskThreshold < 1 || diskThreshold > 100 {
		return MaintenanceConfig{}, fmt.Errorf("server.maintenance.cleanup.disk_threshold: must be between 1 and 100")
	}
	logRetentionDays := input.Cleanup.LogRetentionDays
	if logRetentionDays == 0 {
		logRetentionDays = 7
	}
	if logRetentionDays < 1 {
		return MaintenanceConfig{}, fmt.Errorf("server.maintenance.cleanup.log_retention_days: must be at least 1")
	}
	notifyOnEnter, notifyOnExit := true, true
	if input.Notify.OnEnter != nil {
		notifyOnEnter = *input.Notify.OnEnter
	}
	if input.Notify.OnExit != nil {
		notifyOnExit = *input.Notify.OnExit
	}
	return MaintenanceConfig{
		RetryInterval: retryInterval, MaxAttempts: input.SelfHealing.MaxAttempts,
		DiskThreshold: diskThreshold, LogRetentionDays: logRetentionDays,
		NotifyOnEnter: notifyOnEnter, NotifyOnExit: notifyOnExit,
	}, nil
}

func buildRestoreConfig(input fileRestore) RestoreConfig {
	defaults := RestoreConfig{
		MaxArchiveSize:  20_000_000_000,
		MaxExpandedSize: 50_000_000_000,
		MaxFiles:        1_000_000,
		MaxPathLength:   4096,
	}
	if value, err := parseRestoreSize(string(input.MaxArchiveSize)); err == nil {
		defaults.MaxArchiveSize = value
	} else if strings.TrimSpace(string(input.MaxArchiveSize)) != "" {
		log.Printf("WARN: invalid server.restore.max_archive_size; using default")
	}
	if value, err := parseRestoreSize(string(input.MaxExpandedSize)); err == nil {
		defaults.MaxExpandedSize = value
	} else if strings.TrimSpace(string(input.MaxExpandedSize)) != "" {
		log.Printf("WARN: invalid server.restore.max_expanded_size; using default")
	}
	if input.MaxFiles != nil && *input.MaxFiles > 0 {
		defaults.MaxFiles = *input.MaxFiles
	} else if input.MaxFiles != nil {
		log.Printf("WARN: invalid server.restore.max_files; using default")
	}
	if input.MaxPathLength != nil && *input.MaxPathLength > 0 {
		defaults.MaxPathLength = *input.MaxPathLength
	} else if input.MaxPathLength != nil {
		log.Printf("WARN: invalid server.restore.max_path_length; using default")
	}
	return defaults
}

func parseRestoreSize(input string) (int64, error) {
	value := strings.ToLower(strings.TrimSpace(input))
	if value == "" {
		return 0, fmt.Errorf("size is empty")
	}
	factor := int64(1)
	for _, suffix := range []struct {
		name   string
		factor int64
	}{
		{"tb", 1_000_000_000_000}, {"gb", 1_000_000_000},
		{"mb", 1_000_000}, {"kb", 1_000}, {"b", 1},
	} {
		if strings.HasSuffix(value, suffix.name) {
			value = strings.TrimSpace(strings.TrimSuffix(value, suffix.name))
			factor = suffix.factor
			break
		}
	}
	amount, err := strconv.ParseInt(value, 10, 64)
	if err != nil || amount <= 0 || amount > math.MaxInt64/factor {
		return 0, fmt.Errorf("size must be a positive number of bytes or a KB, MB, GB, or TB value")
	}
	return amount * factor, nil
}

func buildTrustedIPConfig(input []fileAllowlistEntry) ([]TrustedIPConfig, error) {
	entries := make([]TrustedIPConfig, 0, len(input))
	for i, entry := range input {
		value := strings.TrimSpace(entry.CIDR)
		if len(value) > 128 {
			log.Printf("Warning: skipping overlong server.security.allowlist[%d].cidr", i)
			continue
		}
		prefix, err := netip.ParsePrefix(value)
		if err != nil {
			addr, addrErr := netip.ParseAddr(value)
			if addrErr != nil {
				log.Printf("Warning: skipping invalid server.security.allowlist[%d].cidr %q", i, value)
				continue
			}
			addr = addr.Unmap()
			bits := 128
			if addr.Is4() {
				bits = 32
			}
			prefix = netip.PrefixFrom(addr, bits)
		}
		if prefix.Addr().Is4In6() {
			if prefix.Bits() < 96 {
				log.Printf("Warning: skipping invalid server.security.allowlist[%d].cidr %q", i, value)
				continue
			}
			prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
		}
		prefix = prefix.Masked()
		if (prefix.Addr().Is4() && prefix.Bits() <= 7) || (prefix.Addr().Is6() && prefix.Bits() <= 15) {
			log.Printf("Warning: skipping overly broad server.security.allowlist[%d].cidr %q", i, value)
			continue
		}
		canonical := prefix.String()
		description := strings.TrimSpace(entry.Description)
		if utf8.RuneCountInString(description) > 512 {
			log.Printf("Warning: skipping server.security.allowlist[%d] with overlong description", i)
			continue
		}
		if description == "" {
			description = "(no description)"
		}
		entries = append(entries, TrustedIPConfig{CIDR: canonical, Description: description})
	}
	return entries, nil
}

func buildTrustedProxyConfig(input fileTrustedProxies, listenAddress string) (TrustedProxyConfig, error) {
	header := strings.ToLower(strings.TrimSpace(input.ClientIPHeader))
	if header == "" {
		header = "auto"
	}
	allowedHeaders := map[string]string{
		"auto": "auto", "x-forwarded-for": "X-Forwarded-For", "forwarded": "Forwarded",
		"cf-connecting-ip": "CF-Connecting-IP", "true-client-ip": "True-Client-IP",
		"x-real-ip": "X-Real-IP", "x-client-ip": "X-Client-IP",
	}
	canonicalHeader, ok := allowedHeaders[header]
	if !ok {
		return TrustedProxyConfig{}, fmt.Errorf("server.trusted_proxies.client_ip_header: unsupported value %q", input.ClientIPHeader)
	}
	additional := make([]string, 0, len(input.Additional))
	for i, raw := range input.Additional {
		value := strings.TrimSpace(raw)
		if value == "" {
			return TrustedProxyConfig{}, fmt.Errorf("server.trusted_proxies.additional[%d]: value must not be empty", i)
		}
		if len(value) > 253 {
			return TrustedProxyConfig{}, fmt.Errorf("server.trusted_proxies.additional[%d]: value is too long", i)
		}
		if prefix, err := netip.ParsePrefix(value); err == nil {
			if prefix.Addr().Is4In6() {
				if prefix.Bits() < 96 {
					return TrustedProxyConfig{}, fmt.Errorf("server.trusted_proxies.additional[%d]: invalid IPv4-mapped prefix %q", i, value)
				}
				prefix = netip.PrefixFrom(prefix.Addr().Unmap(), prefix.Bits()-96)
			}
			additional = append(additional, prefix.Masked().String())
			continue
		}
		if address, err := netip.ParseAddr(value); err == nil {
			address = address.Unmap().WithZone("")
			bits := 128
			if address.Is4() {
				bits = 32
			}
			additional = append(additional, netip.PrefixFrom(address, bits).String())
			continue
		}
		hostname := strings.ToLower(strings.TrimSuffix(value, "."))
		if !validTrustedProxyHostname(hostname) {
			return TrustedProxyConfig{}, fmt.Errorf("server.trusted_proxies.additional[%d]: expected an IP, CIDR, or DNS name", i)
		}
		additional = append(additional, hostname)
	}
	return TrustedProxyConfig{Additional: additional, ClientIPHeader: canonicalHeader, ListenAddress: strings.TrimSpace(listenAddress)}, nil
}

func buildGeoIPConfig(input fileGeoIP) (GeoIPConfig, error) {
	deny, err := normalizeCountryCodes("server.geoip.deny_countries", input.DenyCountries)
	if err != nil {
		return GeoIPConfig{}, err
	}
	allow, err := normalizeCountryCodes("server.geoip.allow_countries", input.AllowCountries)
	if err != nil {
		return GeoIPConfig{}, err
	}
	unknownBehavior := strings.ToLower(strings.TrimSpace(input.UnknownBehavior))
	if unknownBehavior == "" {
		unknownBehavior = "allow"
	}
	if unknownBehavior != "allow" && unknownBehavior != "block" {
		return GeoIPConfig{}, fmt.Errorf("server.geoip.unknown_behavior: must be allow or block")
	}
	torBehavior := strings.ToLower(strings.TrimSpace(input.TorBehavior))
	if torBehavior == "" {
		torBehavior = "allow"
	}
	if torBehavior != "allow" && torBehavior != "block" {
		return GeoIPConfig{}, fmt.Errorf("server.geoip.tor_behavior: must be allow or block")
	}
	contentRestrictions, err := normalizeGeoIPContentRestrictions(input.ContentRestrictions)
	if err != nil {
		return GeoIPConfig{}, err
	}
	presets := make(map[string][]string, len(input.Presets))
	for name, codes := range input.Presets {
		name = strings.TrimSpace(name)
		if name == "" || len(name) > 64 {
			return GeoIPConfig{}, fmt.Errorf("server.geoip.presets: preset names must contain 1 to 64 characters")
		}
		if len(codes) > 250 {
			return GeoIPConfig{}, fmt.Errorf("server.geoip.presets.%s: at most 250 country codes are allowed", name)
		}
		for _, character := range name {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_' && character != '-' {
				return GeoIPConfig{}, fmt.Errorf("server.geoip.presets: invalid preset name %q", name)
			}
		}
		values, err := normalizeCountryCodes("server.geoip.presets."+name, codes)
		if err != nil {
			return GeoIPConfig{}, err
		}
		presets[name] = values
	}
	return GeoIPConfig{
		DenyCountries: deny, AllowCountries: allow, UnknownBehavior: unknownBehavior,
		TorBehavior: torBehavior, ContentRestrictions: contentRestrictions, Presets: presets,
	}, nil
}

// NormalizeGeoIPConfig returns the validated canonical policy without writing it.
func NormalizeGeoIPConfig(settings GeoIPConfig) (GeoIPConfig, error) {
	return buildGeoIPConfig(fileGeoIP(settings))
}

func normalizeGeoIPContentRestrictions(input map[string][]string) (map[string][]string, error) {
	result := make(map[string][]string, len(input))
	for rawCountry, rawIDs := range input {
		country := strings.ToUpper(strings.TrimSpace(rawCountry))
		if country != "UNKNOWN" && country != "TOR" {
			codes, err := normalizeCountryCodes("server.geoip.content_restrictions."+country, []string{country})
			if err != nil {
				return nil, err
			}
			country = codes[0]
		}
		ids := make([]string, 0, len(rawIDs))
		seen := make(map[string]struct{}, len(rawIDs))
		for _, rawID := range rawIDs {
			id := strings.TrimSpace(rawID)
			resourceType, canonicalID, ok := strings.Cut(id, ":")
			if !ok || !validGeoIPResourceType(resourceType) || !validGeoIPCanonicalID(canonicalID) {
				return nil, fmt.Errorf("server.geoip.content_restrictions.%s: content IDs must be resource_type:canonical_id", country)
			}
			if _, exists := seen[id]; !exists {
				seen[id] = struct{}{}
				ids = append(ids, id)
			}
		}
		result[country] = ids
	}
	return result, nil
}

func validGeoIPResourceType(value string) bool {
	if value == "" || value[0] < 'a' || value[0] > 'z' {
		return false
	}
	for _, character := range value[1:] {
		if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_' && character != '-' {
			return false
		}
	}
	return true
}

func validGeoIPCanonicalID(value string) bool {
	if value == "" || !geoIPAlphaNumeric(rune(value[0])) {
		return false
	}
	for _, character := range value[1:] {
		if !geoIPAlphaNumeric(character) && character != '_' && character != '-' && character != '.' {
			return false
		}
	}
	return true
}

func geoIPAlphaNumeric(character rune) bool {
	return character >= 'a' && character <= 'z' || character >= 'A' && character <= 'Z' || character >= '0' && character <= '9'
}

func normalizeCountryCodes(key string, values []string) ([]string, error) {
	result := make([]string, 0, len(values))
	seen := make(map[string]struct{}, len(values))
	for _, raw := range values {
		value := strings.ToUpper(strings.TrimSpace(raw))
		if len(value) != 2 || value[0] < 'A' || value[0] > 'Z' || value[1] < 'A' || value[1] > 'Z' {
			return nil, fmt.Errorf("%s: country code %q must be ISO 3166-1 alpha-2", key, raw)
		}
		if _, found := seen[value]; !found {
			result = append(result, value)
			seen[value] = struct{}{}
		}
	}
	return result, nil
}

func buildBlocklistsConfig(input fileBlocklists) (BlocklistsConfig, error) {
	enabled, autoUpdate, logBlocked := true, true, true
	if input.Enabled != nil {
		enabled = *input.Enabled
	}
	if input.AutoUpdate != nil {
		autoUpdate = *input.AutoUpdate
	}
	if input.LogBlocked != nil {
		logBlocked = *input.LogBlocked
	}
	action := strings.ToLower(strings.TrimSpace(input.Action))
	if action == "" {
		action = "reject"
	}
	if action != "reject" && action != "drop" {
		return BlocklistsConfig{}, fmt.Errorf("server.security.blocklists.action: must be reject or drop")
	}
	rejectMessage := strings.TrimSpace(input.RejectMessage)
	if len(rejectMessage) > 512 || strings.ContainsAny(rejectMessage, "\r\n\x00") {
		return BlocklistsConfig{}, fmt.Errorf("server.security.blocklists.reject_message: must be at most 512 characters without control line breaks")
	}
	sources := make([]blocklist.Source, 0, len(input.ExtraSources))
	seen := make(map[string]struct{}, len(input.ExtraSources))
	for index, item := range input.ExtraSources {
		format := strings.TrimSpace(item.Format)
		if format == "" {
			format = "auto"
		}
		source := blocklist.Source{ID: strings.TrimSpace(item.ID), Type: strings.TrimSpace(item.Type), URL: strings.TrimSpace(item.URL), Format: format, Enabled: item.Enabled == nil || *item.Enabled}
		if _, exists := seen[source.ID]; exists {
			return BlocklistsConfig{}, fmt.Errorf("server.security.blocklists.extra_sources[%d]: duplicate id %q", index, source.ID)
		}
		if err := blocklist.ValidateSource(source); err != nil {
			return BlocklistsConfig{}, fmt.Errorf("server.security.blocklists.extra_sources[%d]: %w", index, err)
		}
		seen[source.ID] = struct{}{}
		sources = append(sources, source)
	}
	return BlocklistsConfig{Enabled: enabled, AutoUpdate: autoUpdate, Action: action, RejectMessage: rejectMessage, LogBlocked: logBlocked, ExtraSources: sources}, nil
}

func validTrustedProxyHostname(hostname string) bool {
	if hostname == "" || len(hostname) > 253 || strings.Contains(hostname, ":") || strings.Contains(hostname, "/") {
		return false
	}
	for _, label := range strings.Split(hostname, ".") {
		if label == "" || len(label) > 63 || label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for _, char := range label {
			if (char < 'a' || char > 'z') && (char < '0' || char > '9') && char != '-' {
				return false
			}
		}
	}
	return true
}

func buildPasswordPolicyConfig(input filePasswordPolicy, standards map[string]bool) (PasswordPolicyConfig, error) {
	policy := PasswordPolicyConfig{MinLength: 8}
	if input.MinLength != nil {
		policy.MinLength = *input.MinLength
	}
	if input.RequireUppercase != nil {
		policy.RequireUppercase = *input.RequireUppercase
	}
	if input.RequireLowercase != nil {
		policy.RequireLowercase = *input.RequireLowercase
	}
	if input.RequireNumber != nil {
		policy.RequireNumber = *input.RequireNumber
	}
	if input.RequireSpecial != nil {
		policy.RequireSpecial = *input.RequireSpecial
	}
	if input.MaxAgeDays != nil {
		policy.MaxAgeDays = *input.MaxAgeDays
	}
	if input.HistoryCount != nil {
		policy.HistoryCount = *input.HistoryCount
	}
	if policy.MinLength < 1 {
		return PasswordPolicyConfig{}, fmt.Errorf("server.security.password.min_length: must be at least 1")
	}
	if policy.MaxAgeDays < 0 {
		return PasswordPolicyConfig{}, fmt.Errorf("server.security.password.max_age_days: must not be negative")
	}
	if policy.HistoryCount < 0 {
		return PasswordPolicyConfig{}, fmt.Errorf("server.security.password.history_count: must not be negative")
	}
	for name, enabled := range standards {
		if !enabled {
			continue
		}
		switch strings.ToLower(strings.ReplaceAll(name, "-", "_")) {
		case "hipaa", "soc2", "pci_dss":
			if policy.MinLength < 12 {
				policy.MinLength = 12
			}
			policy.RequireUppercase = true
			policy.RequireNumber = true
			policy.RequireSpecial = true
			if policy.MaxAgeDays == 0 || policy.MaxAgeDays > 90 {
				policy.MaxAgeDays = 90
			}
			if policy.HistoryCount < 12 {
				policy.HistoryCount = 12
			}
		}
	}
	return policy, nil
}

func buildMFAConfig(input fileMFA) (MFAConfig, error) {
	enabled := input.Enabled != nil && *input.Enabled
	methods := input.Methods
	if methods == nil {
		methods = []string{"totp", "passkey"}
	}
	if len(methods) == 0 {
		return MFAConfig{}, fmt.Errorf("server.security.mfa.methods: at least one method is required")
	}
	allowed := map[string]bool{"totp": true, "passkey": true}
	seen := make(map[string]struct{}, len(methods))
	validated := make([]string, 0, len(methods))
	for _, method := range methods {
		method = strings.TrimSpace(method)
		if !allowed[method] {
			return MFAConfig{}, fmt.Errorf("server.security.mfa.methods: unsupported method")
		}
		if _, exists := seen[method]; exists {
			return MFAConfig{}, fmt.Errorf("server.security.mfa.methods: duplicate method")
		}
		seen[method] = struct{}{}
		validated = append(validated, method)
	}
	return MFAConfig{Enabled: enabled, Methods: validated}, nil
}

func SetAuthenticationSettings(settings AuthenticationSettings) (AuthenticationSettings, error) {
	stored, err := loadFileConfig()
	if err != nil {
		return AuthenticationSettings{}, err
	}
	policyInput := filePasswordPolicy{
		MinLength: &settings.PasswordPolicy.MinLength, RequireUppercase: &settings.PasswordPolicy.RequireUppercase,
		RequireLowercase: &settings.PasswordPolicy.RequireLowercase, RequireNumber: &settings.PasswordPolicy.RequireNumber,
		RequireSpecial: &settings.PasswordPolicy.RequireSpecial, MaxAgeDays: &settings.PasswordPolicy.MaxAgeDays,
		HistoryCount: &settings.PasswordPolicy.HistoryCount,
	}
	policy, err := buildPasswordPolicyConfig(policyInput, stored.Server.Compliance)
	if err != nil {
		return AuthenticationSettings{}, err
	}
	mfaEnabled := settings.MFA.Enabled
	mfa, err := buildMFAConfig(fileMFA{Enabled: &mfaEnabled, Methods: settings.MFA.Methods})
	if err != nil {
		return AuthenticationSettings{}, err
	}
	adminMaxAge := settings.Session.Admin.MaxAge.String()
	userMaxAge := settings.Session.User.MaxAge.String()
	adminIdle := settings.Session.Admin.IdleTimeout.String()
	userIdle := settings.Session.User.IdleTimeout.String()
	extend := settings.Session.ExtendOnActivity
	session, err := buildSessionSettings(fileSession{
		Admin: fileSessionRole{MaxAge: adminMaxAge, IdleTimeout: adminIdle},
		User:  fileSessionRole{MaxAge: userMaxAge, IdleTimeout: userIdle}, ExtendOnActivity: &extend,
	})
	if err != nil {
		return AuthenticationSettings{}, err
	}

	passwordNode := yamlMapping(map[string]*yaml.Node{
		"min_length":        yamlScalar("!!int", strconv.Itoa(policy.MinLength)),
		"require_uppercase": yamlScalar("!!bool", strconv.FormatBool(policy.RequireUppercase)),
		"require_lowercase": yamlScalar("!!bool", strconv.FormatBool(policy.RequireLowercase)),
		"require_number":    yamlScalar("!!bool", strconv.FormatBool(policy.RequireNumber)),
		"require_special":   yamlScalar("!!bool", strconv.FormatBool(policy.RequireSpecial)),
		"max_age_days":      yamlScalar("!!int", strconv.Itoa(policy.MaxAgeDays)),
		"history_count":     yamlScalar("!!int", strconv.Itoa(policy.HistoryCount)),
	})
	mfaNode := yamlMapping(map[string]*yaml.Node{
		"enabled": yamlScalar("!!bool", strconv.FormatBool(mfa.Enabled)),
		"methods": yamlStringSequence(mfa.Methods),
	})
	adminSessionNode := yamlMapping(map[string]*yaml.Node{
		"max_age":      yamlScalar("!!str", session.Admin.MaxAge.String()),
		"idle_timeout": yamlScalar("!!str", session.Admin.IdleTimeout.String()),
	})
	userSessionNode := yamlMapping(map[string]*yaml.Node{
		"max_age":      yamlScalar("!!str", session.User.MaxAge.String()),
		"idle_timeout": yamlScalar("!!str", session.User.IdleTimeout.String()),
	})
	sessionNode := yamlMapping(map[string]*yaml.Node{
		"admin": adminSessionNode, "user": userSessionNode,
		"extend_on_activity": yamlScalar("!!bool", strconv.FormatBool(session.ExtendOnActivity)),
	})
	if err := persistAreaConfigs(areaConfigUpdate{
		filename: "authentication.yml", parents: []string{"server"},
		values:         map[string]*yaml.Node{"security": yamlMapping(map[string]*yaml.Node{"password": passwordNode, "mfa": mfaNode})},
		topLevelValues: map[string]*yaml.Node{"session": sessionNode},
	}); err != nil {
		return AuthenticationSettings{}, err
	}
	return AuthenticationSettings{Session: session, PasswordPolicy: policy, MFA: mfa}, nil
}

func buildAccountLockoutConfig(input fileAccountLockout) (AccountLockoutConfig, error) {
	getInt := func(value *int, fallback int) int {
		if value == nil {
			return fallback
		}
		return *value
	}
	result := AccountLockoutConfig{SoftAttempts: getInt(input.SoftAttempts, 5), SoftWindow: 15 * time.Minute, SoftDuration: 15 * time.Minute, HardAttempts: getInt(input.HardAttempts, 10), HardWindow: time.Hour, HardDuration: time.Hour, PermanentAttempts: getInt(input.PermanentAttempts, 15), PermanentWindow: 24 * time.Hour}
	for _, item := range []struct {
		raw    string
		target *time.Duration
		name   string
	}{
		{input.SoftWindow, &result.SoftWindow, "soft_lock_window"}, {input.SoftDuration, &result.SoftDuration, "soft_lock_duration"},
		{input.HardWindow, &result.HardWindow, "hard_lock_window"}, {input.HardDuration, &result.HardDuration, "hard_lock_duration"},
		{input.PermanentWindow, &result.PermanentWindow, "permanent_lock_window"},
	} {
		if strings.TrimSpace(item.raw) == "" {
			continue
		}
		parsed, err := time.ParseDuration(strings.TrimSpace(item.raw))
		if err != nil || parsed <= 0 {
			return AccountLockoutConfig{}, fmt.Errorf("server.security.account_lockout.%s: duration must be positive", item.name)
		}
		*item.target = parsed
	}
	if result.SoftAttempts < 1 || result.HardAttempts <= result.SoftAttempts || result.PermanentAttempts <= result.HardAttempts || result.SoftWindow <= 0 || result.HardWindow <= 0 || result.PermanentWindow <= 0 || result.SoftDuration <= 0 || result.HardDuration <= 0 {
		return AccountLockoutConfig{}, fmt.Errorf("server.security.account_lockout: attempt thresholds must increase and durations must be positive")
	}
	return result, nil
}

// SaveAccountLockoutConfig validates and persists administrator lockout policy.
func SaveAccountLockoutConfig(settings AccountLockoutConfig) error {
	input := fileAccountLockout{
		SoftAttempts: &settings.SoftAttempts, SoftWindow: settings.SoftWindow.String(), SoftDuration: settings.SoftDuration.String(),
		HardAttempts: &settings.HardAttempts, HardWindow: settings.HardWindow.String(), HardDuration: settings.HardDuration.String(),
		PermanentAttempts: &settings.PermanentAttempts, PermanentWindow: settings.PermanentWindow.String(),
	}
	validated, err := buildAccountLockoutConfig(input)
	if err != nil {
		return err
	}
	values := map[string]*yaml.Node{
		"soft_lock_attempts":      yamlScalar("!!int", strconv.Itoa(validated.SoftAttempts)),
		"soft_lock_window":        yamlScalar("!!str", validated.SoftWindow.String()),
		"soft_lock_duration":      yamlScalar("!!str", validated.SoftDuration.String()),
		"hard_lock_attempts":      yamlScalar("!!int", strconv.Itoa(validated.HardAttempts)),
		"hard_lock_window":        yamlScalar("!!str", validated.HardWindow.String()),
		"hard_lock_duration":      yamlScalar("!!str", validated.HardDuration.String()),
		"permanent_lock_attempts": yamlScalar("!!int", strconv.Itoa(validated.PermanentAttempts)),
		"permanent_lock_window":   yamlScalar("!!str", validated.PermanentWindow.String()),
	}
	return persistAreaConfig("security-settings.yml", []string{"server", "security", "account_lockout"}, values)
}

// SaveAdminSecuritySettings validates and atomically persists the editable
// security controls into a single config drop-in.
func SaveAdminSecuritySettings(settings AdminSecuritySettings) error {
	adminPath, err := SafeAdminPath(settings.AdminPath)
	if err != nil {
		return err
	}
	if settings.HSTS.MaxAgeSeconds < 0 || settings.HSTS.MaxAgeSeconds > 63072000 {
		return fmt.Errorf("web.hsts.max_age_seconds: must be between 0 and 63072000")
	}
	rateInput := fileRateLimit{
		Read:         fileRateLimitClass{Requests: rateLimitIntPointer(settings.RateLimit.Read.Requests), Window: rateLimitIntPointer(int(settings.RateLimit.Read.Window / time.Second))},
		Write:        fileRateLimitClass{Requests: rateLimitIntPointer(settings.RateLimit.Write.Requests), Window: rateLimitIntPointer(int(settings.RateLimit.Write.Window / time.Second))},
		Health:       fileRateLimitClass{Requests: rateLimitIntPointer(settings.RateLimit.Health.Requests), Window: rateLimitIntPointer(int(settings.RateLimit.Health.Window / time.Second))},
		Strict:       fileRateLimitClass{Requests: rateLimitIntPointer(settings.RateLimit.Strict.Requests), Window: rateLimitIntPointer(int(settings.RateLimit.Strict.Window / time.Second))},
		AuthFailures: fileAuthFailuresRateLimit{Requests: rateLimitIntPointer(settings.RateLimit.AuthFailures.Requests), Window: rateLimitIntPointer(int(settings.RateLimit.AuthFailures.Window / time.Second)), PrefixRequests: rateLimitIntPointer(settings.RateLimit.AuthFailures.PrefixRequests), GlobalRequests: rateLimitIntPointer(settings.RateLimit.AuthFailures.GlobalRequests)},
		FileUpload:   fileRateLimitClass{Requests: rateLimitIntPointer(settings.RateLimit.FileUpload.Requests), Window: rateLimitIntPointer(int(settings.RateLimit.FileUpload.Window / time.Second))},
		GlobalBurst:  rateLimitIntPointer(settings.RateLimit.GlobalBurst),
	}
	if settings.RateLimit.Strict == (RateLimitClassConfig{}) {
		rateInput.Strict = fileRateLimitClass{}
	}
	if settings.RateLimit.AuthFailures == (AuthFailuresRateLimitConfig{}) {
		rateInput.AuthFailures = fileAuthFailuresRateLimit{}
	}
	if settings.RateLimit.FileUpload == (RateLimitClassConfig{}) {
		rateInput.FileUpload = fileRateLimitClass{}
	}
	validatedRateLimit, err := buildRateLimitConfig(rateInput)
	if err != nil {
		return err
	}
	lockoutInput := fileAccountLockout{
		SoftAttempts: &settings.AccountLockout.SoftAttempts, SoftWindow: settings.AccountLockout.SoftWindow.String(), SoftDuration: settings.AccountLockout.SoftDuration.String(),
		HardAttempts: &settings.AccountLockout.HardAttempts, HardWindow: settings.AccountLockout.HardWindow.String(), HardDuration: settings.AccountLockout.HardDuration.String(),
		PermanentAttempts: &settings.AccountLockout.PermanentAttempts, PermanentWindow: settings.AccountLockout.PermanentWindow.String(),
	}
	if _, err := buildAccountLockoutConfig(lockoutInput); err != nil {
		return err
	}
	ipInput := fileIPBlock{Enabled: &settings.IPBlock.Enabled, Escalation: &settings.IPBlock.Escalation, FirstDuration: settings.IPBlock.FirstDuration.String(), MaxDuration: settings.IPBlock.MaxDuration.String()}
	if _, err := buildIPBlockConfig(ipInput); err != nil {
		return err
	}
	if err := ValidateWebAdminSettings(WebAdminSettings{CORS: settings.CORS, ReportsSampleRate: 1, ReportsRatePerMinute: 60, ReportsIPBurst: 10}); err != nil {
		return err
	}
	encode := func(value any) (*yaml.Node, error) { return yamlNodeForValue(value) }
	rateNode := rateLimitYAMLNode(validatedRateLimit)
	lockoutNode, err := encode(map[string]any{
		"soft_lock_attempts": settings.AccountLockout.SoftAttempts, "soft_lock_window": settings.AccountLockout.SoftWindow.String(), "soft_lock_duration": settings.AccountLockout.SoftDuration.String(),
		"hard_lock_attempts": settings.AccountLockout.HardAttempts, "hard_lock_window": settings.AccountLockout.HardWindow.String(), "hard_lock_duration": settings.AccountLockout.HardDuration.String(),
		"permanent_lock_attempts": settings.AccountLockout.PermanentAttempts, "permanent_lock_window": settings.AccountLockout.PermanentWindow.String(),
	})
	if err != nil {
		return fmt.Errorf("encode account-lockout settings: %w", err)
	}
	ipBlockNode, err := encode(map[string]any{"enabled": settings.IPBlock.Enabled, "escalation": settings.IPBlock.Escalation, "first_duration": settings.IPBlock.FirstDuration.String(), "max_duration": settings.IPBlock.MaxDuration.String()})
	if err != nil {
		return fmt.Errorf("encode IP-block settings: %w", err)
	}
	cspNode, err := encode(map[string]any{"enabled": settings.CSPEnabled})
	if err != nil {
		return fmt.Errorf("encode CSP settings: %w", err)
	}
	hstsNode, err := encode(map[string]any{"enabled": settings.HSTS.Enabled, "max_age_seconds": settings.HSTS.MaxAgeSeconds, "include_subdomains": settings.HSTS.IncludeSubdomains, "preload": settings.HSTS.Preload})
	if err != nil {
		return fmt.Errorf("encode HSTS settings: %w", err)
	}
	return persistAreaConfigs(
		areaConfigUpdate{filename: "security-settings.yml", parents: []string{"server"}, values: map[string]*yaml.Node{"admin_path": yamlScalar("!!str", adminPath)}, topLevelValues: map[string]*yaml.Node{"limit": rateNode}, nestedValues: map[string]map[string]*yaml.Node{"security": {"account_lockout": lockoutNode, "ip_block": ipBlockNode}}},
		areaConfigUpdate{filename: "web-security.yml", parents: []string{"web"}, values: map[string]*yaml.Node{
			"cors": yamlScalar("!!str", strings.TrimSpace(settings.CORS)), "csp": cspNode, "hsts": hstsNode,
		}},
	)
}

func buildMetricsConfig(cfg fileMetrics) (MetricsConfig, error) {
	enabled := cfg.Enabled == nil || *cfg.Enabled
	rootEnabled := cfg.Root.Enabled == nil || *cfg.Root.Enabled
	includeSystem := cfg.IncludeSystem == nil || *cfg.IncludeSystem
	includeRuntime := cfg.IncludeRuntime == nil || *cfg.IncludeRuntime
	maxEntries := cfg.Loki.MaxEntries
	if maxEntries == 0 {
		maxEntries = 1000
	} else if maxEntries < 1 || maxEntries > 10000 {
		return MetricsConfig{}, fmt.Errorf("server.metrics.loki.max_entries: value must be between 1 and 10000")
	}
	maxAge := time.Hour
	if strings.TrimSpace(cfg.Loki.MaxAge) != "" {
		parsed, err := time.ParseDuration(strings.TrimSpace(cfg.Loki.MaxAge))
		if err != nil || parsed <= 0 || parsed > 7*24*time.Hour {
			return MetricsConfig{}, fmt.Errorf("server.metrics.loki.max_age: value must be between 1ns and 168h")
		}
		maxAge = parsed
	}
	if maxAge == 0 {
		maxAge = time.Hour
	}
	durationBuckets := cfg.DurationBuckets
	if len(durationBuckets) == 0 {
		durationBuckets = []float64{0.001, 0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1, 2.5, 5, 10}
	}
	if err := validateMetricsBuckets("server.metrics.duration_buckets", durationBuckets); err != nil {
		return MetricsConfig{}, err
	}
	sizeBuckets := cfg.SizeBuckets
	if len(sizeBuckets) == 0 {
		sizeBuckets = []float64{100, 1000, 10000, 100000, 1000000, 10000000}
	}
	if err := validateMetricsBuckets("server.metrics.size_buckets", sizeBuckets); err != nil {
		return MetricsConfig{}, err
	}
	return MetricsConfig{
		Enabled: enabled, RootEnabled: rootEnabled,
		AllowUnauthenticated: cfg.Auth.AllowUnauthenticated,
		IncludeSystem:        includeSystem, IncludeRuntime: includeRuntime,
		DurationBuckets: append([]float64(nil), durationBuckets...),
		SizeBuckets:     append([]float64(nil), sizeBuckets...),
		LokiMaxEntries:  maxEntries, LokiMaxAge: maxAge,
	}, nil
}

func validateMetricsBuckets(name string, buckets []float64) error {
	previous := 0.0
	for _, value := range buckets {
		if value <= previous || math.IsNaN(value) || math.IsInf(value, 0) {
			return fmt.Errorf("%s: values must be positive, finite, and strictly increasing", name)
		}
		previous = value
	}
	return nil
}

func applySMTPEnvironment(email *fileNotifyEmail) bool {
	changed := false
	if value := strings.TrimSpace(os.Getenv("SMTP_HOST")); value != "" && strings.TrimSpace(email.SMTPHost) == "" {
		email.SMTPHost = value
		changed = true
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_PORT")); value != "" && email.SMTPPort == 0 {
		port, err := strconv.Atoi(strings.TrimSpace(value))
		if err != nil || port < 1 || port > 65535 {
			log.Printf("config: invalid SMTP_PORT; using default 587")
			email.SMTPPort = 587
		} else {
			email.SMTPPort = port
		}
		changed = true
	}
	if value := os.Getenv("SMTP_USERNAME"); value != "" && email.SMTPUsername == "" {
		email.SMTPUsername = value
		changed = true
	}
	if value := os.Getenv("SMTP_PASSWORD"); value != "" && email.SMTPPassword == "" {
		email.SMTPPassword = value
		changed = true
	}
	if value := strings.TrimSpace(os.Getenv("SMTP_TLS")); value != "" && email.SMTPTLS == "" {
		email.SMTPTLS = value
		changed = true
	}
	if value := os.Getenv("SMTP_FROM_NAME"); value != "" && email.FromName == "" {
		email.FromName = value
		changed = true
	}
	if value := os.Getenv("SMTP_FROM_EMAIL"); value != "" && email.FromEmail == "" {
		email.FromEmail = value
		changed = true
	}
	return changed
}

// SaveDetectedSMTP is retained for compatibility; discovered endpoints are
// process-local and must never be persisted.
func SaveDetectedSMTP(host string, port int) error { return nil }

// SMTPSettings contains the operator-editable SMTP settings. Password is
// written only to secrets.yml through SaveSMTPPassword.
type SMTPSettings struct {
	Host      string
	Port      int
	Username  string
	Password  string
	TLS       string
	FromName  string
	FromEmail string
}

// SaveSMTPSettings persists SMTP delivery settings without rewriting unrelated
// server.yml keys or storing a password in that file.
func SaveSMTPSettings(settings SMTPSettings, encryptionKey string) error {
	settings.Host = strings.TrimSpace(settings.Host)
	settings.Username = strings.TrimSpace(settings.Username)
	settings.TLS = strings.ToLower(strings.TrimSpace(settings.TLS))
	settings.FromName = strings.TrimSpace(settings.FromName)
	settings.FromEmail = strings.TrimSpace(settings.FromEmail)
	if strings.ContainsAny(settings.Host+settings.Username+settings.FromName+settings.FromEmail, "\r\n\x00") || settings.Port < 1 || settings.Port > 65535 {
		return fmt.Errorf("invalid SMTP settings")
	}
	if settings.TLS != "auto" && settings.TLS != "starttls" && settings.TLS != "tls" && settings.TLS != "none" {
		return fmt.Errorf("invalid SMTP TLS mode")
	}
	if settings.FromEmail != "" {
		address, err := mail.ParseAddress(settings.FromEmail)
		if err != nil || address.Address != settings.FromEmail {
			return fmt.Errorf("invalid sender email address")
		}
	}
	if err := SaveSMTPPassword(settings.Password, encryptionKey); err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("update %s: expected a YAML mapping", path)
	}
	rootMap := root.Content[0]
	email := yamlMappingChild(yamlMappingChild(rootMap, "notify"), "email")
	for key, value := range map[string]*yaml.Node{
		"smtp_host":     {Kind: yaml.ScalarNode, Tag: "!!str", Value: settings.Host},
		"smtp_port":     {Kind: yaml.ScalarNode, Tag: "!!int", Value: strconv.Itoa(settings.Port)},
		"smtp_username": {Kind: yaml.ScalarNode, Tag: "!!str", Value: settings.Username},
		"smtp_tls":      {Kind: yaml.ScalarNode, Tag: "!!str", Value: settings.TLS},
		"from_name":     {Kind: yaml.ScalarNode, Tag: "!!str", Value: settings.FromName},
		"from_email":    {Kind: yaml.ScalarNode, Tag: "!!str", Value: settings.FromEmail},
	} {
		setYAMLMappingValue(email, key, value)
	}
	yamlMappingDelete(email, "smtp_password")
	legacyEmail := yamlMappingChild(yamlMappingChild(yamlMappingChild(rootMap, "server"), "notifications"), "email")
	yamlMappingDelete(yamlMappingChild(legacyEmail, "smtp"), "host")
	yamlMappingDelete(yamlMappingChild(legacyEmail, "smtp"), "port")
	yamlMappingDelete(yamlMappingChild(legacyEmail, "smtp"), "username")
	yamlMappingDelete(yamlMappingChild(legacyEmail, "smtp"), "password")
	yamlMappingDelete(yamlMappingChild(legacyEmail, "smtp"), "tls")
	yamlMappingDelete(yamlMappingChild(legacyEmail, "from"), "name")
	yamlMappingDelete(yamlMappingChild(legacyEmail, "from"), "email")
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, data)
}

func buildEmailConfig(cfg fileEmail, domain, applicationName string, requireEmailVerification bool) EmailConfig {
	port := cfg.SMTP.Port
	if port == 0 {
		port = 587
	} else if port < 1 || port > 65535 {
		log.Printf("config: invalid server.notifications.email.smtp.port; using default 587")
		port = 587
	}
	tlsMode := strings.ToLower(strings.TrimSpace(cfg.SMTP.TLS))
	if tlsMode == "" {
		tlsMode = "auto"
	}
	switch tlsMode {
	case "auto", "starttls", "tls", "none":
	default:
		log.Printf("config: invalid server.notifications.email.smtp.tls; using default auto")
		tlsMode = "auto"
	}
	host := strings.TrimSpace(cfg.SMTP.Host)
	if strings.ContainsAny(host, "\r\n\x00") {
		log.Printf("config: invalid server.notifications.email.smtp.host; disabling email")
		host = ""
	}
	username := cfg.SMTP.Username
	password := cfg.SMTP.Password
	if strings.ContainsAny(username, "\r\n\x00") || strings.ContainsAny(password, "\r\n\x00") {
		log.Printf("config: invalid SMTP credentials; disabling email")
		host, username, password = "", "", ""
	}
	fromName := strings.TrimSpace(cfg.From.Name)
	if applicationName == "" {
		applicationName = "TachyonCI"
	}
	if fromName == "" || strings.ContainsAny(fromName, "\r\n\x00") {
		fromName = applicationName
	}
	fromEmail := strings.TrimSpace(cfg.From.Email)
	if fromEmail == "" && domain != "" {
		fromEmail = "no-reply@" + domain
	}
	if fromEmail != "" {
		parsed, err := mail.ParseAddress(fromEmail)
		if err != nil || parsed.Address != fromEmail || strings.ContainsAny(fromEmail, "\r\n\x00") {
			log.Printf("config: invalid server.notifications.email.from.email; using no-reply address")
			if domain == "" {
				fromEmail = ""
			} else {
				fromEmail = "no-reply@" + domain
			}
		}
	}
	return EmailConfig{
		Configured: host != "", RequireEmailVerification: requireEmailVerification, Domain: domain, SMTPHost: host, SMTPPort: port,
		ConfiguredSMTPHost: host, ConfiguredSMTPPort: port,
		SMTPUsername: username, SMTPPassword: password, SMTPTLS: tlsMode,
		FromName: fromName, FromEmail: fromEmail,
	}
}

func buildWebReportConfig(cfg fileWeb) (WebReportsConfig, WebCSPConfig) {
	rate := cfg.Reports.RateLimitPerMinute
	if rate == 0 {
		rate = 60
	} else if rate < 1 || rate > 10000 {
		log.Printf("config: invalid web.reports.rate_limit_per_minute; using default 60")
		rate = 60
	}
	burst := cfg.Reports.RateLimitPerIPBurst
	if burst == 0 {
		burst = 10
	} else if burst < 1 || burst > rate {
		log.Printf("config: invalid web.reports.rate_limit_per_ip_burst; using default 10")
		burst = 10
	}
	sample := 1.0
	if cfg.CSP.ReportsSampleRate != nil {
		sample = *cfg.CSP.ReportsSampleRate
		if sample < 0 || sample > 1 {
			log.Printf("config: invalid web.csp.reports_sample_rate; using default 1.0")
			sample = 1.0
		}
	}
	cspEnabled := cfg.CSP.Enabled == nil || *cfg.CSP.Enabled
	return WebReportsConfig{RateLimitPerMinute: rate, RateLimitPerIPBurst: burst}, WebCSPConfig{Enabled: cspEnabled, ReportsSampleRate: sample}
}

func buildWebHSTSConfig(input fileWebHSTS) WebHSTSConfig {
	result := WebHSTSConfig{Enabled: true, MaxAgeSeconds: 63072000, IncludeSubdomains: true, Preload: true}
	if input.Enabled != nil {
		result.Enabled = *input.Enabled
	}
	if input.MaxAgeSeconds != nil {
		if *input.MaxAgeSeconds < 0 || *input.MaxAgeSeconds > 63072000 {
			log.Printf("config: invalid web.hsts.max_age_seconds; using default 63072000")
		} else {
			result.MaxAgeSeconds = *input.MaxAgeSeconds
		}
	}
	if result.Enabled && result.MaxAgeSeconds == 0 {
		log.Printf("config: web.hsts.max_age_seconds is zero; HSTS is disabled and the domain may lose preload protection")
	}
	if input.IncludeSubdomains != nil {
		result.IncludeSubdomains = *input.IncludeSubdomains
	}
	if input.Preload != nil {
		result.Preload = *input.Preload
	}
	return result
}

func buildWebAnnouncementsConfig(input fileWebAnnouncements) WebAnnouncementsConfig {
	result := WebAnnouncementsConfig{Enabled: input.Enabled}
	if !input.Enabled {
		return result
	}
	if len(input.Messages) > 50 {
		log.Printf("config: web.announcements.messages exceeds 50 entries; ignoring entries after 50")
		input.Messages = input.Messages[:50]
	}
	for index, entry := range input.Messages {
		id := strings.TrimSpace(entry.ID)
		kind := strings.ToLower(strings.TrimSpace(entry.Type))
		start, startErr := time.Parse(time.RFC3339, strings.TrimSpace(entry.Start))
		end, endErr := time.Parse(time.RFC3339, strings.TrimSpace(entry.End))
		_, startOffset := start.Zone()
		_, endOffset := end.Zone()
		if !announcementIDPattern.MatchString(id) || (kind != "info" && kind != "warning" && kind != "error" && kind != "success") || strings.TrimSpace(entry.Title) == "" || strings.TrimSpace(entry.Message) == "" || startErr != nil || endErr != nil || startOffset != 0 || endOffset != 0 || !start.Before(end) {
			log.Printf("config: invalid web.announcements.messages[%d]; ignoring entry", index)
			continue
		}
		result.Messages = append(result.Messages, WebAnnouncement{
			ID: id, Type: kind, Title: strings.TrimSpace(entry.Title), Message: strings.TrimSpace(entry.Message),
			Start: start.UTC(), End: end.UTC(), Dismissible: entry.Dismissible,
		})
	}
	return result
}

func buildWebUIConfig(input fileWebUI) WebUIConfig {
	theme := strings.ToLower(strings.TrimSpace(input.Theme))
	if theme == "" {
		theme = "dark"
	} else if theme != "dark" && theme != "light" && theme != "auto" {
		log.Printf("WARN: config: invalid web.ui.theme; using default")
		theme = "dark"
	}
	accent := strings.TrimSpace(input.Accent)
	if accent != "" && !webUIAccentPattern.MatchString(accent) {
		log.Printf("WARN: config: invalid web.ui.accent; using built-in colors")
		accent = ""
	}
	return WebUIConfig{Theme: theme, Accent: strings.ToUpper(accent)}
}

func validateRobotsRules(key string, rules []string) error {
	for _, rule := range rules {
		if !strings.HasPrefix(rule, "/") || strings.ContainsAny(rule, "\r\n\t ") {
			return fmt.Errorf("%s: rule %q must be an absolute path without whitespace", key, rule)
		}
	}
	return nil
}

func normalizeUpdateBranch(branch string) (string, error) {
	switch strings.ToLower(strings.TrimSpace(branch)) {
	case "", "stable":
		return "stable", nil
	case "beta":
		return "beta", nil
	case "devel", "daily", "rolling", "dev", "development":
		return "devel", nil
	default:
		return "", fmt.Errorf("server.update.branch: unsupported value %q", branch)
	}
}

func validateUpdateMinimumVersions(branch, cliVersion, agentVersion string) error {
	if cliVersion != "" && !validChannelVersion(branch, cliVersion) {
		return fmt.Errorf("server.update.cli_min_version must use the %s version format", branch)
	}
	if branch == "devel" && agentVersion != "" {
		return fmt.Errorf("server.update.agent_min_version must be empty on the devel channel")
	}
	if agentVersion != "" && !validChannelVersion(branch, agentVersion) {
		return fmt.Errorf("server.update.agent_min_version must use the %s version format", branch)
	}
	return nil
}

func validChannelVersion(branch, version string) bool {
	stable := regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$`)
	beta := regexp.MustCompile(`^[0-9]{14}-beta$`)
	devel := regexp.MustCompile(`^[0-9a-f]{7,40}$`)
	if branch == "stable" || branch == "any" {
		if stable.MatchString(version) {
			return true
		}
	}
	if branch == "beta" || branch == "any" {
		if beta.MatchString(version) {
			if _, err := time.Parse("20060102150405", strings.TrimSuffix(version, "-beta")); err == nil {
				return true
			}
		}
	}
	if branch == "devel" || branch == "any" {
		return devel.MatchString(version)
	}
	return false
}

// SetTorConfig validates and persists the Tor settings to their owning area file.
func SetTorConfig(settings TorConfig) error {
	if settings.MaxCircuits < 1 || settings.MaxCircuits > 128 || settings.StartupTimeout < 10 || settings.StartupTimeout > 300 || settings.CircuitTimeout < 10 || settings.CircuitTimeout > 300 || settings.BootstrapTimeout < 30 || settings.BootstrapTimeout > 600 || settings.MaxStreamsPerCircuit < 10 || settings.MaxStreamsPerCircuit > 500 || settings.NumIntroPoints < 3 || settings.NumIntroPoints > 10 || settings.VirtualPort < 1 || settings.VirtualPort > 65535 {
		return fmt.Errorf("server.tor: one or more numeric settings are outside their allowed range")
	}
	if !validBandwidth(settings.BandwidthRate, "KB", "MB") || !validBandwidth(settings.BandwidthBurst, "KB", "MB") || !bandwidthAtLeast(settings.BandwidthBurst, settings.BandwidthRate) {
		return fmt.Errorf("server.tor: bandwidth settings are invalid")
	}
	if settings.MaxMonthlyBandwidth != "unlimited" && !validBandwidth(settings.MaxMonthlyBandwidth, "GB", "TB") {
		return fmt.Errorf("server.tor.max_monthly_bandwidth: invalid value")
	}
	if settings.ContactEmail != "" {
		if _, err := mail.ParseAddress(settings.ContactEmail); err != nil {
			return fmt.Errorf("server.tor.contact_email: invalid email address")
		}
	}
	return persistOverlaySettings("tor.yml", "tor", settings)
}

// SetI2PConfig validates and persists the I2P settings to their owning area file.
func SetI2PConfig(settings I2PConfig) error {
	if settings.VirtualPort < 1 || settings.VirtualPort > 65535 || settings.InboundLength < 0 || settings.InboundLength > 7 || settings.OutboundLength < 0 || settings.OutboundLength > 7 || settings.InboundQuantity < 1 || settings.InboundQuantity > 16 || settings.OutboundQuantity < 1 || settings.OutboundQuantity > 16 || (settings.SignatureType != 0 && settings.SignatureType != 7) || settings.BootstrapTimeout < 30 || settings.BootstrapTimeout > 600 {
		return fmt.Errorf("server.i2p: one or more settings are outside their allowed range")
	}
	host, port, err := net.SplitHostPort(settings.SAMAddress)
	if err != nil || host == "" || !validTCPPort(port) {
		return fmt.Errorf("server.i2p.sam_address: expected host:port")
	}
	return persistOverlaySettings("i2p.yml", "i2p", settings)
}

func persistOverlaySettings(areaFile, section string, values any) error {
	data, err := yaml.Marshal(values)
	if err != nil {
		return fmt.Errorf("encode server.%s: %w", section, err)
	}
	var encoded yaml.Node
	if err := yaml.Unmarshal(data, &encoded); err != nil || len(encoded.Content) == 0 || encoded.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("encode server.%s: expected a YAML mapping", section)
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	directory := paths.ConfigDropInDir()
	if info, err := os.Lstat(directory); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.IsDir()) {
		return fmt.Errorf("config drop-in path is not a directory: %s", directory)
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect config drop-in directory: %w", err)
	}
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create config drop-in directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("secure config drop-in directory: %w", err)
	}
	path := filepath.Join(directory, areaFile)
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return fmt.Errorf("config drop-in is not a regular file: %s", path)
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect %s: %w", path, err)
	}
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if existing, readErr := os.ReadFile(path); readErr == nil {
		if err := yaml.Unmarshal(existing, root); err != nil {
			return fmt.Errorf("parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("read %s: %w", path, readErr)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("update %s: expected a YAML mapping", path)
	}
	server := yamlMappingChild(root.Content[0], "server")
	setYAMLMappingValue(server, section, encoded.Content[0])
	output, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode %s: %w", path, err)
	}
	return writeConfigFileAtomic(path, output)
}

// SetUpdateBranch persists the canonical release channel without rewriting
// unrelated YAML values or files.
func SetUpdateBranch(branch string) error {
	canonical, err := normalizeUpdateBranch(branch)
	if err != nil {
		return err
	}
	return persistServerSettings("update", map[string]*yaml.Node{
		"branch": {Kind: yaml.ScalarNode, Tag: "!!str", Value: canonical},
	})
}

// SetUpdateConfig persists the complete validated update policy without
// rewriting unrelated YAML settings.
func SetUpdateConfig(settings UpdateConfig) error {
	canonical, err := normalizeUpdateBranch(settings.Branch)
	if err != nil {
		return err
	}
	settings.Branch = canonical
	if settings.DeferDays < 0 || settings.DeferDays > 365 {
		return errors.New("server.update.defer_days must be between 0 and 365")
	}
	if err := validateUpdateMinimumVersions(canonical, settings.CLIMinVersion, settings.AgentMinVersion); err != nil {
		return err
	}
	for field, value := range map[string]string{"cli_min_version": settings.CLIMinVersion, "agent_min_version": settings.AgentMinVersion} {
		if strings.ContainsAny(value, "\r\n\x00") || len(value) > 128 {
			return fmt.Errorf("server.update.%s is invalid", field)
		}
	}
	return persistServerSettings("update", map[string]*yaml.Node{
		"branch":            yamlScalar("!!str", canonical),
		"auto_install":      yamlScalar("!!bool", strconv.FormatBool(settings.AutoInstall)),
		"defer_days":        yamlScalar("!!int", strconv.Itoa(settings.DeferDays)),
		"cli_min_version":   yamlScalar("!!str", settings.CLIMinVersion),
		"agent_min_version": yamlScalar("!!str", settings.AgentMinVersion),
	})
}

// SetGeoIPConfig validates and persists country policy without rewriting other settings.
func SetGeoIPConfig(settings GeoIPConfig) error {
	validated, err := NormalizeGeoIPConfig(settings)
	if err != nil {
		return err
	}
	presets := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	names := make([]string, 0, len(validated.Presets))
	for name := range validated.Presets {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		presets.Content = append(presets.Content, yamlScalar("!!str", name), yamlStringSequence(validated.Presets[name]))
	}
	contentRestrictions := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	countries := make([]string, 0, len(validated.ContentRestrictions))
	for country := range validated.ContentRestrictions {
		countries = append(countries, country)
	}
	sort.Strings(countries)
	for _, country := range countries {
		contentRestrictions.Content = append(contentRestrictions.Content, yamlScalar("!!str", country), yamlStringSequence(validated.ContentRestrictions[country]))
	}
	return persistServerSettings("geoip", map[string]*yaml.Node{
		"deny_countries":       yamlStringSequence(validated.DenyCountries),
		"allow_countries":      yamlStringSequence(validated.AllowCountries),
		"unknown_behavior":     yamlScalar("!!str", validated.UnknownBehavior),
		"tor_behavior":         yamlScalar("!!str", validated.TorBehavior),
		"content_restrictions": contentRestrictions,
		"presets":              presets,
	})
}

// SetNetworkSettings validates and persists the listener and trusted-proxy settings.
func SetNetworkSettings(address string, port int, trustedProxies []string) error {
	address = strings.TrimSpace(address)
	if address == "" || len(address) > 253 || strings.ContainsAny(address, "\r\n") {
		return fmt.Errorf("server.address must be a non-empty listen address")
	}
	if port < 1 || port > 65535 {
		return fmt.Errorf("server.port must be between 1 and 65535")
	}
	stored, err := loadFileConfig()
	if err != nil {
		return err
	}
	proxies, err := buildTrustedProxyConfig(fileTrustedProxies{Additional: trustedProxies, ClientIPHeader: stored.Server.TrustedProxies.ClientIPHeader}, address)
	if err != nil {
		return err
	}
	proxiesNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setYAMLMappingValue(proxiesNode, "additional", yamlStringSequence(proxies.Additional))
	setYAMLMappingValue(proxiesNode, "client_ip_header", yamlScalar("!!str", proxies.ClientIPHeader))
	return persistServerSettings("", map[string]*yaml.Node{
		"address":         yamlScalar("!!str", address),
		"port":            yamlScalar("!!int", strconv.Itoa(port)),
		"trusted_proxies": proxiesNode,
	})
}

// SetBlocklistsConfig validates and persists blocklist settings without rewriting unrelated YAML.
func SetBlocklistsConfig(settings BlocklistsConfig) error {
	input := fileBlocklists{
		Enabled: &settings.Enabled, AutoUpdate: &settings.AutoUpdate,
		Action: settings.Action, RejectMessage: settings.RejectMessage,
		LogBlocked: &settings.LogBlocked, ExtraSources: make([]fileBlocklistSource, 0, len(settings.ExtraSources)),
	}
	for _, source := range settings.ExtraSources {
		enabled := source.Enabled
		input.ExtraSources = append(input.ExtraSources, fileBlocklistSource{ID: source.ID, Type: source.Type, URL: source.URL, Format: source.Format, Enabled: &enabled})
	}
	validated, err := buildBlocklistsConfig(input)
	if err != nil {
		return err
	}
	sources := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, source := range validated.ExtraSources {
		sources.Content = append(sources.Content, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map", Content: []*yaml.Node{
			yamlScalar("!!str", "id"), yamlScalar("!!str", source.ID),
			yamlScalar("!!str", "type"), yamlScalar("!!str", source.Type),
			yamlScalar("!!str", "url"), yamlScalar("!!str", source.URL),
			yamlScalar("!!str", "format"), yamlScalar("!!str", source.Format),
			yamlScalar("!!str", "enabled"), yamlScalar("!!bool", strconv.FormatBool(source.Enabled)),
		}})
	}
	values := map[string]*yaml.Node{
		"enabled":        yamlScalar("!!bool", strconv.FormatBool(validated.Enabled)),
		"auto_update":    yamlScalar("!!bool", strconv.FormatBool(validated.AutoUpdate)),
		"action":         yamlScalar("!!str", validated.Action),
		"reject_message": yamlScalar("!!str", validated.RejectMessage),
		"log_blocked":    yamlScalar("!!bool", strconv.FormatBool(validated.LogBlocked)),
		"extra_sources":  sources,
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, readErr := os.ReadFile(path); readErr == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("failed to read %s: %w", path, readErr)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	security := yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "security")
	blocklists := yamlMappingChild(security, "blocklists")
	for key, value := range values {
		setYAMLMappingValue(blocklists, key, value)
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

// SetIPBlockConfig validates and persists manual IP-blocking policy without
// rewriting unrelated configuration values.
func SetIPBlockConfig(settings IPBlockConfig) error {
	values := fileIPBlock{
		Enabled: &settings.Enabled, Escalation: &settings.Escalation,
		FirstDuration: settings.FirstDuration.String(), MaxDuration: settings.MaxDuration.String(),
	}
	validated, err := buildIPBlockConfig(values)
	if err != nil {
		return err
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, readErr := os.ReadFile(path); readErr == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("failed to read %s: %w", path, readErr)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	ipBlock := yamlMappingChild(yamlMappingChild(yamlMappingChild(root.Content[0], "server"), "security"), "ip_block")
	setYAMLMappingValue(ipBlock, "enabled", yamlScalar("!!bool", strconv.FormatBool(validated.Enabled)))
	setYAMLMappingValue(ipBlock, "escalation", yamlScalar("!!bool", strconv.FormatBool(validated.Escalation)))
	setYAMLMappingValue(ipBlock, "first_duration", yamlScalar("!!str", validated.FirstDuration.String()))
	setYAMLMappingValue(ipBlock, "max_duration", yamlScalar("!!str", validated.MaxDuration.String()))
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

func yamlStringSequence(values []string) *yaml.Node {
	sequence := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	for _, value := range values {
		sequence.Content = append(sequence.Content, yamlScalar("!!str", value))
	}
	return sequence
}

func yamlSequenceNodes(values []*yaml.Node) *yaml.Node {
	sequence := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
	sequence.Content = append(sequence.Content, values...)
	return sequence
}

// SetBranding persists the public application title and tagline.
func SetBranding(title, tagline string) error {
	title = strings.TrimSpace(title)
	tagline = strings.TrimSpace(tagline)
	if title == "" || len(title) > 100 {
		return fmt.Errorf("server.branding.title: must contain 1 to 100 characters")
	}
	if len(tagline) > 200 {
		return fmt.Errorf("server.branding.tagline: must be at most 200 characters")
	}
	stored, err := loadFileConfig()
	if err != nil {
		return err
	}
	stored.Server.Branding.Title = title
	stored.Server.Branding.Tagline = tagline
	return persistOverlaySettings("branding.yml", "branding", stored.Server.Branding)
}

// SetBrandingAndUI persists public branding and theme settings in one atomic
// update to the branding area file.
func SetBrandingAndUI(title, tagline, theme, accent string) error {
	return SetBrandingAndUIImages(title, tagline, theme, accent, nil)
}

// SetBrandingAndUIImages atomically updates branding, visitor theme and any
// supplied branding image filenames in the branding area file.
func SetBrandingAndUIImages(title, tagline, theme, accent string, images map[string]string) error {
	title = strings.TrimSpace(title)
	tagline = strings.TrimSpace(tagline)
	if title == "" || len(title) > 100 {
		return fmt.Errorf("server.branding.title: must contain 1 to 100 characters")
	}
	if len(tagline) > 200 {
		return fmt.Errorf("server.branding.tagline: must be at most 200 characters")
	}
	ui, err := normalizeWebUISettings(theme, accent)
	if err != nil {
		return err
	}
	uiNode, err := yamlNodeForValue(fileWebUI(ui))
	if err != nil || uiNode.Kind != yaml.MappingNode {
		return fmt.Errorf("encode web.ui settings")
	}
	directory := paths.ConfigDropInDir()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create branding config directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("secure branding config directory: %w", err)
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(directory, "branding.yml")
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return fmt.Errorf("branding config file is not a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect branding config file: %w", err)
	}
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse branding config file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read branding config file: %w", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("branding config file must contain a YAML mapping")
	}
	sections := root.Content[0]
	server := yamlMappingChild(sections, "server")
	branding := yamlMappingChild(server, "branding")
	setYAMLMappingValue(branding, "title", yamlScalar("!!str", title))
	setYAMLMappingValue(branding, "tagline", yamlScalar("!!str", tagline))
	for key, value := range images {
		if key != "logo" && key != "favicon" && key != "og_image" {
			return fmt.Errorf("unsupported branding image key")
		}
		if value == "" || filepath.Base(value) != value || strings.ContainsAny(value, `/\\`) || !supportedBrandImageExtension(filepath.Ext(value)) {
			return fmt.Errorf("server.branding.%s: invalid asset filename", key)
		}
		if key == "og_image" {
			seo := yamlMappingChild(branding, "seo")
			setYAMLMappingValue(seo, "og_image", yamlScalar("!!str", value))
		} else {
			setYAMLMappingValue(branding, key, yamlScalar("!!str", value))
		}
	}
	web := yamlMappingChild(sections, "web")
	setYAMLMappingValue(web, "ui", uiNode)
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode branding config file: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

// PatchBrandingSettings atomically applies validated partial branding, SEO and
// visitor-theme updates to the canonical branding area file.
func PatchBrandingSettings(brandingPatch, seoPatch, uiPatch map[string]any) error {
	brandingAllowed := map[string]bool{"title": true, "tagline": true, "description": true, "favicon": true, "logo": true}
	seoAllowed := map[string]bool{"keywords": true, "author": true, "og_image": true, "twitter_handle": true, "title_separator": true, "meta_tags": true, "canonical": true, "noindex": true, "verification": true, "sitemap": true, "feed": true, "opengraph": true, "twitter": true}
	for key, value := range brandingPatch {
		if !brandingAllowed[key] {
			return fmt.Errorf("unknown branding key %q", key)
		}
		if key == "favicon" || key == "logo" {
			text, ok := value.(string)
			if !ok {
				return fmt.Errorf("server.branding.%s must be a string", key)
			}
			if err := ValidateBrandImageValue(text); err != nil {
				return fmt.Errorf("server.branding.%s: %w", key, err)
			}
		}
	}
	for key := range seoPatch {
		if !seoAllowed[key] {
			return fmt.Errorf("unknown SEO key %q", key)
		}
	}
	if value, ok := seoPatch["og_image"]; ok {
		text, valid := value.(string)
		if !valid {
			return fmt.Errorf("server.seo.og_image must be a string")
		}
		if err := ValidateBrandImageValue(text); err != nil {
			return fmt.Errorf("server.seo.og_image: %w", err)
		}
	}
	for key := range uiPatch {
		if key != "theme" && key != "accent" {
			return fmt.Errorf("unknown web.ui key %q", key)
		}
	}
	if len(uiPatch) > 0 {
		stored, err := loadFileConfig()
		if err != nil {
			return err
		}
		theme, accent := stored.Web.UI.Theme, stored.Web.UI.Accent
		if theme == "" {
			theme = "dark"
		}
		if value, ok := uiPatch["theme"]; ok {
			var valid bool
			theme, valid = value.(string)
			if !valid {
				return fmt.Errorf("web.ui.theme must be a string")
			}
		}
		if value, ok := uiPatch["accent"]; ok {
			var valid bool
			accent, valid = value.(string)
			if !valid {
				return fmt.Errorf("web.ui.accent must be a string")
			}
		}
		if _, err := normalizeWebUISettings(theme, accent); err != nil {
			return err
		}
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(paths.ConfigDropInDir(), "branding.yml")
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("create branding config directory: %w", err)
	}
	if err := os.Chmod(filepath.Dir(path), 0o700); err != nil {
		return fmt.Errorf("secure branding config directory: %w", err)
	}
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return fmt.Errorf("branding config file is not a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect branding config file: %w", err)
	}
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse branding config file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read branding config file: %w", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("branding config file must contain a YAML mapping")
	}
	serverNode := yamlMappingChild(root.Content[0], "server")
	brandingNode := yamlMappingChild(serverNode, "branding")
	for key, value := range brandingPatch {
		node, err := yamlNodeForValue(value)
		if err != nil {
			return fmt.Errorf("encode server.branding.%s", key)
		}
		setYAMLMappingValue(brandingNode, key, node)
	}
	if len(seoPatch) > 0 {
		seoNode := yamlMappingChild(brandingNode, "seo")
		for key, value := range seoPatch {
			node, err := yamlNodeForValue(value)
			if err != nil {
				return fmt.Errorf("encode server.seo.%s", key)
			}
			setYAMLMappingValue(seoNode, key, node)
		}
	}
	if len(uiPatch) > 0 {
		stored, err := loadFileConfig()
		if err != nil {
			return err
		}
		theme, accent := stored.Web.UI.Theme, stored.Web.UI.Accent
		if theme == "" {
			theme = "dark"
		}
		if value, ok := uiPatch["theme"].(string); ok {
			theme = value
		}
		if value, ok := uiPatch["accent"].(string); ok {
			accent = value
		}
		settings, err := normalizeWebUISettings(theme, accent)
		if err != nil {
			return err
		}
		uiNode, err := yamlNodeForValue(fileWebUI(settings))
		if err != nil {
			return fmt.Errorf("encode web.ui settings")
		}
		webNode := yamlMappingChild(root.Content[0], "web")
		setYAMLMappingValue(webNode, "ui", uiNode)
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode branding config file: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

// ValidateBrandImageValue checks URL, data URI and local-file branding values.
func ValidateBrandImageValue(value string) error {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil
	}
	if strings.HasPrefix(strings.ToLower(value), "data:") {
		if !validImageDataURI(value) {
			return fmt.Errorf("invalid image data URI or image exceeds 256 KiB")
		}
		return nil
	}
	if parsed, err := url.Parse(value); err == nil && parsed.Scheme != "" {
		if strings.EqualFold(parsed.Scheme, "https") && parsed.Hostname() != "" && parsed.User == nil && parsed.Fragment == "" {
			return nil
		}
		return fmt.Errorf("image URL must be a valid HTTPS URL")
	}
	if value == "." || value == ".." || filepath.Base(value) != value || strings.ContainsAny(value, `/\\`) || !supportedBrandImageExtension(filepath.Ext(value)) {
		return fmt.Errorf("asset filename is invalid")
	}
	directory := filepath.Join(paths.DataDir(), "assets")
	dirInfo, err := os.Lstat(directory)
	if err != nil || !dirInfo.IsDir() || dirInfo.Mode()&os.ModeSymlink != 0 || dirInfo.Mode().Perm() != 0o700 {
		return fmt.Errorf("asset file is unavailable")
	}
	info, err := os.Lstat(filepath.Join(directory, value))
	if err != nil || !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 || info.Mode().Perm() != 0o600 || info.Size() > paths.BrandAssetMaxSize {
		return fmt.Errorf("asset file is unavailable")
	}
	return nil
}

// BrandImageDataURITooLarge reports whether a syntactically decodable data URI
// exceeds the shared decoded-image byte limit.
func BrandImageDataURITooLarge(value string) bool {
	if !strings.HasPrefix(strings.ToLower(strings.TrimSpace(value)), "data:") {
		return false
	}
	_, payload, found := strings.Cut(strings.TrimSpace(value), ",")
	if !found {
		return false
	}
	header := strings.ToLower(strings.SplitN(strings.TrimSpace(value), ",", 2)[0])
	if strings.Contains(header, ";base64") {
		decoded, err := base64.StdEncoding.DecodeString(payload)
		return err == nil && int64(len(decoded)) > paths.BrandAssetMaxSize
	}
	decoded, err := url.PathUnescape(payload)
	return err == nil && int64(len(decoded)) > paths.BrandAssetMaxSize
}

func SetWebUISettings(theme, accent string) error {
	settings, err := normalizeWebUISettings(theme, accent)
	if err != nil {
		return err
	}
	return persistBrandingUISettings(fileWebUI(settings))
}

func normalizeWebUISettings(theme, accent string) (WebUIConfig, error) {
	theme = strings.ToLower(strings.TrimSpace(theme))
	if theme == "" {
		theme = "dark"
	}
	if theme != "dark" && theme != "light" && theme != "auto" {
		return WebUIConfig{}, fmt.Errorf("web.ui.theme: choose dark, light, or auto")
	}
	accent = strings.TrimSpace(accent)
	if accent != "" && !webUIAccentPattern.MatchString(accent) {
		return WebUIConfig{}, fmt.Errorf("web.ui.accent: enter a six-digit #RRGGBB color or leave it empty")
	}
	return WebUIConfig{Theme: theme, Accent: strings.ToUpper(accent)}, nil
}

func persistBrandingUISettings(settings fileWebUI) error {
	directory := paths.ConfigDropInDir()
	if err := os.MkdirAll(directory, 0o700); err != nil {
		return fmt.Errorf("create branding config directory: %w", err)
	}
	if err := os.Chmod(directory, 0o700); err != nil {
		return fmt.Errorf("secure branding config directory: %w", err)
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := filepath.Join(directory, "branding.yml")
	if info, err := os.Lstat(path); err == nil && (info.Mode()&os.ModeSymlink != 0 || !info.Mode().IsRegular()) {
		return fmt.Errorf("branding config file is not a regular file")
	} else if err != nil && !os.IsNotExist(err) {
		return fmt.Errorf("inspect branding config file: %w", err)
	}
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("parse branding config file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("read branding config file: %w", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("branding config file must contain a YAML mapping")
	}
	ui, err := yamlNodeForValue(settings)
	if err != nil || ui.Kind != yaml.MappingNode {
		return fmt.Errorf("encode web.ui settings")
	}
	web := yamlMappingChild(root.Content[0], "web")
	setYAMLMappingValue(web, "ui", ui)
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("encode branding config file: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

func SetSEOVerification(input SEOVerificationInput) error {
	verification, err := validateSEOVerificationInput(input)
	if err != nil {
		return err
	}
	stored, err := loadFileConfig()
	if err != nil {
		return err
	}
	seo := fileSEO{}
	if stored.Server.Branding.SEO != nil {
		seo = *stored.Server.Branding.SEO
	} else if stored.Server.SEO != nil {
		seo = *stored.Server.SEO
	}
	seo.Verification = verification
	stored.Server.Branding.SEO = &seo
	return persistOverlaySettings("branding.yml", "branding", stored.Server.Branding)
}

func NormalizeSEOVerification(input SEOVerificationInput) ([]VerificationMetaTag, error) {
	verification, err := validateSEOVerificationInput(input)
	if err != nil {
		return nil, err
	}
	return buildVerificationMetaTags(verification), nil
}

func validateSEOVerificationInput(input SEOVerificationInput) (fileVerification, error) {
	result := fileVerification{}
	providers := []struct {
		key     string
		value   string
		max     int
		pattern *regexp.Regexp
		set     func(string)
	}{
		{"google", input.Google, 43, verificationGooglePattern, func(value string) { result.Google = value }},
		{"bing", input.Bing, 32, verificationUpperHexPattern, func(value string) { result.Bing = value }},
		{"yandex", input.Yandex, 32, verificationLowerHexPattern, func(value string) { result.Yandex = value }},
		{"baidu", input.Baidu, 32, verificationAlphaNumPattern, func(value string) { result.Baidu = value }},
		{"pinterest", input.Pinterest, 32, verificationLowerHexPattern, func(value string) { result.Pinterest = value }},
		{"facebook", input.Facebook, 64, verificationFacebookPattern, func(value string) { result.Facebook = value }},
	}
	for _, provider := range providers {
		value := strings.TrimSpace(provider.value)
		if value == "" {
			continue
		}
		if utf8.RuneCountInString(value) > provider.max || !provider.pattern.MatchString(value) {
			return fileVerification{}, fmt.Errorf("server.seo.verification.%s: invalid verification code", provider.key)
		}
		provider.set(value)
	}
	for _, tag := range input.Custom {
		name := strings.TrimSpace(tag.Name)
		property := strings.TrimSpace(tag.Property)
		content := strings.TrimSpace(tag.Content)
		if name == "" && property == "" && content == "" {
			continue
		}
		if (name == "") == (property == "") {
			return fileVerification{}, errors.New("server.seo.verification.custom: provide exactly one of name or property")
		}
		if content == "" || utf8.RuneCountInString(content) > 256 || (name != "" && !verificationCustomName.MatchString(name)) || (property != "" && !verificationCustomName.MatchString(property)) {
			return fileVerification{}, errors.New("server.seo.verification.custom: invalid tag name or content")
		}
		result.Custom = append(result.Custom, fileVerificationTag{Name: name, Property: property, Content: content})
	}
	return result, nil
}

// SetBackupSettings persists backup enablement and retention without exposing
// or changing the separately encrypted backup password.
func SetBackupSettings(settings BackupConfig) error {
	retention := settings.Retention
	if retention.MaxBackups < 1 {
		return fmt.Errorf("server.backup.retention.max_backups: value must be at least 1")
	}
	if retention.KeepWeekly < 0 {
		return fmt.Errorf("server.backup.retention.keep_weekly: value must be non-negative")
	}
	if retention.KeepMonthly < 0 {
		return fmt.Errorf("server.backup.retention.keep_monthly: value must be non-negative")
	}
	if retention.KeepYearly < 0 {
		return fmt.Errorf("server.backup.retention.keep_yearly: value must be non-negative")
	}
	if retention.MaxBackups > 7 {
		log.Printf("WARN: max_backups: %d exceeds recommended 7", retention.MaxBackups)
	}
	if retention.KeepWeekly > 8 {
		log.Printf("WARN: keep_weekly: %d exceeds recommended 8", retention.KeepWeekly)
	}
	if retention.KeepMonthly > 12 {
		log.Printf("WARN: keep_monthly: %d exceeds recommended 12", retention.KeepMonthly)
	}
	if retention.KeepYearly > 2 {
		log.Printf("WARN: keep_yearly: %d exceeds recommended 2", retention.KeepYearly)
	}
	retention.MaxTotalSize = strings.TrimSpace(retention.MaxTotalSize)
	if retention.MaxTotalSize == "" {
		retention.MaxTotalSize = "10%"
	}
	if err := backup.ValidateMaxTotalSize(retention.MaxTotalSize); err != nil {
		return fmt.Errorf("server.backup.retention.max_total_size: %w", err)
	}
	retentionNode := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	setYAMLMappingValue(retentionNode, "max_backups", yamlScalar("!!int", strconv.Itoa(retention.MaxBackups)))
	setYAMLMappingValue(retentionNode, "keep_weekly", yamlScalar("!!int", strconv.Itoa(retention.KeepWeekly)))
	setYAMLMappingValue(retentionNode, "keep_monthly", yamlScalar("!!int", strconv.Itoa(retention.KeepMonthly)))
	setYAMLMappingValue(retentionNode, "keep_yearly", yamlScalar("!!int", strconv.Itoa(retention.KeepYearly)))
	setYAMLMappingValue(retentionNode, "max_total_size", yamlScalar("!!str", retention.MaxTotalSize))
	return persistBackupSettings(settings, retentionNode)
}

// SetBackupPageSettings validates and atomically persists every editable backup
// and import setting in one server.yml replacement.
func SetBackupPageSettings(settings BackupConfig, imports ImportConfig) error {
	retention := settings.Retention
	if retention.MaxBackups < 1 || retention.KeepWeekly < 0 || retention.KeepMonthly < 0 || retention.KeepYearly < 0 {
		return fmt.Errorf("backup retention counts are outside their allowed range")
	}
	if err := backup.ValidateMaxTotalSize(strings.TrimSpace(retention.MaxTotalSize)); err != nil {
		return fmt.Errorf("backup.retention.max_total_size: %w", err)
	}
	if _, err := parseBuildSize(imports.MaxArchiveSize, 0, "import.max_archive_size"); err != nil {
		return err
	}
	if _, err := parseBuildSize(imports.MaxExpandedSize, 0, "import.max_expanded_size"); err != nil {
		return err
	}
	if _, err := parseBuildSize(imports.MaxFileSize, 0, "import.max_file_size"); err != nil {
		return err
	}
	if imports.MaxFiles < 1 || imports.MaxRatio < 1 {
		return fmt.Errorf("import.max_files and import.max_ratio must be at least 1")
	}
	if strings.TrimSpace(settings.Schedule) == "" {
		return fmt.Errorf("backup.schedule must not be empty")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	return persistBackupPageSettings(settings, imports)
}

func yamlScalar(tag, value string) *yaml.Node {
	return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: value}
}

func yamlMapping(values map[string]*yaml.Node) *yaml.Node {
	keys := make([]string, 0, len(values))
	for key := range values {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	mapping := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	for _, key := range keys {
		mapping.Content = append(mapping.Content, yamlScalar("!!str", key), values[key])
	}
	return mapping
}

func persistBackupSettings(settings BackupConfig, retention *yaml.Node) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, readErr := os.ReadFile(path); readErr == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("failed to read %s: %w", path, readErr)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	server := yamlMappingChild(root.Content[0], "server")
	backupNode := yamlMappingChild(server, "backup")
	setYAMLMappingValue(backupNode, "enabled", yamlScalar("!!bool", strconv.FormatBool(settings.Enabled)))
	setYAMLMappingValue(backupNode, "hourly_enabled", yamlScalar("!!bool", strconv.FormatBool(settings.HourlyEnabled)))
	setYAMLMappingValue(backupNode, "retention", retention)
	tasks := yamlMappingChild(root.Content[0], "scheduler")
	daily := yamlMappingChild(tasks, "backup_daily")
	hourly := yamlMappingChild(tasks, "backup_hourly")
	setYAMLMappingValue(daily, "enabled", yamlScalar("!!bool", strconv.FormatBool(settings.Enabled)))
	setYAMLMappingValue(hourly, "enabled", yamlScalar("!!bool", strconv.FormatBool(settings.Enabled && settings.HourlyEnabled)))
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

func persistBackupPageSettings(settings BackupConfig, imports ImportConfig) error {
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	server := yamlMappingChild(root.Content[0], "server")
	backupNode := yamlMappingChild(server, "backup")
	setYAMLMappingValue(backupNode, "enabled", yamlScalar("!!bool", strconv.FormatBool(settings.Enabled)))
	setYAMLMappingValue(backupNode, "hourly_enabled", yamlScalar("!!bool", strconv.FormatBool(settings.HourlyEnabled)))
	retention := yamlMapping(nil)
	setYAMLMappingValue(retention, "max_backups", yamlScalar("!!int", strconv.Itoa(settings.Retention.MaxBackups)))
	setYAMLMappingValue(retention, "keep_weekly", yamlScalar("!!int", strconv.Itoa(settings.Retention.KeepWeekly)))
	setYAMLMappingValue(retention, "keep_monthly", yamlScalar("!!int", strconv.Itoa(settings.Retention.KeepMonthly)))
	setYAMLMappingValue(retention, "keep_yearly", yamlScalar("!!int", strconv.Itoa(settings.Retention.KeepYearly)))
	setYAMLMappingValue(retention, "max_total_size", yamlScalar("!!str", strings.TrimSpace(settings.Retention.MaxTotalSize)))
	setYAMLMappingValue(backupNode, "retention", retention)
	tasks := yamlMappingChild(root.Content[0], "scheduler")
	daily := yamlMappingChild(tasks, "backup_daily")
	hourly := yamlMappingChild(tasks, "backup_hourly")
	setYAMLMappingValue(daily, "schedule", yamlScalar("!!str", settings.Schedule))
	setYAMLMappingValue(daily, "enabled", yamlScalar("!!bool", strconv.FormatBool(settings.Enabled)))
	setYAMLMappingValue(hourly, "enabled", yamlScalar("!!bool", strconv.FormatBool(settings.Enabled && settings.HourlyEnabled)))
	importNode := yamlMappingChild(server, "import")
	setYAMLMappingValue(importNode, "max_archive_size", yamlScalar("!!str", strings.TrimSpace(imports.MaxArchiveSize)))
	setYAMLMappingValue(importNode, "max_expanded_size", yamlScalar("!!str", strings.TrimSpace(imports.MaxExpandedSize)))
	setYAMLMappingValue(importNode, "max_files", yamlScalar("!!int", strconv.Itoa(imports.MaxFiles)))
	setYAMLMappingValue(importNode, "max_file_size", yamlScalar("!!str", strings.TrimSpace(imports.MaxFileSize)))
	setYAMLMappingValue(importNode, "max_ratio", yamlScalar("!!int", strconv.Itoa(imports.MaxRatio)))
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

func persistServerSettings(section string, values map[string]*yaml.Node) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, readErr := os.ReadFile(path); readErr == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("failed to read %s: %w", path, readErr)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	serverNode := yamlMappingChild(root.Content[0], "server")
	sectionNode := serverNode
	if section != "" {
		sectionNode = yamlMappingChild(serverNode, section)
	}
	for key, value := range values {
		setYAMLMappingValue(sectionNode, key, value)
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

func persistTopLevelSettings(values map[string]*yaml.Node) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, readErr := os.ReadFile(path); readErr == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("failed to read %s: %w", path, readErr)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	for key, value := range values {
		setYAMLMappingValue(root.Content[0], key, value)
	}
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

// SaveClusterIdentity atomically persists this node's local cluster identity.
func SaveClusterIdentity(identity ClusterConfig) error {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, readErr := os.ReadFile(path); readErr == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("failed to read %s: %w", path, readErr)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	cluster := yamlMappingChild(root.Content[0], "cluster")
	setYAMLMappingValue(cluster, "node_id", yamlScalar("!!str", identity.NodeID))
	setYAMLMappingValue(cluster, "display_name", yamlScalar("!!str", identity.DisplayName))
	setYAMLMappingValue(cluster, "public_url", yamlScalar("!!str", identity.PublicURL))
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

// ClusterJoinFiles contains the connection settings and private files received
// through the encrypted cluster bootstrap exchange.
type ClusterJoinFiles struct {
	Database             DatabaseConfig
	Cache                CacheConfig
	EncryptionKey        string
	EncryptionKeyVersion int
	Cluster              ClusterConfig
	Secrets              map[string]string
	AppSecrets           map[string]string
	TLSFiles             map[string][]byte
}

var clusterNodeIDForConfig = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$`)

// ApplyClusterJoinFiles atomically replaces local database/cache credentials,
// the shared encryption key and the supplied shared secrets. Every file is
// restored to its previous bytes if any part of the write fails.
func ApplyClusterJoinFiles(join ClusterJoinFiles) error {
	if err := validateEncryptionKey(join.EncryptionKey); err != nil {
		return fmt.Errorf("cluster join encryption key is invalid: %w", err)
	}
	if join.EncryptionKeyVersion < 1 || !clusterNodeIDForConfig.MatchString(join.Cluster.NodeID) || strings.TrimSpace(join.Cluster.DisplayName) == "" || strings.TrimSpace(join.Cluster.PublicURL) == "" {
		return fmt.Errorf("cluster join node identity or encryption key version is invalid")
	}
	if join.Database.Driver == "" && join.Database.Type == "" && join.Database.URL == "" {
		return fmt.Errorf("cluster join database settings are incomplete")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("create config directory: %w", err)
	}
	if err := os.Chmod(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("secure config directory: %w", err)
	}
	configPath := paths.ConfigFile()
	secretPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	configRoot, err := readYAMLDocument(configPath)
	if err != nil {
		return err
	}
	secretRoot, err := readYAMLDocument(secretPath)
	if err != nil {
		return err
	}
	root := configRoot.Content[0]
	db := yamlMappingChild(root, "db")
	if legacyServer := yamlMappingExistingChild(root, "server"); legacyServer != nil {
		if legacyDatabase := yamlMappingExistingChild(legacyServer, "database"); legacyDatabase != nil {
			for _, name := range []string{"url", "token", "password"} {
				yamlMappingDelete(legacyDatabase, name)
			}
		}
	}
	database := join.Database
	driver := firstConfigString(database.Driver, database.Type)
	setYAMLMappingValue(db, "driver", yamlScalar("!!str", driver))
	for _, name := range []string{"url", "token", "password"} {
		yamlMappingDelete(db, name)
	}
	setYAMLMappingValue(db, "host", yamlScalar("!!str", database.Host))
	setYAMLMappingValue(db, "port", yamlScalar("!!str", database.Port))
	setYAMLMappingValue(db, "name", yamlScalar("!!str", database.Name))
	setYAMLMappingValue(db, "username", yamlScalar("!!str", database.Username))
	setYAMLMappingValue(db, "sslmode", yamlScalar("!!str", database.SSLMode))
	setYAMLMappingValue(db, "ssl_ca", yamlScalar("!!str", database.SSLCa))
	setYAMLMappingValue(db, "ssl_cert", yamlScalar("!!str", database.SSLCert))
	setYAMLMappingValue(db, "ssl_key", yamlScalar("!!str", database.SSLKey))
	if database.URL != "" {
		dbSecrets := yamlMappingChild(secretRoot.Content[0], "db")
		setYAMLMappingValue(dbSecrets, "url", yamlScalar("!!str", database.URL))
		yamlMappingDelete(dbSecrets, "password")
		yamlMappingDelete(dbSecrets, "token")
	} else {
		yamlMappingDelete(yamlMappingChild(secretRoot.Content[0], "db"), "url")
		if database.Password != "" {
			setYAMLMappingValue(yamlMappingChild(secretRoot.Content[0], "db"), "password", yamlScalar("!!str", database.Password))
		}
		if database.Token != "" {
			setYAMLMappingValue(yamlMappingChild(secretRoot.Content[0], "db"), "token", yamlScalar("!!str", database.Token))
		} else {
			yamlMappingDelete(yamlMappingChild(secretRoot.Content[0], "db"), "token")
		}
	}
	cache := join.Cache
	cacheNode := yamlMappingChild(root, "cache")
	for _, name := range []string{"url", "password"} {
		yamlMappingDelete(cacheNode, name)
	}
	setYAMLMappingValue(cacheNode, "type", yamlScalar("!!str", cache.Type))
	setYAMLMappingValue(cacheNode, "host", yamlScalar("!!str", cache.Host))
	setYAMLMappingValue(cacheNode, "port", yamlScalar("!!int", strconv.Itoa(cache.Port)))
	setYAMLMappingValue(cacheNode, "username", yamlScalar("!!str", cache.Username))
	setYAMLMappingValue(cacheNode, "db", yamlScalar("!!int", strconv.Itoa(cache.DB)))
	setYAMLMappingValue(cacheNode, "tls", yamlScalar("!!bool", strconv.FormatBool(cache.TLS)))
	setYAMLMappingValue(cacheNode, "tls_skip_verify", yamlScalar("!!bool", strconv.FormatBool(cache.TLSSkipVerify)))
	setYAMLMappingValue(cacheNode, "tls_ca", yamlScalar("!!str", cache.TLSCA))
	setYAMLMappingValue(cacheNode, "tls_cert", yamlScalar("!!str", cache.TLSCert))
	setYAMLMappingValue(cacheNode, "tls_key", yamlScalar("!!str", cache.TLSKey))
	if cache.URL != "" {
		setYAMLMappingValue(yamlMappingChild(secretRoot.Content[0], "cache"), "url", yamlScalar("!!str", cache.URL))
		yamlMappingDelete(yamlMappingChild(secretRoot.Content[0], "cache"), "password")
	} else {
		yamlMappingDelete(yamlMappingChild(secretRoot.Content[0], "cache"), "url")
		if cache.Password != "" {
			setYAMLMappingValue(yamlMappingChild(secretRoot.Content[0], "cache"), "password", yamlScalar("!!str", cache.Password))
		} else {
			yamlMappingDelete(yamlMappingChild(secretRoot.Content[0], "cache"), "password")
		}
	}
	security := yamlMappingChild(secretRoot.Content[0], "security")
	setYAMLMappingValue(security, "encryption_key", yamlScalar("!!str", join.EncryptionKey))
	setYAMLMappingValue(security, "encryption_key_version", yamlScalar("!!int", strconv.Itoa(join.EncryptionKeyVersion)))
	clusterNode := yamlMappingChild(root, "cluster")
	setYAMLMappingValue(clusterNode, "enabled", yamlScalar("!!bool", "true"))
	setYAMLMappingValue(clusterNode, "node_id", yamlScalar("!!str", join.Cluster.NodeID))
	setYAMLMappingValue(clusterNode, "display_name", yamlScalar("!!str", join.Cluster.DisplayName))
	setYAMLMappingValue(clusterNode, "public_url", yamlScalar("!!str", join.Cluster.PublicURL))
	for path, value := range join.Secrets {
		parts := strings.Split(path, ".")
		if len(parts) < 2 || len(parts) > 8 {
			return fmt.Errorf("cluster join secret path is invalid")
		}
		parent := secretRoot.Content[0]
		for index, part := range parts[:len(parts)-1] {
			if part == "" {
				return fmt.Errorf("cluster join secret path is invalid")
			}
			if strings.HasPrefix(part, "#") {
				sequenceIndex, parseErr := strconv.Atoi(strings.TrimPrefix(part, "#"))
				if parent.Kind != yaml.SequenceNode || parseErr != nil || sequenceIndex < 0 || sequenceIndex > 1000 {
					return fmt.Errorf("cluster join secret path has an invalid sequence index")
				}
				for len(parent.Content) <= sequenceIndex {
					parent.Content = append(parent.Content, &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"})
				}
				parent = parent.Content[sequenceIndex]
				continue
			}
			if parent.Kind != yaml.MappingNode {
				return fmt.Errorf("cluster join secret path does not match the local secret structure")
			}
			if index+1 < len(parts) && strings.HasPrefix(parts[index+1], "#") {
				sequence := yamlMappingValue(parent, part)
				if sequence == nil || sequence.Kind != yaml.SequenceNode {
					sequence = &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
					setYAMLMappingValue(parent, part, sequence)
				}
				parent = sequence
			} else {
				parent = yamlMappingChild(parent, part)
			}
		}
		leaf := parts[len(parts)-1]
		if leaf == "" {
			return fmt.Errorf("cluster join secret path is invalid")
		}
		if strings.HasPrefix(leaf, "#") {
			sequenceIndex, parseErr := strconv.Atoi(strings.TrimPrefix(leaf, "#"))
			if parent.Kind != yaml.SequenceNode || parseErr != nil || sequenceIndex < 0 || sequenceIndex > 1000 {
				return fmt.Errorf("cluster join secret path has an invalid sequence index")
			}
			for len(parent.Content) <= sequenceIndex {
				parent.Content = append(parent.Content, yamlScalar("!!str", ""))
			}
			parent.Content[sequenceIndex] = yamlScalar("!!str", value)
			continue
		}
		if parent.Kind == yaml.MappingNode {
			setYAMLMappingValue(parent, leaf, yamlScalar("!!str", value))
			continue
		}
		return fmt.Errorf("cluster join secret path does not match the local secret structure")
	}
	configData, err := yaml.Marshal(configRoot)
	if err != nil {
		return fmt.Errorf("encode server configuration: %w", err)
	}
	secretData, err := yaml.Marshal(secretRoot)
	if err != nil {
		return fmt.Errorf("encode shared secrets: %w", err)
	}
	updates := map[string][]byte{configPath: configData, secretPath: secretData}
	sslDir := paths.SSLDir()
	if len(join.TLSFiles) > 0 {
		info, err := os.Lstat(sslDir)
		if os.IsNotExist(err) {
			if err := os.MkdirAll(sslDir, 0o700); err != nil {
				return fmt.Errorf("create connection TLS directory: %w", err)
			}
			info, err = os.Lstat(sslDir)
		}
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("connection TLS directory is unsafe")
		}
		if err := os.Chmod(sslDir, 0o700); err != nil {
			return fmt.Errorf("secure connection TLS directory: %w", err)
		}
	}
	for name, contents := range join.TLSFiles {
		clean := filepath.Clean(name)
		if clean == "." || filepath.IsAbs(name) || clean != name || strings.HasPrefix(clean, "..") || strings.ContainsAny(name, "\\\x00") || len(contents) > 1<<20 {
			return fmt.Errorf("cluster join TLS file name or size is invalid")
		}
		updates[filepath.Join(sslDir, clean)] = contents
	}
	return writeConfigFilesTransaction(updates)
}

// ApplyClusterLeaveSQLite switches this node's persisted database mode to
// SQLite after its data has been exported and verified locally.
func ApplyClusterLeaveSQLite(sharedSettings map[string]string, standaloneKey string, standaloneSecrets map[string]string) error {
	_, err := ApplyClusterLeaveSQLitePrepared(sharedSettings, standaloneKey, standaloneSecrets)
	return err
}

func ApplyClusterLeaveSQLitePrepared(sharedSettings map[string]string, standaloneKey string, standaloneSecrets map[string]string) (func() error, error) {
	if validateEncryptionKey(standaloneKey) != nil {
		return nil, fmt.Errorf("standalone encryption key is invalid")
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	configPath := paths.ConfigFile()
	secretPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	configRoot, err := readYAMLDocument(configPath)
	if err != nil {
		return nil, err
	}
	secretRoot, err := readYAMLDocument(secretPath)
	if err != nil {
		return nil, err
	}
	root := configRoot.Content[0]
	database := yamlMappingChild(root, "db")
	setYAMLMappingValue(database, "driver", yamlScalar("!!str", "sqlite"))
	for _, name := range []string{"url", "token", "host", "port", "name", "username", "password", "sslmode", "ssl_ca", "ssl_cert", "ssl_key", "replicas", "replica_urls"} {
		yamlMappingDelete(database, name)
	}
	yamlMappingDelete(root, "cluster")
	secretMapping := secretRoot.Content[0]
	secretMapping.Content = nil
	security := yamlMappingChild(yamlMappingChild(secretMapping, "server"), "security")
	setYAMLMappingValue(security, "encryption_key", yamlScalar("!!str", standaloneKey))
	setYAMLMappingValue(security, "encryption_key_version", yamlScalar("!!int", "1"))
	for path, value := range standaloneSecrets {
		if path == "" || !strings.HasPrefix(value, "enc:v1:") || path == "security.encryption_key" || path == "security.encryption_key_version" {
			return nil, fmt.Errorf("standalone secret export contains an invalid entry")
		}
		parts := strings.Split(path, ".")
		if len(parts) > 32 {
			return nil, fmt.Errorf("standalone secret path is invalid")
		}
		parent := secretMapping
		for _, part := range parts[:len(parts)-1] {
			if part == "" || strings.ContainsAny(part, "\x00\r\n") {
				return nil, fmt.Errorf("standalone secret path is invalid")
			}
			parent = yamlMappingChild(parent, part)
		}
		last := parts[len(parts)-1]
		if last == "" || strings.ContainsAny(last, "\x00\r\n") {
			return nil, fmt.Errorf("standalone secret path is invalid")
		}
		setYAMLMappingValue(parent, last, yamlScalar("!!str", value))
	}
	configData, err := yaml.Marshal(configRoot)
	if err != nil {
		return nil, fmt.Errorf("encode standalone database configuration: %w", err)
	}
	secretData, err := yaml.Marshal(secretRoot)
	if err != nil {
		return nil, fmt.Errorf("encode standalone database secrets: %w", err)
	}
	settingsNode, err := clusterLeaveSettingsNode(sharedSettings)
	if err != nil {
		return nil, err
	}
	settingsNode.HeadComment = "Generated from the cluster database. Do not edit: change shared settings in the admin panel, the CLI or the API."
	updates := map[string][]byte{configPath: configData, secretPath: secretData}
	if settingsNode != nil {
		settingsDir := filepath.Join(paths.ConfigDir(), "server.d")
		if err := os.MkdirAll(settingsDir, 0o700); err != nil {
			return nil, fmt.Errorf("create standalone settings directory: %w", err)
		}
		info, err := os.Lstat(settingsDir)
		if err != nil || !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
			return nil, fmt.Errorf("standalone settings directory is unsafe")
		}
		if err := os.Chmod(settingsDir, 0o700); err != nil {
			return nil, fmt.Errorf("secure standalone settings directory: %w", err)
		}
		settingsData, err := yaml.Marshal(settingsNode)
		if err != nil {
			return nil, fmt.Errorf("encode shared settings for standalone mode: %w", err)
		}
		updates[filepath.Join(settingsDir, "cluster.yml")] = settingsData
	}
	rollback, err := writeConfigFilesTransactionWithRollback(updates)
	if err != nil {
		return nil, err
	}
	return func() error {
		configWriteMu.Lock()
		defer configWriteMu.Unlock()
		return rollback()
	}, nil
}

func clusterLeaveSettingsNode(settings map[string]string) (*yaml.Node, error) {
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	for path, encoded := range settings {
		parts := strings.Split(path, ".")
		if len(parts) == 0 || len(parts) > 32 {
			return nil, fmt.Errorf("shared cluster setting path is invalid")
		}
		for _, part := range parts {
			if part == "" || strings.ContainsAny(part, "\x00\r\n") {
				return nil, fmt.Errorf("shared cluster setting path is invalid")
			}
		}
		if clusterLeaveNodeLocalSetting(path) {
			return nil, fmt.Errorf("shared cluster settings contain node-local key %q", path)
		}
		var value any
		decoder := json.NewDecoder(strings.NewReader(encoded))
		decoder.UseNumber()
		if err := decoder.Decode(&value); err != nil || decoder.Decode(new(any)) != io.EOF {
			return nil, fmt.Errorf("shared cluster setting %q is not valid JSON", path)
		}
		valueNode, err := clusterLeaveValueNode(value)
		if err != nil {
			return nil, fmt.Errorf("decode shared cluster setting %q: %w", path, err)
		}
		parent := root.Content[0]
		for _, part := range parts[:len(parts)-1] {
			child := yamlMappingValue(parent, part)
			if child == nil {
				child = yamlMappingChild(parent, part)
			} else if child.Kind != yaml.MappingNode {
				return nil, fmt.Errorf("shared cluster setting %q conflicts with a parent value", path)
			}
			parent = child
		}
		leaf := parts[len(parts)-1]
		if existing := yamlMappingValue(parent, leaf); existing != nil {
			return nil, fmt.Errorf("shared cluster setting %q is duplicated", path)
		}
		setYAMLMappingValue(parent, leaf, valueNode)
	}
	return root, nil
}

func clusterLeaveNodeLocalSetting(path string) bool {
	switch path {
	case "database", "db", "cache", "ssl", "trusted_proxies", "server.port", "server.address", "server.fqdn", "server.mode", "server.api_version", "server.baseurl", "server.pid", "server.daemonize", "cluster.enabled", "cluster.node_id", "cluster.display_name", "cluster.public_url":
		return true
	}
	return strings.HasPrefix(path, "debug.") || strings.HasPrefix(path, "cluster.") && path != "cluster.prune_after"
}

func clusterLeaveValueNode(value any) (*yaml.Node, error) {
	switch typed := value.(type) {
	case nil:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!null", Value: "null"}, nil
	case bool:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(typed)}, nil
	case string:
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: typed}, nil
	case json.Number:
		tag := "!!int"
		if strings.ContainsAny(typed.String(), ".eE") {
			tag = "!!float"
		}
		return &yaml.Node{Kind: yaml.ScalarNode, Tag: tag, Value: typed.String()}, nil
	case []any:
		node := &yaml.Node{Kind: yaml.SequenceNode, Tag: "!!seq"}
		for _, item := range typed {
			child, err := clusterLeaveValueNode(item)
			if err != nil {
				return nil, err
			}
			node.Content = append(node.Content, child)
		}
		return node, nil
	case map[string]any:
		keys := make([]string, 0, len(typed))
		for key := range typed {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		node := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		for _, key := range keys {
			child, err := clusterLeaveValueNode(typed[key])
			if err != nil {
				return nil, err
			}
			node.Content = append(node.Content, yamlScalar("!!str", key), child)
		}
		return node, nil
	default:
		return nil, fmt.Errorf("unsupported JSON value type %T", value)
	}
}

func firstConfigString(values ...string) string {
	for _, value := range values {
		if strings.TrimSpace(value) != "" {
			return strings.TrimSpace(value)
		}
	}
	return ""
}

func writeConfigFilesTransaction(updates map[string][]byte) error {
	_, err := writeConfigFilesTransactionWithRollback(updates)
	return err
}

func writeConfigFilesTransactionWithRollback(updates map[string][]byte) (func() error, error) {
	type original struct {
		path   string
		data   []byte
		exists bool
	}
	pathsToRestore := make([]original, 0, len(updates))
	for path := range updates {
		info, err := os.Lstat(path)
		switch {
		case err == nil:
			if !info.Mode().IsRegular() || info.Mode()&os.ModeSymlink != 0 {
				return nil, fmt.Errorf("refusing to replace unsafe config file %s", path)
			}
			data, err := os.ReadFile(path)
			if err != nil {
				return nil, fmt.Errorf("read existing config file %s: %w", path, err)
			}
			pathsToRestore = append(pathsToRestore, original{path: path, data: data, exists: true})
		case os.IsNotExist(err):
			pathsToRestore = append(pathsToRestore, original{path: path})
		default:
			return nil, fmt.Errorf("inspect config file %s: %w", path, err)
		}
	}
	rollback := func() error {
		var rollbackErr error
		for _, item := range pathsToRestore {
			if item.exists {
				rollbackErr = errors.Join(rollbackErr, writeConfigFileAtomic(item.path, item.data))
			} else if err := os.Remove(item.path); err != nil && !os.IsNotExist(err) {
				rollbackErr = errors.Join(rollbackErr, err)
			}
		}
		return rollbackErr
	}
	for path, data := range updates {
		if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
			return nil, errors.Join(fmt.Errorf("create config directory for %s: %w", path, err), rollback())
		}
		if err := writeConfigFileAtomic(path, data); err != nil {
			return nil, errors.Join(fmt.Errorf("write cluster join file %s: %w", path, err), rollback())
		}
	}
	return rollback, nil
}

// SetMode persists the selected server mode without dropping other settings.
func SetMode(mode string) error {
	mode = strings.ToLower(strings.TrimSpace(mode))
	switch mode {
	case "prod":
		mode = "production"
	case "dev", "devel":
		mode = "development"
	case "production", "development", "debug":
	default:
		return fmt.Errorf("server.mode: unsupported value %q", mode)
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, readErr := os.ReadFile(path); readErr == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(readErr) {
		return fmt.Errorf("failed to read %s: %w", path, readErr)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	serverNode := yamlMappingChild(root.Content[0], "server")
	setYAMLMappingValue(serverNode, "mode", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: mode})
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	if err := os.MkdirAll(paths.ConfigDir(), 0o700); err != nil {
		return fmt.Errorf("failed to create config directory: %w", err)
	}
	return writeConfigFileAtomic(path, data)
}

func writeConfigFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".server-*.yml")
	if err != nil {
		return fmt.Errorf("failed to create temporary config: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to secure temporary config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write temporary config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to sync temporary config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close temporary config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("failed to replace %s: %w", path, err)
	}
	if dirFile, err := os.Open(dir); err == nil {
		defer func() { _ = dirFile.Close() }()
		if err := dirFile.Sync(); err != nil {
			return fmt.Errorf("failed to sync config directory: %w", err)
		}
	}
	return nil
}

func buildSchedulerConfig(input fileScheduler) (SchedulerConfig, error) {
	applySchedulerDefaults(&input)
	window, err := time.ParseDuration(input.CatchUpWindow)
	if err != nil || window <= 0 {
		return SchedulerConfig{}, fmt.Errorf("scheduler.catch_up_window: invalid duration %q", input.CatchUpWindow)
	}
	result := SchedulerConfig{Timezone: input.Timezone, CatchUpWindow: window, Tasks: make(map[string]SchedulerTaskConfig, len(input.Tasks))}
	for id, task := range input.Tasks {
		retryDelay, err := time.ParseDuration(task.RetryDelay)
		if err != nil || retryDelay <= 0 {
			return SchedulerConfig{}, fmt.Errorf("scheduler.%s.retry_delay: invalid duration %q", id, task.RetryDelay)
		}
		timeout, err := time.ParseDuration(task.Timeout)
		if err != nil || timeout <= 0 {
			return SchedulerConfig{}, fmt.Errorf("scheduler.%s.timeout: invalid duration %q", id, task.Timeout)
		}
		enabled := task.Enabled != nil && *task.Enabled
		retry := task.RetryOnFail != nil && *task.RetryOnFail
		result.Tasks[id] = SchedulerTaskConfig{Schedule: task.Schedule, Enabled: enabled, RetryOnFail: retry, RetryDelay: retryDelay, Timeout: timeout}
	}
	return result, nil
}

// SaveMCPHelp persists the operator-managed project Markdown in server.yml.
func SaveMCPHelp(content string) error {
	content = strings.TrimSpace(content)
	if content == "" {
		return fmt.Errorf("server.pages.help.mcp must not be empty")
	}
	if len(content) > MaxMCPHelpBytes {
		return fmt.Errorf("server.pages.help.mcp exceeds %d bytes", MaxMCPHelpBytes)
	}

	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	return saveAreaMCPHelp(content)
}

// TLSVersion resolves a server.yml min_version name to its crypto/tls
// constant. Unknown or empty values fall back to TLS 1.2, so a typo weakens
// nothing — it just fails to raise the floor.
func TLSVersion(name string) uint16 {
	switch strings.ToUpper(strings.ReplaceAll(name, " ", "")) {
	case "TLS1.3", "TLSV1.3", "1.3":
		return tls.VersionTLS13
	default:
		return tls.VersionTLS12
	}
}

// adminPathReserved lists the segments already mounted directly under /server.
// An operator who set admin_path to one of these would shadow a built-in route,
// so the value is rejected at startup rather than silently taking precedence.
var adminPathReserved = map[string]bool{
	"about":       true,
	"api":         true,
	"auth":        true,
	"contact":     true,
	"docs":        true,
	"healthz":     true,
	"help":        true,
	"preferences": true,
	"privacy":     true,
	"static":      true,
	".well-known": true,
}

// SafeAdminPath normalizes and validates the configured admin panel segment.
// It rejects traversal, uppercase, separators, and any reserved segment.
func SafeAdminPath(input string) (string, error) {
	path := strings.Trim(strings.TrimSpace(input), "/")
	if path == "" {
		path = defaultAdminPath
	}

	if strings.ContainsAny(path, "/\\") {
		return "", fmt.Errorf("%q must be a single path segment", path)
	}
	if path != strings.ToLower(path) {
		return "", fmt.Errorf("%q must be lowercase", path)
	}
	for _, r := range path {
		isAllowed := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '-'
		if !isAllowed {
			return "", fmt.Errorf("%q contains an invalid character %q", path, r)
		}
	}
	if adminPathReserved[path] {
		return "", fmt.Errorf("%q is reserved and would shadow a built-in route", path)
	}

	return path, nil
}

// SafeBaseURL validates and normalizes the configured URL path prefix.
func SafeBaseURL(input string) (string, error) {
	value := strings.TrimSpace(input)
	if value == "" || value == "/" {
		return "/", nil
	}
	if !strings.HasPrefix(value, "/") || strings.HasSuffix(value, "/") || strings.ContainsAny(value, "\\?#%") {
		return "", fmt.Errorf("must be an absolute URL path without a trailing slash")
	}
	for _, segment := range strings.Split(strings.TrimPrefix(value, "/"), "/") {
		if segment == "" || segment == "." || segment == ".." {
			return "", fmt.Errorf("contains an invalid path segment")
		}
		for _, character := range segment {
			if (character < 'a' || character > 'z') && (character < '0' || character > '9') && character != '_' && character != '-' {
				return "", fmt.Errorf("contains an invalid path character")
			}
		}
	}
	return value, nil
}

// loadFileConfig reads server.yml, returning a zero value when it is absent.
func loadFileConfig() (fileConfig, error) {
	merged := make(map[string]any)
	mainPath := paths.ConfigFile()
	mainPath, mainExists, err := secureConfigFile(mainPath)
	if err != nil {
		log.Printf("WARN: config: ignoring unsafe server.yml: %v", err)
		mainExists = false
	}
	firstRun := !mainExists
	if mainExists {
		mainData, readErr := os.ReadFile(mainPath)
		if readErr != nil {
			return fileConfig{}, fmt.Errorf("failed to read %s: %w", mainPath, readErr)
		}
		mainData = migrateLegacyRateLimitKeys(mainPath, mainData)
		mainData = migrateLegacyTLSKeys(mainPath, mainData)
		mainValues, valid := decodeConfigMap(mainPath, mainData)
		if valid {
			merged = mergeConfigValues(merged, mainValues)
		}
	}

	dropInDir := paths.ConfigDropInDir()
	entries, err := os.ReadDir(dropInDir)
	if err != nil && !os.IsNotExist(err) {
		return fileConfig{}, fmt.Errorf("failed to read drop-in directory %s: %w", dropInDir, err)
	}
	sort.SliceStable(entries, func(i, j int) bool {
		clusterName := func(name string) bool { return name == "cluster.yml" || name == "cluster.yaml" }
		if clusterName(entries[i].Name()) != clusterName(entries[j].Name()) {
			return !clusterName(entries[i].Name())
		}
		return entries[i].Name() < entries[j].Name()
	})
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") || (!strings.HasSuffix(name, ".yml") && !strings.HasSuffix(name, ".yaml")) {
			continue
		}
		path := filepath.Join(dropInDir, name)
		target, err := filepath.EvalSymlinks(path)
		if err != nil {
			if !os.IsNotExist(err) {
				log.Printf("config: ignoring unreadable drop-in %s: %v", path, err)
			}
			continue
		}
		relative, err := filepath.Rel(dropInDir, target)
		if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
			log.Printf("config: ignoring drop-in outside server.d: %s", path)
			continue
		}
		info, err := os.Stat(target)
		if err != nil || !info.Mode().IsRegular() {
			continue
		}
		if err := os.Chmod(target, 0o600); err != nil {
			log.Printf("WARN: config: ignoring drop-in with unsafe permissions %s", name)
			continue
		}
		data, err := os.ReadFile(target)
		if err != nil {
			log.Printf("config: ignoring unreadable drop-in %s: %v", path, err)
			continue
		}
		data = migrateLegacyRateLimitKeys(target, data)
		data = migrateLegacyTLSKeys(target, data)
		values, valid := decodeConfigMap(target, data)
		if !valid {
			continue
		}
		merged = mergeConfigValues(merged, values)
	}
	secretsPath := filepath.Join(paths.ConfigDir(), "secrets.yml")
	secretsUnreadable := false
	secretsErrorLine := 0
	secretsPath, secretsExist, secureErr := secureConfigFile(secretsPath)
	if secureErr != nil {
		log.Printf("WARN: config: ignoring unsafe secrets.yml: %v", secureErr)
		secretsUnreadable = true
		secretsExist = false
	}
	if secretsExist {
		secretData, err := os.ReadFile(secretsPath)
		if err != nil {
			secretsUnreadable = true
		} else {
			secrets, valid := decodeConfigMap(secretsPath, secretData)
			if valid {
				removeTLSCredentialsFromConfigMap(secrets)
				merged = mergeConfigValues(merged, secrets)
			} else {
				secretsUnreadable = true
				_, parseErr := sanitizeConfigMap(secretsPath, secretData)
				secretsErrorLine = configErrorLine(parseErr)
			}
		}
	}

	data, err := yaml.Marshal(merged)
	if err != nil {
		return fileConfig{}, fmt.Errorf("failed to merge configuration: %w", err)
	}
	var cfg fileConfig
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		log.Printf("WARN: config: invalid merged configuration; using defaults")
		return fileConfig{}, nil
	}
	cfg.Scheduler = mergeSchedulerConfig(cfg.Server.Scheduler, cfg.Scheduler)
	cfg.Server.Scheduler = cfg.Scheduler
	cfg.Server.Backup = mergeBackupConfig(cfg.Server.Backup, cfg.Backup)
	cfg.Database = mergeFileDatabase(cfg.Server.Database, cfg.Database)
	cfg.Server.Database = cfg.Database
	if !reflect.DeepEqual(cfg.SSL, fileSSL{}) {
		cfg.Server.SSL = cfg.SSL
	}
	cfg.SSL = cfg.Server.SSL
	if cfg.Database.Driver == "" {
		cfg.Database.Driver = defaultDatabase
		cfg.Server.Database.Driver = defaultDatabase
	}
	cfg.FirstRun = firstRun
	cfg.SecretsUnreadable = secretsUnreadable
	cfg.SecretsErrorLine = secretsErrorLine
	return cfg, nil
}

func mergeBackupConfig(legacy, canonical fileBackup) fileBackup {
	merged := legacy
	if canonical.Enabled != nil {
		merged.Enabled = canonical.Enabled
	}
	if canonical.HourlyEnabled != nil {
		merged.HourlyEnabled = canonical.HourlyEnabled
	}
	if canonical.Retention.MaxBackups != nil {
		merged.Retention.MaxBackups = canonical.Retention.MaxBackups
	}
	if canonical.Retention.KeepWeekly != 0 {
		merged.Retention.KeepWeekly = canonical.Retention.KeepWeekly
	}
	if canonical.Retention.KeepMonthly != 0 {
		merged.Retention.KeepMonthly = canonical.Retention.KeepMonthly
	}
	if canonical.Retention.KeepYearly != 0 {
		merged.Retention.KeepYearly = canonical.Retention.KeepYearly
	}
	if canonical.Retention.MaxTotalSize != "" {
		merged.Retention.MaxTotalSize = canonical.Retention.MaxTotalSize
	}
	if canonical.Encryption.Enabled {
		merged.Encryption.Enabled = true
	}
	return merged
}

func removeTLSCredentialsFromConfigMap(values map[string]any) {
	sslValues, ok := values["ssl"].(map[string]any)
	if !ok {
		return
	}
	letsencryptValues, ok := sslValues["letsencrypt"].(map[string]any)
	if ok {
		delete(letsencryptValues, "dns_credentials")
	}
}

// migrateLegacyRateLimitKeys renames legacy rate-limit roots in place while
// preserving YAML comments and ordering. A failed rewrite leaves the original
// bytes available to the current load path for legacy fallback parsing.
func migrateLegacyRateLimitKeys(path string, data []byte) []byte {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return data
	}
	root := document.Content[0]
	type legacyRateLimitAlias struct {
		parent  *yaml.Node
		key     string
		keyNode *yaml.Node
		value   *yaml.Node
	}
	legacy := []legacyRateLimitAlias{}
	for _, key := range []string{"rate_limit", "limits"} {
		if value := yamlMappingExistingChild(root, key); value != nil {
			legacy = append(legacy, legacyRateLimitAlias{parent: root, key: key, keyNode: yamlMappingExistingKey(root, key), value: value})
		}
	}
	if server := yamlMappingExistingChild(root, "server"); server != nil && server.Kind == yaml.MappingNode {
		for _, key := range []string{"rate_limit", "limits"} {
			if value := yamlMappingExistingChild(server, key); value != nil {
				legacy = append(legacy, legacyRateLimitAlias{parent: server, key: key, keyNode: yamlMappingExistingKey(server, key), value: value})
			}
		}
	}
	if len(legacy) == 0 {
		return data
	}
	canonical := yamlMappingExistingChild(root, "limit")
	canonicalValues := cloneYAMLNode(canonical)
	if canonical == nil {
		canonical = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLMappingValue(root, "limit", canonical)
	}
	conflicts := make(map[string]struct{})
	for _, alias := range legacy {
		if alias.value.Kind == yaml.MappingNode {
			mergeLegacyRateLimitMap(canonical, alias.value, "", conflicts, canonicalValues)
		}
	}
	if len(conflicts) > 0 {
		rateLimitConfigDegraded.Store(true)
	}
	for _, alias := range legacy {
		if alias.value.Kind == yaml.MappingNode {
			pruneNonconflictingRateLimitKeys(alias.value, "", conflicts)
		}
	}
	remove := func(mapping *yaml.Node, key string) {
		if mapping == nil || mapping.Kind != yaml.MappingNode {
			return
		}
		for index := 0; index+1 < len(mapping.Content); index += 2 {
			if mapping.Content[index].Value == key {
				mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
				return
			}
		}
	}
	for _, alias := range legacy {
		if alias.value.Kind != yaml.MappingNode || len(alias.value.Content) == 0 {
			if alias.keyNode != nil {
				if canonicalKey := yamlMappingExistingKey(root, "limit"); canonicalKey != nil {
					mergeYAMLComments(canonicalKey, alias.keyNode)
				}
			}
			remove(alias.parent, alias.key)
		}
	}
	updated, err := yaml.Marshal(&document)
	if err != nil {
		warnRateLimitMigration(path)
		return effectiveRateLimitConfig(data)
	}
	backup := path + ".bak"
	if err := writeConfigFileAtomic(backup, data); err != nil {
		if len(conflicts) > 0 {
			warnRateLimitConflict(path, conflicts)
		} else {
			warnRateLimitMigration(path)
		}
		return effectiveRateLimitConfig(updated)
	}
	if err := writeConfigFileAtomic(path, updated); err != nil {
		if len(conflicts) > 0 {
			warnRateLimitConflict(path, conflicts)
		} else {
			warnRateLimitMigration(path)
		}
		return effectiveRateLimitConfig(updated)
	}
	if len(conflicts) > 0 {
		warnRateLimitConflict(path, conflicts)
	}
	return effectiveRateLimitConfig(updated)
}

func migrateLegacyTLSKeys(path string, data []byte) []byte {
	var document yaml.Node
	if yaml.Unmarshal(data, &document) != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return data
	}
	root := document.Content[0]
	server := yamlMappingExistingChild(root, "server")
	legacySSL := yamlMappingExistingChild(server, "ssl")
	canonicalSSL := yamlMappingExistingChild(root, "ssl")
	changed := false
	providerConflict := false
	if canonicalSSL != nil && canonicalSSL.Kind != yaml.MappingNode {
		return recordTLSMigrationFailure(path, data, "canonical ssl value is not a map")
	}
	if legacySSL != nil && legacySSL.Kind == yaml.MappingNode {
		canonicalSSL = ensureYAMLMapping(root, "ssl")
		legacyLetsEncrypt := yamlMappingExistingChild(legacySSL, "letsencrypt")
		canonicalLetsEncrypt := ensureYAMLMapping(canonicalSSL, "letsencrypt")
		if canonicalLetsEncrypt.Kind != yaml.MappingNode {
			return recordTLSMigrationFailure(path, data, "canonical ssl.letsencrypt value is not a map")
		}
		legacyDNS01 := yamlMappingExistingChild(legacySSL, "dns01")
		canonicalProvider := yamlMappingExistingChild(canonicalLetsEncrypt, "dns_provider")
		if canonicalProvider != nil && canonicalProvider.Kind != yaml.ScalarNode {
			return recordTLSMigrationFailure(path, data, "canonical ssl.letsencrypt.dns_provider value is not a string")
		}
		aliasValues := []struct {
			path  string
			value *yaml.Node
		}{
			{path: "server.ssl.dns01.provider", value: yamlMappingExistingChild(legacyDNS01, "provider")},
			{path: "server.ssl.letsencrypt.provider", value: yamlMappingExistingChild(legacyLetsEncrypt, "provider")},
		}
		presentAliases := make([]struct {
			path  string
			value *yaml.Node
		}, 0, len(aliasValues))
		for _, alias := range aliasValues {
			if alias.value != nil {
				if alias.value.Kind != yaml.ScalarNode {
					return recordTLSMigrationFailure(path, data, "legacy TLS provider alias is not a string")
				}
				presentAliases = append(presentAliases, alias)
			}
		}
		if canonicalProvider == nil && len(presentAliases) == 2 && presentAliases[0].value.Value != presentAliases[1].value.Value {
			providerConflict = true
			tlsConfigDegraded.Store(true)
			warnTLSMigrationOnce.Do(func() {
				log.Printf("ERROR: conflicting TLS provider aliases %s and %s; neither was migrated", presentAliases[0].path, presentAliases[1].path)
			})
		} else if canonicalProvider == nil && len(presentAliases) > 0 {
			setYAMLMappingValue(canonicalLetsEncrypt, "dns_provider", cloneYAMLNode(presentAliases[0].value))
		}
		if canonicalProvider != nil || !providerConflict {
			for _, alias := range aliasValues {
				if alias.value != nil {
					removeYAMLMappingValue(legacyLetsEncrypt, "provider")
					removeYAMLMappingValue(legacyDNS01, "provider")
				}
			}
		}
		legacyCopy := cloneYAMLNode(legacySSL)
		removeYAMLMappingValue(legacyCopy, "dns01")
		legacyCopyLetsEncrypt := yamlMappingExistingChild(legacyCopy, "letsencrypt")
		removeYAMLMappingValue(legacyCopyLetsEncrypt, "provider")
		removeYAMLMappingValue(legacyCopyLetsEncrypt, "credentials_encrypted")
		mergeYAMLMappingMissing(canonicalSSL, legacyCopy)
		changed = true
		if err := migrateLegacyTLSCredentialJSON(root, legacySSL, legacyLetsEncrypt, canonicalLetsEncrypt); err != nil {
			return recordTLSMigrationFailure(path, data, err.Error())
		}
		if !providerConflict {
			removeYAMLMappingValue(server, "ssl")
		}
	}
	if canonicalSSL == nil {
		return data
	}
	letsencrypt := yamlMappingExistingChild(canonicalSSL, "letsencrypt")
	if letsencrypt != nil && letsencrypt.Kind == yaml.MappingNode {
		for index := 0; index+1 < len(letsencrypt.Content); index += 2 {
			name := letsencrypt.Content[index].Value
			const prefix = "dns_credentials_"
			if !strings.HasPrefix(name, prefix) || len(name) == len(prefix) {
				continue
			}
			credentialName := strings.TrimPrefix(name, prefix)
			credentials := yamlMappingExistingChild(letsencrypt, "dns_credentials")
			if credentials != nil && credentials.Kind != yaml.MappingNode {
				return recordTLSMigrationFailure(path, data, "canonical ssl.letsencrypt.dns_credentials value is not a map")
			}
			if credentials == nil {
				credentials = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
				setYAMLMappingValue(letsencrypt, "dns_credentials", credentials)
			}
			if yamlMappingExistingChild(credentials, credentialName) == nil {
				setYAMLMappingValue(credentials, credentialName, cloneYAMLNode(letsencrypt.Content[index+1]))
			} else {
				log.Printf("WARN: legacy ssl.letsencrypt.%s ignored because the canonical dns_credentials map contains %s", name, credentialName)
			}
			removeYAMLMappingValue(letsencrypt, name)
			changed = true
			index -= 2
		}
	}
	if !changed {
		return data
	}
	encoded, err := yaml.Marshal(&document)
	if err != nil {
		log.Printf("WARN: config: could not encode legacy TLS settings in %s: %v", path, err)
		return data
	}
	backupPath := path + ".bak"
	if err := writeConfigFileAtomic(backupPath, data); err != nil {
		log.Printf("WARN: config: could not back up legacy TLS settings in %s: %v", path, err)
		return encoded
	}
	if err := os.Chmod(backupPath, 0o600); err != nil {
		log.Printf("WARN: config: could not secure legacy TLS backup %s: %v", backupPath, err)
		return encoded
	}
	if err := writeConfigFileAtomic(path, encoded); err != nil {
		log.Printf("WARN: config: could not migrate legacy TLS settings in %s", path)
		return encoded
	}
	return encoded
}

func ensureYAMLMapping(parent *yaml.Node, key string) *yaml.Node {
	child := yamlMappingExistingChild(parent, key)
	if child == nil {
		child = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
		setYAMLMappingValue(parent, key, child)
	}
	return child
}

func mergeYAMLMappingMissing(destination, source *yaml.Node) {
	for index := 0; index+1 < len(source.Content); index += 2 {
		key := source.Content[index].Value
		incoming := source.Content[index+1]
		existing := yamlMappingExistingChild(destination, key)
		if existing == nil {
			setYAMLMappingValue(destination, key, cloneYAMLNode(incoming))
			continue
		}
		if existing.Kind == yaml.MappingNode && incoming.Kind == yaml.MappingNode {
			mergeYAMLMappingMissing(existing, incoming)
		}
	}
}

func recordTLSMigrationFailure(path string, data []byte, reason string) []byte {
	tlsConfigDegraded.Store(true)
	warnTLSMigrationOnce.Do(func() {
		log.Printf("ERROR: TLS configuration migration failed in %s: %s; legacy values were preserved", path, reason)
	})
	backup := path + ".bak"
	if err := writeConfigFileAtomic(backup, data); err != nil {
		log.Printf("ERROR: could not preserve TLS configuration backup %s: %v", backup, err)
		return data
	}
	if err := os.Chmod(backup, 0o600); err != nil {
		log.Printf("ERROR: could not secure TLS configuration backup %s: %v", backup, err)
	}
	return data
}

func migrateLegacyTLSCredentialJSON(root, legacySSL, legacyLetsEncrypt, canonicalLetsEncrypt *yaml.Node) error {
	legacyDNS01 := yamlMappingExistingChild(legacySSL, "dns01")
	entries := []struct {
		key     string
		context string
		parent  *yaml.Node
	}{
		{key: "credentials_encrypted", context: "server.ssl.dns01.credentials_encrypted", parent: legacyDNS01},
		{key: "credentials_encrypted", context: "server.ssl.letsencrypt.credentials_encrypted", parent: legacyLetsEncrypt},
	}
	for _, entry := range entries {
		legacyNode := yamlMappingExistingChild(entry.parent, entry.key)
		if legacyNode == nil {
			continue
		}
		provider := yamlMappingExistingChild(canonicalLetsEncrypt, "dns_provider")
		if provider == nil || provider.Kind != yaml.ScalarNode || strings.TrimSpace(provider.Value) == "" {
			return fmt.Errorf("encrypted legacy credentials have no DNS provider")
		}
		if legacyNode.Kind != yaml.ScalarNode || !strings.HasPrefix(legacyNode.Value, "enc:v1:") {
			return fmt.Errorf("encrypted legacy credential field is invalid")
		}
		key := legacyTLSMigrationEncryptionKey(root)
		if key == "" {
			return fmt.Errorf("encryption key is unavailable")
		}
		plaintext, err := decryptSecretAt(legacyNode.Value, key, entry.context)
		if err != nil {
			return fmt.Errorf("could not decrypt %s", entry.context)
		}
		var decoded map[string]string
		if err := json.Unmarshal([]byte(plaintext), &decoded); err != nil || decoded == nil || len(decoded) == 0 {
			return fmt.Errorf("%s is not a JSON credential object", entry.context)
		}
		credentials := yamlMappingExistingChild(canonicalLetsEncrypt, "dns_credentials")
		if credentials != nil && credentials.Kind != yaml.MappingNode {
			return fmt.Errorf("canonical dns_credentials value is not a map")
		}
		for name := range decoded {
			if strings.TrimSpace(name) == "" {
				return fmt.Errorf("legacy credential JSON contains an empty name")
			}
			if yamlMappingExistingChild(credentials, name) != nil {
				return fmt.Errorf("legacy credential JSON collides with %s", name)
			}
		}
		if credentials == nil {
			credentials = &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
			setYAMLMappingValue(canonicalLetsEncrypt, "dns_credentials", credentials)
		}
		for name, value := range decoded {
			encrypted, err := encryptSecretAt(value, key, tlsDNSCredentialsSecretPath+"."+name)
			if err != nil {
				return fmt.Errorf("could not encrypt migrated DNS credential")
			}
			setYAMLMappingValue(credentials, name, yamlScalar("!!str", encrypted))
		}
		removeYAMLMappingValue(entry.parent, entry.key)
	}
	return nil
}

func legacyTLSMigrationEncryptionKey(root *yaml.Node) string {
	for _, path := range [][]string{{"security", "encryption_key"}, {"server", "security", "encryption_key"}} {
		if value := yamlMappingLookup(root, path...); value != nil && value.Kind == yaml.ScalarNode {
			return value.Value
		}
	}
	secrets, err := readYAMLDocument(filepath.Join(paths.ConfigDir(), "secrets.yml"))
	if err != nil {
		return ""
	}
	for _, path := range [][]string{{"security", "encryption_key"}, {"server", "security", "encryption_key"}} {
		if value := yamlMappingLookup(secrets.Content[0], path...); value != nil && value.Kind == yaml.ScalarNode {
			return value.Value
		}
	}
	return ""
}

func mergeLegacyRateLimitMap(destination, source *yaml.Node, prefix string, conflicts map[string]struct{}, canonical *yaml.Node) {
	for index := 0; index+1 < len(source.Content); index += 2 {
		key := source.Content[index].Value
		sourceValue := source.Content[index+1]
		conflictKey := key
		if prefix != "" {
			conflictKey = prefix + "." + key
		}
		if _, conflicted := conflicts[conflictKey]; conflicted {
			continue
		}
		canonicalValue := rateLimitMappingPath(canonical, conflictKey)
		if canonicalValue != nil && (sourceValue.Kind != yaml.MappingNode || canonicalValue.Kind != yaml.MappingNode) {
			continue
		}
		destinationValue := yamlMappingExistingChild(destination, key)
		if destinationValue == nil {
			destination.Content = append(destination.Content, cloneYAMLNode(source.Content[index]), cloneYAMLNode(sourceValue))
			continue
		}
		if destinationValue.Kind == yaml.MappingNode && sourceValue.Kind == yaml.MappingNode {
			mergeLegacyRateLimitMap(destinationValue, sourceValue, conflictKey, conflicts, canonical)
			continue
		}
		if !yamlConfigNodesEqual(destinationValue, sourceValue) {
			removeYAMLMappingValue(destination, key)
			conflicts[conflictKey] = struct{}{}
		}
	}
}

func cloneYAMLNode(source *yaml.Node) *yaml.Node {
	if source == nil {
		return nil
	}
	clone := *source
	clone.Content = make([]*yaml.Node, len(source.Content))
	for index, child := range source.Content {
		clone.Content[index] = cloneYAMLNode(child)
	}
	return &clone
}

func rateLimitMappingPath(mapping *yaml.Node, path string) *yaml.Node {
	if mapping == nil {
		return nil
	}
	current := mapping
	for _, part := range strings.Split(path, ".") {
		current = yamlMappingExistingChild(current, part)
		if current == nil {
			return nil
		}
	}
	return current
}

func pruneNonconflictingRateLimitKeys(mapping *yaml.Node, prefix string, conflicts map[string]struct{}) bool {
	for index := 0; index+1 < len(mapping.Content); {
		key := mapping.Content[index].Value
		value := mapping.Content[index+1]
		conflictKey := key
		if prefix != "" {
			conflictKey = prefix + "." + key
		}
		_, conflicted := conflicts[conflictKey]
		if conflicted {
			index += 2
			continue
		}
		if value.Kind == yaml.MappingNode {
			pruneNonconflictingRateLimitKeys(value, conflictKey, conflicts)
		}
		if value.Kind != yaml.MappingNode || len(value.Content) == 0 {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			continue
		}
		index += 2
	}
	return len(mapping.Content) > 0
}

func effectiveRateLimitConfig(data []byte) []byte {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return data
	}
	root := document.Content[0]
	removeYAMLMappingValue(root, "rate_limit")
	removeYAMLMappingValue(root, "limits")
	if server := yamlMappingExistingChild(root, "server"); server != nil {
		removeYAMLMappingValue(server, "rate_limit")
		removeYAMLMappingValue(server, "limits")
	}
	effective, err := yaml.Marshal(&document)
	if err != nil {
		return data
	}
	return effective
}

func yamlConfigNodesEqual(left, right *yaml.Node) bool {
	var leftValue, rightValue any
	if left.Decode(&leftValue) != nil || right.Decode(&rightValue) != nil {
		return false
	}
	return reflect.DeepEqual(leftValue, rightValue)
}

func warnRateLimitConflict(path string, conflicts map[string]struct{}) {
	rateLimitConfigDegraded.Store(true)
	warnRateLimitConflictOnce.Do(func() {
		keys := make([]string, 0, len(conflicts))
		for key := range conflicts {
			keys = append(keys, key)
		}
		sort.Strings(keys)
		log.Printf("WARN: config: conflicting legacy aliases rate_limit and limits (%s) in %s; preserving both and degrading configuration health", strings.Join(keys, ", "), filepath.Base(path))
	})
}

func warnRateLimitMigration(path string) {
	warnRateLimitMigrationOnce.Do(func() {
		log.Printf("WARN: config: could not migrate legacy rate-limit keys in %s; using read-through fallback", filepath.Base(path))
	})
}

// decodeConfigMap retains each file's last parseable contents for reloads.
// A malformed replacement uses that snapshot, or defaults when no snapshot
// exists, and never prevents startup.
func decodeConfigMap(path string, data []byte) (map[string]any, bool) {
	values, err := sanitizeConfigMap(path, data)
	if err == nil {
		absolute, pathErr := filepath.Abs(path)
		if pathErr == nil {
			configSnapshotMu.Lock()
			configFileSnapshots[absolute] = append([]byte(nil), data...)
			configSnapshotMu.Unlock()
		}
		return values, true
	}

	absolute, pathErr := filepath.Abs(path)
	if pathErr == nil {
		configSnapshotMu.Lock()
		previous := append([]byte(nil), configFileSnapshots[absolute]...)
		configSnapshotMu.Unlock()
		if len(previous) > 0 {
			values, previousErr := sanitizeConfigMap(path, previous)
			if previousErr != nil {
				return nil, false
			}
			log.Printf("WARN: config: keeping last good contents of %s", filepath.Base(path))
			return values, true
		}
	}
	log.Printf("WARN: config: ignoring unparseable %s", filepath.Base(path))
	return nil, false
}

func configErrorLine(err error) int {
	if err == nil {
		return 0
	}
	message := err.Error()
	marker := strings.Index(message, "line ")
	if marker < 0 {
		return 0
	}
	lineText := message[marker+len("line "):]
	end := strings.IndexByte(lineText, ':')
	if end < 0 {
		return 0
	}
	line, parseErr := strconv.Atoi(lineText[:end])
	if parseErr != nil || line < 1 {
		return 0
	}
	return line
}

type yamlNodeLocation struct {
	parent *yaml.Node
	index  int
	depth  int
	key    string
	line   int
}

func sanitizeConfigMap(path string, data []byte) (map[string]any, error) {
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil {
		return nil, err
	}
	if len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return nil, fmt.Errorf("configuration root must be a mapping")
	}
	root := document.Content[0]
	for {
		if invalid := removeNullConfigValues(root, ""); invalid != nil {
			log.Printf("WARN: config: %s:%d: invalid null for %s; using default", filepath.Base(path), invalid.line, invalid.key)
			continue
		}
		if invalid := removeDuplicateConfigKeys(root, ""); invalid != nil {
			log.Printf("WARN: config: %s:%d: duplicate key %s; using default", filepath.Base(path), invalid.line, invalid.key)
			continue
		}
		var typed fileConfig
		err := root.Decode(&typed)
		if err == nil {
			break
		}
		typeErr, ok := err.(*yaml.TypeError)
		if !ok || len(typeErr.Errors) == 0 {
			return nil, err
		}
		removed := false
		for _, message := range typeErr.Errors {
			var line int
			if _, scanErr := fmt.Sscanf(message, "line %d:", &line); scanErr != nil {
				continue
			}
			location := deepestYAMLValueAtLine(root, line, "", 0)
			if location == nil || location.parent == nil {
				continue
			}
			location.parent.Content = append(location.parent.Content[:location.index], location.parent.Content[location.index+2:]...)
			log.Printf("WARN: config: %s:%d: invalid value for %s; using default", filepath.Base(path), location.line, location.key)
			removed = true
		}
		if !removed {
			return nil, err
		}
	}
	cleaned, err := yaml.Marshal(&document)
	if err != nil {
		return nil, err
	}
	var values map[string]any
	if err := yaml.Unmarshal(cleaned, &values); err != nil {
		return nil, err
	}
	return values, nil
}

func removeNullConfigValues(mapping *yaml.Node, prefix string) *yamlNodeLocation {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		keyNode, valueNode := mapping.Content[index], mapping.Content[index+1]
		key := keyNode.Value
		fullKey := key
		if prefix != "" {
			fullKey = prefix + "." + key
		}
		if valueNode.Kind == yaml.MappingNode {
			if invalid := removeNullConfigValues(valueNode, fullKey); invalid != nil {
				return invalid
			}
			continue
		}
		if yamlNodeContainsNull(valueNode) {
			mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
			return &yamlNodeLocation{line: valueNode.Line, key: fullKey}
		}
	}
	return nil
}

func yamlNodeContainsNull(node *yaml.Node) bool {
	if node == nil {
		return false
	}
	if node.Tag == "!!null" {
		return true
	}
	for _, child := range node.Content {
		if yamlNodeContainsNull(child) {
			return true
		}
	}
	return false
}

func removeDuplicateConfigKeys(mapping *yaml.Node, prefix string) *yamlNodeLocation {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	seen := make(map[string]int, len(mapping.Content)/2)
	duplicates := make(map[string]bool)
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		key := mapping.Content[index].Value
		seen[key]++
		if seen[key] > 1 {
			duplicates[key] = true
		}
	}
	if len(duplicates) > 0 {
		var first *yamlNodeLocation
		for index := 0; index+1 < len(mapping.Content); {
			keyNode := mapping.Content[index]
			if duplicates[keyNode.Value] {
				fullKey := keyNode.Value
				if prefix != "" {
					fullKey = prefix + "." + fullKey
				}
				line := keyNode.Line
				if first == nil {
					first = &yamlNodeLocation{line: line, key: fullKey}
				}
				mapping.Content = append(mapping.Content[:index], mapping.Content[index+2:]...)
				continue
			}
			index += 2
		}
		return first
	}
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		keyNode, valueNode := mapping.Content[index], mapping.Content[index+1]
		fullKey := keyNode.Value
		if prefix != "" {
			fullKey = prefix + "." + fullKey
		}
		if valueNode.Kind == yaml.MappingNode {
			if invalid := removeDuplicateConfigKeys(valueNode, fullKey); invalid != nil {
				return invalid
			}
		}
	}
	return nil
}

func deepestYAMLValueAtLine(mapping *yaml.Node, line int, prefix string, depth int) *yamlNodeLocation {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	var best *yamlNodeLocation
	for index := 0; index+1 < len(mapping.Content); index += 2 {
		keyNode, valueNode := mapping.Content[index], mapping.Content[index+1]
		key := keyNode.Value
		fullKey := key
		if prefix != "" {
			fullKey = prefix + "." + key
		}
		if valueNode.Line == line || keyNode.Line == line || yamlNodeContainsLine(valueNode, line) {
			best = &yamlNodeLocation{parent: mapping, index: index, depth: depth, key: fullKey, line: line}
		}
		if valueNode.Kind == yaml.MappingNode {
			if nested := deepestYAMLValueAtLine(valueNode, line, fullKey, depth+1); nested != nil && (best == nil || nested.depth >= best.depth) {
				best = nested
			}
		}
	}
	return best
}

func yamlNodeContainsLine(node *yaml.Node, line int) bool {
	if node == nil {
		return false
	}
	if node.Line == line {
		return true
	}
	for _, child := range node.Content {
		if yamlNodeContainsLine(child, line) {
			return true
		}
	}
	return false
}

// secureConfigFile returns a private, regular configuration file. Symlinks are
// permitted only when their targets remain inside the configuration directory.
func secureConfigFile(path string) (string, bool, error) {
	target, err := filepath.EvalSymlinks(path)
	if err != nil {
		if os.IsNotExist(err) {
			return path, false, nil
		}
		return path, false, err
	}
	configDir, err := filepath.Abs(paths.ConfigDir())
	if err != nil {
		return target, false, err
	}
	target, err = filepath.Abs(target)
	if err != nil {
		return target, false, err
	}
	relative, err := filepath.Rel(configDir, target)
	if err != nil || relative == ".." || strings.HasPrefix(relative, ".."+string(filepath.Separator)) {
		return target, false, fmt.Errorf("target is outside the configuration directory")
	}
	info, err := os.Stat(target)
	if err != nil {
		return target, false, err
	}
	if !info.Mode().IsRegular() {
		return target, false, fmt.Errorf("target is not a regular file")
	}
	if err := os.Chmod(target, 0o600); err != nil {
		return target, false, err
	}
	return target, true, nil
}

func mergeConfigValues(destination, override map[string]any) map[string]any {
	if destination == nil {
		destination = make(map[string]any)
	}
	for key, value := range override {
		overrideMap, isMap := value.(map[string]any)
		destinationMap, destinationIsMap := destination[key].(map[string]any)
		if isMap && destinationIsMap {
			destination[key] = mergeConfigValues(destinationMap, overrideMap)
			continue
		}
		destination[key] = value
	}
	return destination
}

func saveAreaMCPHelp(content string) error {
	dir := paths.ConfigDropInDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return fmt.Errorf("failed to create %s: %w", dir, err)
	}
	if err := os.Chmod(dir, 0o700); err != nil {
		return fmt.Errorf("failed to secure %s: %w", dir, err)
	}
	path := filepath.Join(dir, "pages.yml")
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	serverNode := yamlMappingChild(root.Content[0], "server")
	pagesNode := yamlMappingChild(serverNode, "pages")
	helpNode := yamlMappingChild(pagesNode, "help")
	setYAMLMappingValue(helpNode, "mcp", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: content})
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	tmp, err := os.CreateTemp(dir, ".pages-*.yml")
	if err != nil {
		return fmt.Errorf("failed to create temporary config: %w", err)
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to secure temporary config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write temporary config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to sync temporary config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close temporary config: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		return fmt.Errorf("failed to replace %s: %w", path, err)
	}
	if dirFile, err := os.Open(dir); err == nil {
		defer func() { _ = dirFile.Close() }()
		if err := dirFile.Sync(); err != nil {
			return fmt.Errorf("failed to sync config directory: %w", err)
		}
	}
	return nil
}

func yamlMappingChild(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			child := mapping.Content[i+1]
			if child.Kind == yaml.MappingNode {
				return child
			}
			child.Kind = yaml.MappingNode
			child.Tag = "!!map"
			child.Value = ""
			child.Content = nil
			return child
		}
	}
	child := &yaml.Node{Kind: yaml.MappingNode, Tag: "!!map"}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, child)
	return child
}

func yamlMappingExistingChild(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

func yamlMappingExistingKey(mapping *yaml.Node, key string) *yaml.Node {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i]
		}
	}
	return nil
}

func mergeYAMLComments(destination, source *yaml.Node) {
	merge := func(existing, incoming string) string {
		if incoming == "" || existing == incoming || strings.Contains(existing, incoming) {
			return existing
		}
		if existing == "" {
			return incoming
		}
		return existing + "\n" + incoming
	}
	destination.HeadComment = merge(destination.HeadComment, source.HeadComment)
	destination.LineComment = merge(destination.LineComment, source.LineComment)
	destination.FootComment = merge(destination.FootComment, source.FootComment)
}

func setYAMLMappingValue(mapping *yaml.Node, key string, value *yaml.Node) {
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content[i+1] = value
			return
		}
	}
	mapping.Content = append(mapping.Content, &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: key}, value)
}

func removeYAMLMappingValue(mapping *yaml.Node, key string) {
	if mapping == nil {
		return
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			mapping.Content = append(mapping.Content[:i], mapping.Content[i+2:]...)
			return
		}
	}
}

func removeDeprecatedGeoIPEnabled() (bool, error) {
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return false, nil
	}
	if err != nil {
		return false, fmt.Errorf("read config for GeoIP migration: %w", err)
	}
	var root yaml.Node
	if err := yaml.Unmarshal(data, &root); err != nil {
		return false, fmt.Errorf("parse config for GeoIP migration: %w", err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return false, nil
	}
	find := func(mapping *yaml.Node, key string) *yaml.Node {
		for index := 0; index+1 < len(mapping.Content); index += 2 {
			if mapping.Content[index].Value == key {
				return mapping.Content[index+1]
			}
		}
		return nil
	}
	server := find(root.Content[0], "server")
	if server == nil || server.Kind != yaml.MappingNode {
		return false, nil
	}
	geoip := find(server, "geoip")
	if geoip == nil || geoip.Kind != yaml.MappingNode {
		return false, nil
	}
	for index := 0; index+1 < len(geoip.Content); index += 2 {
		if geoip.Content[index].Value == "enabled" {
			removeYAMLMappingValue(geoip, "enabled")
			encoded, err := yaml.Marshal(&root)
			if err != nil {
				return false, fmt.Errorf("encode migrated GeoIP config: %w", err)
			}
			if err := writeConfigFileAtomic(path, encoded); err != nil {
				return false, fmt.Errorf("write migrated GeoIP config: %w", err)
			}
			return true, nil
		}
	}
	return false, nil
}

// saveFileConfig writes non-secret configuration back to server.yml.
func saveFileConfig(cfg fileConfig) error {
	cfg.Scheduler = mergeSchedulerConfig(cfg.Server.Scheduler, cfg.Scheduler)
	cfg.Server.Scheduler = fileScheduler{}
	cfg.SSL = cfg.Server.SSL
	cfg.Server.Token = ""
	cfg.Server.Security.EncryptionKey = ""
	cfg.Server.Security.EncryptionKeyVersion = 0
	cfg.Server.Notifications.Email.SMTP.Password = ""
	cfg.Notify.Email.SMTPPassword = ""
	cfg.Server.Backup.Encryption.Password = ""
	cfg.Backup.Encryption.Password = ""
	cfg.Server.Builds.EgressProxyToken = ""
	cfg.SSL.LetsEncrypt.DNSCredentials = nil
	cfg.Server.SSL.LetsEncrypt.DNSCredentials = nil
	cfg.Server.Database.Token = ""
	cfg.Server.Database.Password = ""
	cfg.Database.Token = ""
	cfg.Database.Password = ""
	cfg.Cache.Password = ""
	if databaseURLHasCredential(cfg.Server.Database.URL) {
		cfg.Server.Database.URL = ""
	}
	if databaseURLHasCredential(cfg.Database.URL) {
		cfg.Database.URL = ""
	}
	if cacheURLHasCredential(cfg.Cache.URL) {
		cfg.Cache.URL = ""
	}
	cfg.Server.Auth.OIDC.Providers = removeIdentityProviderSecrets(cfg.Server.Auth.OIDC.Providers, "client_secret")
	cfg.Server.Auth.LDAP.Providers = removeIdentityProviderSecrets(cfg.Server.Auth.LDAP.Providers, "bind_password")
	cfg.Server.Auth.SAML.Providers = removeIdentityProviderSecrets(cfg.Server.Auth.SAML.Providers, "sp_private_key_pem")
	cfg.Server.Auth.SAML.Providers = removeIdentityProviderSecrets(cfg.Server.Auth.SAML.Providers, "sp_private_key_pem_next")
	data, err := yaml.Marshal(cfg)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", paths.ConfigFile(), err)
	}
	var document yaml.Node
	if err := yaml.Unmarshal(data, &document); err != nil || len(document.Content) == 0 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to prepare %s for writing: expected a YAML mapping", paths.ConfigFile())
	}
	data, err = yaml.Marshal(&document)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", paths.ConfigFile(), err)
	}

	return writeConfigFileAtomic(paths.ConfigFile(), data)
}

func removeIdentityProviderSecrets(providers []map[string]any, secretField string) []map[string]any {
	clean := make([]map[string]any, 0, len(providers))
	for _, provider := range providers {
		copy := make(map[string]any, len(provider))
		for key, value := range provider {
			if key != secretField {
				copy[key] = value
			}
		}
		clean = append(clean, copy)
	}
	return clean
}

// SaveSchedulerTask writes a built-in schedule edit to server.yml while
// retaining unrelated settings and comments in the YAML document.
func SaveSchedulerTask(id, schedule string, enabled bool) error {
	if _, ok := defaultSchedulerTasks()[id]; !ok {
		return fmt.Errorf("unknown scheduler task %q", id)
	}
	configWriteMu.Lock()
	defer configWriteMu.Unlock()
	path := paths.ConfigFile()
	root := &yaml.Node{Kind: yaml.DocumentNode, Content: []*yaml.Node{{Kind: yaml.MappingNode, Tag: "!!map"}}}
	if data, err := os.ReadFile(path); err == nil {
		if err := yaml.Unmarshal(data, root); err != nil {
			return fmt.Errorf("failed to parse %s: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return fmt.Errorf("failed to read %s: %w", path, err)
	}
	if len(root.Content) == 0 || root.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("failed to update %s: expected a YAML mapping", path)
	}
	scheduler := yamlMappingChild(root.Content[0], "scheduler")
	task := yamlMappingChild(scheduler, id)
	setYAMLMappingValue(task, "schedule", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: schedule})
	setYAMLMappingValue(task, "enabled", &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!bool", Value: strconv.FormatBool(enabled)})
	data, err := yaml.Marshal(root)
	if err != nil {
		return fmt.Errorf("failed to encode %s: %w", path, err)
	}
	tmp, err := os.CreateTemp(paths.ConfigDir(), ".server-*.yml")
	if err != nil {
		return fmt.Errorf("failed to create temporary config: %w", err)
	}
	tmpPath := tmp.Name()
	defer func() { _ = os.Remove(tmpPath) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to secure temporary config: %w", err)
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to write temporary config: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("failed to sync temporary config: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("failed to close temporary config: %w", err)
	}
	if err := os.Rename(tmpPath, path); err != nil {
		return fmt.Errorf("failed to replace %s: %w", path, err)
	}
	if dir, err := os.Open(paths.ConfigDir()); err == nil {
		defer func() { _ = dir.Close() }()
		if err := dir.Sync(); err != nil {
			return fmt.Errorf("failed to sync config directory: %w", err)
		}
	}
	return nil
}

// buildDatabaseConfig uses the saved connection; DATABASE_URL and DATABASE_DRIVER
// are read only when an initial connection is first written to configuration.
func buildDatabaseConfig(db fileDatabase) DatabaseConfig {
	driver := db.Driver
	dsn := db.URL
	if fromURL := databaseDriverFromURL(dsn); fromURL != "" {
		if driver != "" && !sameDatabaseDriver(driver, fromURL) {
			log.Printf("WARN: saved database driver disagrees with URL scheme; using the URL scheme")
		}
		driver = fromURL
	}
	if (driver == "libsql" || driver == "turso") && strings.TrimSpace(db.SSLCa) != "" {
		warnLibSQLCAOnce.Do(func() {
			log.Printf("WARN: server.database.ssl_ca is ignored for libSQL; install the CA in the system trust store")
		})
	}

	// Default DSN for SQLite
	if dsn == "" && driver == defaultDatabase {
		dsn = filepath.Join(paths.DatabaseDir(), "server.db")
	}

	return DatabaseConfig{
		Type:        driver,
		DSN:         dsn,
		Token:       db.Token,
		SSLCa:       db.SSLCa,
		MaxConns:    firstPositive(db.Pool.MaxOpen, db.MaxConns, defaultMaxConns),
		MaxIdleConn: firstPositive(db.Pool.MaxIdle, db.MaxIdle, defaultMaxIdleConns),
		Replicas:    databaseReplicaURLs(db),
		Driver:      driver,
		URL:         db.URL,
		Host:        db.Host,
		Port:        db.Port,
		Name:        db.Name,
		Username:    db.Username,
		Password:    db.Password,
		SSLMode:     db.SSLMode,
		SSLCert:     db.SSLCert,
		SSLKey:      db.SSLKey,
		Cache:       DatabaseMirrorConfig{Path: db.Cache.Path, SyncInterval: parseDurationOr(db.Cache.SyncInterval, 30*time.Second), MaxAge: parseDurationOr(db.Cache.MaxAge, time.Hour)},
		Sync:        DatabaseSyncConfig{Enabled: db.Sync.Enabled == nil || *db.Sync.Enabled, Interval: parseDurationOr(db.Sync.Interval, 5*time.Second)},
		Pool:        DatabasePoolConfig{MaxOpen: firstPositive(db.Pool.MaxOpen, db.MaxConns, defaultMaxConns), MaxIdle: firstPositive(db.Pool.MaxIdle, db.MaxIdle, defaultMaxIdleConns), MaxLifetime: parseDurationOr(db.Pool.MaxLifetime, 5*time.Minute), MaxIdleTime: parseDurationOr(db.Pool.MaxIdleTime, time.Minute)},
	}
}

// IsClusterDatabaseDriver reports whether the selected primary driver is shared
// across nodes. Local SQLite and remote libSQL/Turso remain single-instance.
func IsClusterDatabaseDriver(driver string) bool {
	switch strings.ToLower(strings.TrimSpace(driver)) {
	case "postgres", "postgresql", "mysql", "mariadb", "mssql", "sqlserver":
		return true
	default:
		return false
	}
}

// ParseClusterPruneAfter parses the shared node-removal threshold. Invalid
// values fall back to one hour; zero disables automatic pruning.
func ParseClusterPruneAfter(raw string) time.Duration {
	const fallback = time.Hour
	invalid := func() time.Duration {
		log.Printf("WARN: cluster.prune_after: invalid value %q, using default 1h", raw)
		return fallback
	}
	value := strings.TrimSpace(raw)
	if value == "" {
		return fallback
	}
	unit := byte('h')
	last := value[len(value)-1]
	if last == 'm' || last == 'h' || last == 'd' {
		unit = last
		value = strings.TrimSpace(value[:len(value)-1])
	}
	multiplier := float64(time.Hour)
	switch unit {
	case 'm':
		multiplier = float64(time.Minute)
	case 'h':
	case 'd':
		multiplier = float64(24 * time.Hour)
	default:
		return invalid()
	}
	number, err := strconv.ParseFloat(value, 64)
	if err != nil || math.IsNaN(number) || math.IsInf(number, 0) || number < 0 {
		return invalid()
	}
	if number == 0 {
		return 0
	}
	nanoseconds := number * multiplier
	if nanoseconds < float64(time.Minute) || nanoseconds > float64(math.MaxInt64) {
		return invalid()
	}
	return time.Duration(nanoseconds)
}

func buildCacheConfig(cache fileCache) CacheConfig {
	tlsEnabled := false
	if cache.TLS != nil {
		tlsEnabled = *cache.TLS
	}
	skipVerify := cache.TLSCA == ""
	if cache.TLSSkipVerify != nil {
		skipVerify = *cache.TLSSkipVerify
	}
	cacheType := strings.ToLower(strings.TrimSpace(cache.Type))
	if cacheType == "" {
		cacheType = "memory"
	}
	host := cache.Host
	if host == "" {
		host = "localhost"
	}
	prefix := cache.Prefix
	if prefix == "" {
		prefix = "{project_name}:"
	}
	return CacheConfig{
		Dir: cache.Dir, Type: cacheType, URL: cache.URL, Host: host,
		Port: firstPositive(cache.Port, 6379), Username: cache.Username,
		Password: cache.Password, DB: cache.DB, TLS: tlsEnabled,
		TLSSkipVerify: skipVerify, TLSCA: cache.TLSCA, TLSCert: cache.TLSCert,
		TLSKey: cache.TLSKey, PoolSize: firstPositive(cache.PoolSize, 10),
		MinIdle: firstPositive(cache.MinIdle, 2), Timeout: parseDurationOr(cache.Timeout, 5*time.Second),
		Prefix: prefix, TTL: parseDurationOr(cache.TTL, time.Hour),
		Cluster: cache.Cluster, ClusterNodes: append([]string(nil), cache.ClusterNodes...),
	}
}

func mergeFileDatabase(legacy, canonical fileDatabase) fileDatabase {
	if canonical.Driver == "" {
		canonical.Driver = legacy.Driver
	}
	if canonical.URL == "" {
		canonical.URL = legacy.URL
	}
	if canonical.Token == "" {
		canonical.Token = legacy.Token
	}
	if canonical.Host == "" {
		canonical.Host = legacy.Host
	}
	if canonical.Port == "" {
		canonical.Port = legacy.Port
	}
	if canonical.Name == "" {
		canonical.Name = legacy.Name
	}
	if canonical.Username == "" {
		canonical.Username = legacy.Username
	}
	if canonical.Password == "" {
		canonical.Password = legacy.Password
	}
	if canonical.SSLMode == "" {
		canonical.SSLMode = legacy.SSLMode
	}
	if canonical.SSLCa == "" {
		canonical.SSLCa = legacy.SSLCa
	}
	if canonical.SSLCert == "" {
		canonical.SSLCert = legacy.SSLCert
	}
	if canonical.SSLKey == "" {
		canonical.SSLKey = legacy.SSLKey
	}
	if canonical.Cache.Path == "" {
		canonical.Cache.Path = legacy.Cache.Path
	}
	if canonical.Cache.SyncInterval == "" {
		canonical.Cache.SyncInterval = legacy.Cache.SyncInterval
	}
	if canonical.Cache.MaxAge == "" {
		canonical.Cache.MaxAge = legacy.Cache.MaxAge
	}
	if canonical.Sync.Enabled == nil {
		canonical.Sync.Enabled = legacy.Sync.Enabled
	}
	if canonical.Sync.Interval == "" {
		canonical.Sync.Interval = legacy.Sync.Interval
	}
	if canonical.Pool.MaxOpen == 0 {
		canonical.Pool.MaxOpen = legacy.Pool.MaxOpen
	}
	if canonical.Pool.MaxIdle == 0 {
		canonical.Pool.MaxIdle = legacy.Pool.MaxIdle
	}
	if canonical.Pool.MaxLifetime == "" {
		canonical.Pool.MaxLifetime = legacy.Pool.MaxLifetime
	}
	if canonical.Pool.MaxIdleTime == "" {
		canonical.Pool.MaxIdleTime = legacy.Pool.MaxIdleTime
	}
	if len(canonical.Replicas) == 0 {
		canonical.Replicas = legacy.Replicas
	}
	if canonical.MaxConns == 0 {
		canonical.MaxConns = legacy.MaxConns
	}
	if canonical.MaxIdle == 0 {
		canonical.MaxIdle = legacy.MaxIdle
	}
	if len(canonical.ReplicaURLs) == 0 {
		canonical.ReplicaURLs = legacy.ReplicaURLs
	}
	return canonical
}

func databaseReplicaURLs(db fileDatabase) []string {
	if len(db.ReplicaURLs) > 0 {
		return append([]string(nil), db.ReplicaURLs...)
	}
	urls := make([]string, 0, len(db.Replicas))
	for _, replica := range db.Replicas {
		if strings.TrimSpace(replica.URL) != "" {
			urls = append(urls, replica.URL)
		}
	}
	return urls
}

func parseDurationOr(value string, fallback time.Duration) time.Duration {
	if strings.TrimSpace(value) == "" {
		return fallback
	}
	duration, err := time.ParseDuration(strings.TrimSpace(value))
	if err != nil || duration <= 0 {
		return fallback
	}
	return duration
}

func firstPositive(values ...int) int {
	for _, value := range values {
		if value > 0 {
			return value
		}
	}
	return 1
}

func sameDatabaseDriver(left, right string) bool {
	canonical := func(value string) string {
		switch strings.ToLower(strings.TrimSpace(value)) {
		case "sqlite", "sqlite2", "sqlite3":
			return "sqlite"
		case "pgsql", "postgresql", "postgres":
			return "postgres"
		case "mariadb", "mysql":
			return "mysql"
		case "mssql", "sqlserver":
			return "mssql"
		case "libsql", "turso", "http", "https":
			return "libsql"
		default:
			return strings.ToLower(strings.TrimSpace(value))
		}
	}
	return canonical(left) == canonical(right)
}

func databaseDriverFromURL(value string) string {
	separator := strings.Index(value, "://")
	if separator < 0 {
		return ""
	}
	switch strings.ToLower(value[:separator]) {
	case "sqlite", "sqlite2", "sqlite3":
		return "sqlite"
	case "postgres", "postgresql":
		return "postgres"
	case "mysql", "mariadb":
		return "mysql"
	case "sqlserver", "mssql":
		return "mssql"
	case "libsql", "http", "https":
		return "libsql"
	default:
		return ""
	}
}

func databaseURLHasCredential(value string) bool {
	if value == "" {
		return false
	}
	for _, part := range strings.FieldsFunc(value, func(r rune) bool { return r == ' ' || r == '\t' || r == '\n' || r == ';' }) {
		key, raw, found := strings.Cut(part, "=")
		if found && raw != "" {
			switch strings.ToLower(strings.TrimSpace(key)) {
			case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
				return true
			}
		}
	}
	queryIndex := strings.IndexByte(value, '?')
	if queryIndex >= 0 {
		for _, pair := range strings.Split(value[queryIndex+1:], "&") {
			key, raw, found := strings.Cut(pair, "=")
			if found && raw != "" {
				switch strings.ToLower(strings.TrimSpace(key)) {
				case "password", "pwd", "token", "authtoken", "auth_token", "jwt":
					return true
				}
			}
		}
		value = value[:queryIndex]
	}
	separator := strings.Index(value, "://")
	if separator < 0 {
		return false
	}
	authority := value[separator+3:]
	if end := strings.IndexAny(authority, "/#"); end >= 0 {
		authority = authority[:end]
	}
	at := strings.LastIndexByte(authority, '@')
	if at < 0 {
		return false
	}
	userinfo := authority[:at]
	colon := strings.IndexByte(userinfo, ':')
	return colon >= 0 && colon < len(userinfo)-1
}

func cacheURLHasCredential(value string) bool {
	if databaseURLHasCredential(value) {
		return true
	}
	separator := strings.Index(value, "://")
	if separator < 0 {
		return false
	}
	authority := value[separator+3:]
	if end := strings.IndexAny(authority, "/?#"); end >= 0 {
		authority = authority[:end]
	}
	if at := strings.LastIndexByte(authority, '@'); at >= 0 {
		return strings.Trim(authority[:at], ":") != ""
	}
	return false
}

// validateEncryptionKey rejects key material that is not a base64-encoded
// 256-bit value. Startup fails loudly rather than letting a truncated or
// hand-edited key surface much later as an opaque AES error, and the process
// never silently rotates a key that would orphan existing ciphertext.
func validateEncryptionKey(key string) error {
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(key))
	if err != nil {
		return fmt.Errorf("encryption key is not valid base64: %w", err)
	}
	if len(raw) != encryptionKeyBytes {
		return fmt.Errorf("encryption key must decode to %d bytes, got %d", encryptionKeyBytes, len(raw))
	}
	return nil
}

// generateEncryptionKey generates a new random 256-bit encryption key
func generateEncryptionKey() (string, error) {
	key := make([]byte, encryptionKeyBytes)
	if _, err := io.ReadFull(rand.Reader, key); err != nil {
		return "", fmt.Errorf("failed to read from the system CSPRNG: %w", err)
	}
	return base64.StdEncoding.EncodeToString(key), nil
}

// randomPort generates a random port in the range 64000-64999.
// A CSPRNG failure is reported rather than silently falling back so the chosen
// port is never predictable.
func randomPort() (int, error) {
	n, err := rand.Int(rand.Reader, big.NewInt(randomPortRange))
	if err != nil {
		return 0, fmt.Errorf("failed to read from the system CSPRNG: %w", err)
	}
	return randomPortBase + int(n.Int64()), nil
}

// ensureDirectories creates required directories if they don't exist
func ensureDirectories() error {
	userDirs := runtime.GOOS == "windows" || os.Geteuid() != 0
	generalMode := os.FileMode(0o755)
	if userDirs {
		generalMode = 0o700
	}
	dirs := []string{
		paths.ConfigDir(),
		paths.SSLDir(),
		filepath.Join(paths.SSLDir(), "letsencrypt"),
		filepath.Join(paths.SSLDir(), "local"),
		paths.DataDir(),
		paths.DatabaseDir(),
		paths.CacheDir(),
		paths.LogDir(),
		paths.BackupDir(),
		paths.SecurityDir(),
		paths.ConfigDropInDir(),
		filepath.Join(paths.ConfigDir(), "tor"),
		filepath.Join(paths.DataDir(), "tor"),
		filepath.Join(paths.DataDir(), "tor", "site"),
		filepath.Join(paths.DataDir(), "i2p"),
		filepath.Join(paths.DataDir(), "i2p", "site"),
		filepath.Join(paths.SecurityDir(), "geoip"),
		filepath.Join(paths.SecurityDir(), "blocklists"),
		filepath.Join(paths.SecurityDir(), "cve"),
		filepath.Join(paths.SecurityDir(), "trivy"),
		filepath.Join(paths.DataDir(), "scanners"),
		filepath.Join(paths.DataDir(), "artifacts"),
		filepath.Join(paths.DataDir(), "workspaces"),
		filepath.Join(paths.LogDir(), "builds"),
		filepath.Join(paths.LogDir(), "users"),
	}

	for _, dir := range dirs {
		mode := generalMode
		for _, privateRoot := range []string{
			paths.SSLDir(), paths.SecurityDir(), paths.ConfigDropInDir(),
			filepath.Join(paths.ConfigDir(), "tor"), filepath.Join(paths.DataDir(), "tor"),
			filepath.Join(paths.DataDir(), "i2p"),
		} {
			if dir == privateRoot || strings.HasPrefix(dir, privateRoot+string(filepath.Separator)) {
				mode = 0o700
				break
			}
		}
		if err := os.MkdirAll(dir, mode); err != nil {
			return fmt.Errorf("failed to create %s: %w", dir, err)
		}
		if err := os.Chmod(dir, mode); err != nil {
			return fmt.Errorf("failed to set permissions on %s: %w", dir, err)
		}
	}

	return nil
}

// PrepareRuntimeDirectories creates and secures runtime directories before
// early startup configuration is read.
func PrepareRuntimeDirectories() error { return ensureDirectories() }
