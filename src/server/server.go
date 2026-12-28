package server

import (
	"context"
	"crypto/rand"
	"crypto/tls"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"log/slog"
	"net"
	"net/http"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/apiresponse"
	artifacts "github.com/webappsgo/tachyonci/src/artifact"
	"github.com/webappsgo/tachyonci/src/audit"
	"github.com/webappsgo/tachyonci/src/blocklist"
	builds "github.com/webappsgo/tachyonci/src/build"
	"github.com/webappsgo/tachyonci/src/cache"
	"github.com/webappsgo/tachyonci/src/captcha"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/compliance"
	"github.com/webappsgo/tachyonci/src/config"
	credentials "github.com/webappsgo/tachyonci/src/credential"
	"github.com/webappsgo/tachyonci/src/database"
	"github.com/webappsgo/tachyonci/src/executor"
	"github.com/webappsgo/tachyonci/src/geoip"
	"github.com/webappsgo/tachyonci/src/graphql"
	overlayi2p "github.com/webappsgo/tachyonci/src/i2p"
	"github.com/webappsgo/tachyonci/src/identity"
	"github.com/webappsgo/tachyonci/src/infrastructure"
	invites "github.com/webappsgo/tachyonci/src/invite"
	"github.com/webappsgo/tachyonci/src/ipallowlist"
	"github.com/webappsgo/tachyonci/src/ipblocklist"
	nodes "github.com/webappsgo/tachyonci/src/node"
	notifications "github.com/webappsgo/tachyonci/src/notification"
	"github.com/webappsgo/tachyonci/src/paths"
	projects "github.com/webappsgo/tachyonci/src/project"
	"github.com/webappsgo/tachyonci/src/queue"
	"github.com/webappsgo/tachyonci/src/scheduler"
	"github.com/webappsgo/tachyonci/src/secretrotation"
	"github.com/webappsgo/tachyonci/src/security"
	"github.com/webappsgo/tachyonci/src/securitykey"
	securityreports "github.com/webappsgo/tachyonci/src/securityreport"
	"github.com/webappsgo/tachyonci/src/server/metrics"
	"github.com/webappsgo/tachyonci/src/ssl"
	overlaytor "github.com/webappsgo/tachyonci/src/tor"
	users "github.com/webappsgo/tachyonci/src/user"
	webhooks "github.com/webappsgo/tachyonci/src/webhook"
	"github.com/webappsgo/tachyonci/src/workspace"

	"github.com/99designs/gqlgen/graphql/handler"
	"github.com/99designs/gqlgen/graphql/playground"
	httpSwagger "github.com/swaggo/http-swagger"
	"github.com/webappsgo/tachyonci/src/swagger"
)

// Server represents the HTTP/WebSocket server
type Server struct {
	config                   *config.Config
	loggingConfig            atomic.Pointer[config.LoggingConfig]
	httpsServer              *http.Server
	clusterIdentityMu        sync.RWMutex
	clusterLeaveMu           sync.Mutex
	clusterLeavePending      bool
	clusterRemoved           atomic.Bool
	schedulerMu              sync.RWMutex
	datasetUpdateOnce        sync.Once
	clusterNodeIDOnce        sync.Once
	clusterNodeInitErr       error
	instanceID               string
	db                       *database.Database
	clusterStateStore        clusterStateStore
	router                   routeMux
	routeRegistry            *RouteRegistry
	server                   *http.Server
	runtimeHandler           http.Handler
	templateRenderer         *TemplateRenderer
	userService              *users.Service
	identityProviders        *identity.ProviderRegistry
	identityLinks            *identity.AccountLinkStore
	authLifecycle            *users.AuthLifecycleService
	emailMailer              *SMTPMailer
	userTOTPService          *users.TOTPService
	adminService             *admin.Service
	adminTokenStore          *admin.SetupTokenStore
	adminSessions            *admin.SessionManager
	adminMiddleware          *admin.Middleware
	operatorTokenHash        [32]byte
	operatorTokenHashMu      sync.RWMutex
	loginLimiter             *loginRateLimiter
	requestLimiter           *requestRateLimiter
	cacheRuntime             *cacheRuntime
	healthState              *runtimeHealthState
	ipAllowlist              *ipallowlist.Repository
	ipBlocklist              *ipblocklist.Repository
	geoIPService             *geoip.Service
	geoIPUpdateInFlight      atomic.Bool
	torManager               *overlaytor.Manager
	i2pManager               *overlayi2p.Manager
	overlayServersMu         sync.Mutex
	overlayServers           map[*http.Server]struct{}
	blocklistManager         *blocklist.Manager
	blocklistEventMu         sync.Mutex
	blocklistEvents          []time.Time
	geoIPWarningLogged       atomic.Bool
	authManager              *users.AuthManager
	userHandler              *users.Handler
	userMiddleware           *users.Middleware
	projectService           *projects.Service
	projectHandler           *projects.Handler
	artifactService          *artifacts.Service
	buildService             *builds.Service
	buildHandler             *builds.Handler
	nodeService              *nodes.Service
	nodeHandler              *nodes.Handler
	securityService          *security.Service
	securityHandler          *security.Handler
	securityReportService    *securityreports.Service
	securityKeyManager       *securitykey.Manager
	securityKeyMu            sync.Mutex
	clusterPGPPrivateVersion int64
	clusterPGPPublicVersion  int64
	securityReviewTokens     *oneTimeTokenStore
	userReauth               *userReauthRuntime
	contactSpam              *contactSpamStore
	captchaService           *captcha.Service
	notificationService      *notifications.Service
	notificationHandler      *notifications.Handler
	credentialService        *credentials.Service
	credentialHandler        *credentials.Handler
	infrastructureService    *infrastructure.Service
	auditService             *audit.Service
	inviteService            *invites.Service
	auditHandler             *audit.Handlers
	scheduler                *scheduler.Scheduler
	complianceService        *compliance.Service
	complianceHandler        *compliance.Handlers
	webhookHandler           *webhooks.Handler
	metricsCollector         *metrics.Collector
	metricsExporter          *metrics.PrometheusExporter
	metricsHandler           *metrics.Handler
	metricsConfigMu          sync.RWMutex
	securitySettingsMu       sync.RWMutex
	urlResolverUpdateMu      sync.Mutex
	urlSamplesMu             sync.Mutex
	urlSamples               map[string][]time.Time
	urlResolverConfig        atomic.Pointer[config.ServerSettings]
	learnedOriginsMu         sync.Mutex
	learnedOrigins           atomic.Pointer[learnedOriginSnapshot]
	pendingAdminPath         string
	graphqlHandler           *handler.Server
	csrfManager              *CSRFManager
	executor                 executor.Executor
	buildUnavailableReason   string
	buildQueue               *queue.BuildQueue
	// startedAt is the process start time, reported as health-check uptime
	startedAt                       time.Time
	maintenance                     atomic.Bool
	maintenanceInfoMu               sync.RWMutex
	maintenanceReason               string
	maintenanceSince                time.Time
	shuttingDown                    atomic.Bool
	backupRestoreChannel            chan<- BackupRestoreRequest
	updateRestartChannel            chan<- struct{}
	startedElevated                 bool
	requestStats                    *publicRequestStats
	requestLogger                   *requestLogger
	contactWebhookHTTPClient        *http.Client
	contactWebhookFailureMu         sync.Mutex
	contactWebhookFailureTimes      map[string]time.Time
	contactWebhookRetryQueueMu      sync.Mutex
	contactWebhookRetryQueue        *notifications.ContactWebhookRetryQueue
	secretRotation                  *secretrotation.Service
	inFlightStore                   *inFlightStore
	runtimeLoggingMu                sync.Mutex
	runtimeLogOutput                *runtimeLogWriter
	previousLogOutput               io.Writer
	previousSlogLogger              *slog.Logger
	runtimeSlogLogger               *slog.Logger
	installationSecretMu            sync.RWMutex
	installationSecret              []byte
	installationSecretPrevious      []byte
	installationSecretPreviousUntil time.Time
	clusterSecretVersions           map[string]int
	clusterSecretVersionsMu         sync.RWMutex
	clusterSecretDrifts             map[string]string
	clusterSecretDriftsMu           sync.Mutex
	installationSecretGenerated     bool
	setupTokenForConsole            string
	ctx                             context.Context
	cancelFunc                      context.CancelFunc
	backgroundTasks                 sync.WaitGroup
}

// BackupRestoreRequest hands a verified restore to the process lifecycle
// after the HTTP response has been sent.
type BackupRestoreRequest struct {
	BackupFile              string
	Password                string
	ScheduledBackupPassword string
	ActorID                 int64
	ActorName               string
	Started                 <-chan struct{}
}

// New creates a new server instance
func New(cfg *config.Config, db *database.Database) (*Server, error) {
	if cfg == nil {
		return nil, fmt.Errorf("server configuration is required")
	}
	cfg.Server.APIVersion = strings.Trim(cfg.Server.APIVersion, "/")
	if cfg.Server.APIVersion == "" {
		cfg.Server.APIVersion = "v1"
	}
	ctx, cancel := context.WithCancel(context.Background())
	cacheClient, err := cache.New(cfg.Cache)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initialize cache client: %w", err)
	}

	srv := &Server{
		config:               cfg,
		db:                   db,
		router:               newRouteMux(),
		securityReviewTokens: newOneTimeTokenStore(50_000),
		userReauth:           newUserReauthRuntime(),
		contactSpam:          newContactSpamStore(),
		startedAt:            time.Now(),
		cacheRuntime:         &cacheRuntime{client: cacheClient},
		healthState:          newRuntimeHealthState(),
		requestStats:         &publicRequestStats{},
		inFlightStore:        newInFlightStore(),
		requestLogger: &requestLogger{
			dir:        paths.LogDir(),
			access:     cfg.Server.Logs.Access,
			server:     cfg.Server.Logs.Server,
			error:      cfg.Server.Logs.Error,
			security:   cfg.Server.Logs.Security,
			configured: true,
		},
		ctx:        ctx,
		cancelFunc: cancel,
	}
	srv.loggingConfig.Store(&cfg.Server.Logs)
	srv.requestLogger.updateLoggingConfig(cfg.Server.Logs)
	srv.clusterRemoved.Store(clusterRemovalPending())
	srv.routeRegistry = NewRouteRegistry(srv.router, srv.routeConditionEnabled)
	srv.initializeURLResolver()
	if !cfg.Server.SecurityPolicyConfigured && db.Dialect() != "sqlite" {
		policy, found, err := db.GetClusterState(ctx, "web.security.policy")
		if err != nil {
			cancel()
			return nil, fmt.Errorf("load shared disclosure policy: %w", err)
		}
		if found {
			cfg.Server.SecurityPolicy = policy
			cfg.Server.SecurityPolicyConfigured = true
		}
	}
	var instanceID [16]byte
	if _, err := rand.Read(instanceID[:]); err != nil {
		cancel()
		return nil, fmt.Errorf("generate process instance ID: %w", err)
	}
	srv.instanceID = hex.EncodeToString(instanceID[:])
	if err := srv.initializeClusterState(ctx); err != nil {
		cancel()
		return nil, fmt.Errorf("initialize cluster state: %w", err)
	}
	srv.emailMailer = NewSMTPMailer(cfg.Server.Email)
	for role, contact := range map[string]config.ContactRoleConfig{
		"admin": cfg.Server.Contact.Admin, "security": cfg.Server.Contact.Security,
		"abuse": cfg.Server.Contact.Abuse, "general": cfg.Server.Contact.General,
	} {
		for transport, endpoint := range contact.Webhooks {
			if strings.TrimSpace(endpoint) == "" {
				continue
			}
			if _, err := config.LoadOrCreateContactWebhookSecret(role, transport, cfg.EncryptionKey); err != nil {
				cancel()
				return nil, fmt.Errorf("initialize %s contact webhook secret: %w", role, err)
			}
		}
	}
	generatedSecrets, generatedSecretFlags, err := db.InitializeGeneratedAppSecrets(ctx)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initialize generated application secrets: %w", err)
	}
	installationSecret := generatedSecrets["installation_secret"]
	srv.installationSecret = installationSecret
	srv.installationSecretGenerated = generatedSecretFlags["installation_secret"]
	srv.refreshSyslogSecrets(ctx, generatedSecrets)
	srv.clusterSecretVersions = make(map[string]int, 3)
	for _, name := range []string{"installation_secret", "cookie_signing_key", "csrf_token_secret"} {
		var version int
		query := bindServerSQL(`SELECT version FROM app_secrets WHERE name = ?`, db.GetType())
		if err := db.Read(ctx, func(read database.ReadQuerier) error {
			return read.QueryRow(query, name).Scan(&version)
		}); err != nil {
			if cfg.Cluster.Enabled {
				cancel()
				return nil, fmt.Errorf("load cluster secret version %q: %w", name, err)
			}
			continue
		}
		srv.clusterSecretVersions[name] = version
	}
	securityKeyManager, err := securitykey.NewManager(paths.ConfigDir(), installationSecret)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initialize security key manager: %w", err)
	}
	srv.securityKeyManager = securityKeyManager
	if err := srv.initializeSecurityKeyMetadata(ctx); err != nil {
		cancel()
		return nil, fmt.Errorf("initialize security key metadata: %w", err)
	}
	securityReportService, err := securityreports.NewService(
		securityreports.NewSQLRepositoryWithDatabase(db), cfg.EncryptionKey,
	)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initialize security report encryption: %w", err)
	}
	securityReportService.SetProjectKeyProvider(securityKeyManager)
	srv.securityReportService = securityReportService
	srv.captchaService = captcha.NewService(db, db.Dialect())
	if err := srv.requestStats.loadPersisted(ctx, db, time.Now()); err != nil {
		cancel()
		return nil, fmt.Errorf("initialize public request statistics: %w", err)
	}
	srv.loginLimiter = newLoginRateLimiterWithPolicy(cfg.Server.IPBlock, cfg.Server.RateLimit.AuthFailures, srv.installationSecret)
	if cacheClient.Enabled() {
		srv.configureSharedLoginRateLimits()
	}
	srv.requestLimiter = newRequestRateLimiter(srv.installationSecret)
	if err := loadRateLimitCounters(ctx, db, srv.requestLimiter, srv.loginLimiter); err != nil {
		cancel()
		return nil, fmt.Errorf("initialize rate-limit counters: %w", err)
	}
	srv.ipAllowlist, err = ipallowlist.New(ctx, db)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initialize IP allowlist: %w", err)
	}
	configuredAllowlist := make([]ipallowlist.Entry, 0, len(cfg.Server.Allowlist))
	for _, entry := range cfg.Server.Allowlist {
		configuredAllowlist = append(configuredAllowlist, ipallowlist.Entry{CIDR: entry.CIDR, Description: entry.Description, AddedBy: "config"})
	}
	if err := srv.ipAllowlist.Initialize(ctx, configuredAllowlist); err != nil {
		cancel()
		return nil, fmt.Errorf("load configured IP allowlist: %w", err)
	}
	srv.ipBlocklist, err = ipblocklist.New(ctx, db)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initialize manual IP blocklist: %w", err)
	}
	if cfg.Server.IPBlock.Enabled {
		if cfg.Server.IPBlock.Enabled {
			srv.loginLimiter.onBlock = srv.persistAutomaticIPBlock
		}
	}

	// Initialize template renderer (TEMPLATE.md compliant)
	// Development mode reloads templates from disk on every render
	devMode := cfg.Server.Mode == "development"
	templateRenderer, err := NewTemplateRenderer(devMode)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize template renderer: %w", err)
	}
	srv.templateRenderer = templateRenderer

	// Initialize the CSRF signer from the shared application-secret store.
	srv.csrfManager = NewCSRFManager()
	if err := srv.csrfManager.SetDatabase(db); err != nil {
		cancel()
		return nil, fmt.Errorf("initialize CSRF signing key: %w", err)
	}

	// Initialize user management
	srv.userService = users.NewService(db)
	if cfg.Server.UsersEnabled {
		roleDefinitions := make([]users.RoleDefinition, 0, len(cfg.Server.UserRoles))
		for _, role := range cfg.Server.UserRoles {
			roleDefinitions = append(roleDefinitions, users.RoleDefinition{Name: role.Name, Permissions: role.Permissions, Builtin: role.Builtin})
		}
		if err := srv.userService.SeedRoleDefinitions(ctx, roleDefinitions); err != nil {
			cancel()
			return nil, fmt.Errorf("initialize configured user roles: %w", err)
		}
		defaultRole := cfg.Server.DefaultUserRole
		if defaultRole == "" {
			defaultRole = "user"
		}
		if err := srv.userService.SetDefaultRole(defaultRole); err != nil {
			cancel()
			return nil, fmt.Errorf("configure default user role: %w", err)
		}
	}
	srv.userService.SetPasswordPolicy(users.PasswordPolicy{
		MinLength: cfg.Server.PasswordPolicy.MinLength, RequireUppercase: cfg.Server.PasswordPolicy.RequireUppercase,
		RequireLowercase: cfg.Server.PasswordPolicy.RequireLowercase, RequireNumber: cfg.Server.PasswordPolicy.RequireNumber,
		RequireSpecial: cfg.Server.PasswordPolicy.RequireSpecial, MaxAgeDays: cfg.Server.PasswordPolicy.MaxAgeDays,
		HistoryCount: cfg.Server.PasswordPolicy.HistoryCount,
	})
	srv.userService.SetAccountLockoutConfig(users.LockoutConfig{
		SoftAttempts: cfg.Server.AccountLockout.SoftAttempts, SoftWindow: cfg.Server.AccountLockout.SoftWindow,
		SoftDuration: cfg.Server.AccountLockout.SoftDuration, HardAttempts: cfg.Server.AccountLockout.HardAttempts,
		HardWindow: cfg.Server.AccountLockout.HardWindow, HardDuration: cfg.Server.AccountLockout.HardDuration,
		PermanentAttempts: cfg.Server.AccountLockout.PermanentAttempts, PermanentWindow: cfg.Server.AccountLockout.PermanentWindow,
	})
	samlRotationStartupErr := reconcileSAMLProviderConfigs(cfg, time.Now().UTC())
	providers, err := configuredIdentityProviders(cfg.Server.IdentityProviders)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("load configured identity providers: %w", err)
	}
	srv.identityProviders, err = identity.NewProviderRegistry(providers)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initialize identity provider registry: %w", err)
	}
	srv.identityLinks, err = identity.NewAccountLinkStore(db)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initialize external account links: %w", err)
	}
	if samlProviderNeedsKeyPersistence(cfg.Server.IdentityProviders["saml"]) {
		if err := srv.persistIdentityProviders(identity.ProviderSAML); err != nil {
			cancel()
			return nil, fmt.Errorf("persist generated SAML provider key: %w", err)
		}
	}
	srv.inviteService, err = invites.New(ctx, db)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("initialize invitation service: %w", err)
	}
	srv.authLifecycle, err = users.NewAuthLifecycleService(db, srv.userService)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize user auth lifecycle: %w", err)
	}
	srv.userTOTPService, err = users.NewTOTPService(db, cfg.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize user TOTP service: %w", err)
	}
	srv.authManager, err = users.NewAuthManager(cfg.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize auth manager: %w", err)
	}
	srv.authManager.SetSessionDatabase(db)
	srv.authManager.SetCookieSigningKey(generatedSecrets["cookie_signing_key"])
	srv.authManager.SetSessionLifetime(cfg.Server.Session.User.MaxAge, cfg.Server.Session.User.IdleTimeout, cfg.Server.Session.ExtendOnActivity)
	srv.userHandler = users.NewHandler(srv.userService, srv.authManager)
	srv.userMiddleware = users.NewMiddleware(srv.authManager, srv.userService)
	srv.userMiddleware.SetCookieReissuer(func(w http.ResponseWriter, r *http.Request, value string, maxAge int) {
		srv.setSessionCookie(w, r, users.AuthCookieName, value, maxAge, http.SameSiteStrictMode)
	})
	srv.adminTokenStore = admin.NewSetupTokenStore(paths.ConfigDir())
	srv.adminService = admin.NewService(db, srv.userService, srv.adminTokenStore)
	srv.adminService.SetEncryptionKey(cfg.EncryptionKey)
	srv.userHandler.SetNotificationHandler(func(ctx context.Context, ownerID int, event string) {
		labels := map[string]string{
			"api_token_created": "user_notification_settings.event_api_token_created",
			"api_token_revoked": "user_notification_settings.event_api_token_revoked",
		}
		if label, ok := labels[event]; ok {
			if notifyErr := srv.createAccountNotification(ctx, ownerID, false, event, i18n.T("en", label), "", "/users/tokens", "", nil); notifyErr != nil {
				log.Printf("user %s notification failed for account %d: %v", event, ownerID, notifyErr)
			}
		}
	})
	srv.adminSessions, err = admin.NewSessionManager(cfg.EncryptionKey)
	if err != nil {
		return nil, fmt.Errorf("failed to initialize administrator sessions: %w", err)
	}
	srv.adminSessions.SetDatabase(db)
	srv.adminSessions.SetCookieSigningKey(generatedSecrets["cookie_signing_key"])
	srv.adminSessions.SetSessionLifetime(cfg.Server.Session.Admin.MaxAge, cfg.Server.Session.Admin.IdleTimeout, cfg.Server.Session.ExtendOnActivity)
	srv.templateRenderer.setAdminHeaderDataProvider(newAdminHeaderDataProvider(db, cfg.Server.Session.Admin.IdleTimeout))
	previousCookieKey, previousCookieUntil, err := loadPreviousCookieSigningKey(ctx, db)
	if err != nil {
		cancel()
		return nil, fmt.Errorf("load previous cookie signing key: %w", err)
	}
	if len(previousCookieKey) != 0 {
		srv.authManager.SetPreviousCookieSigningKey(previousCookieKey, previousCookieUntil)
		srv.adminSessions.SetPreviousCookieSigningKey(previousCookieKey, previousCookieUntil)
	}
	srv.adminMiddleware = admin.NewMiddleware(srv.adminService, srv.adminSessions)
	srv.adminMiddleware.SetDatabase(db)
	srv.adminMiddleware.SetMFARequirement(func(ctx context.Context, account *admin.Account) (bool, bool, error) {
		if account == nil || !srv.config.Server.MFA.Enabled {
			return false, true, nil
		}
		status, err := srv.adminService.GetSecurityStatus(ctx, account.ID)
		if err != nil {
			return true, false, err
		}
		return true, srv.adminHasAllowedMFAFactor(status), nil
	})
	srv.setOperatorTokenHash(cfg.OperatorTokenHash)
	cfg.OperatorTokenHash = [32]byte{}
	adminCount, err := srv.adminService.Count(ctx)
	if err != nil {
		return nil, fmt.Errorf("failed to count server administrators: %w", err)
	}

	// Initialize project management
	srv.projectService = projects.NewService(db)
	srv.projectHandler = projects.NewHandler(srv.projectService)
	srv.artifactService = artifacts.NewService(db, nil)
	srv.projectService.SetArtifactCleaner(srv.artifactService)

	// Initialize build management
	srv.buildService = builds.NewService(db)
	srv.buildHandler = builds.NewHandler(srv.buildService, srv.projectService)

	// Initialize node management
	srv.nodeService = nodes.NewService(db)
	srv.nodeHandler = nodes.NewHandler(srv.nodeService)

	// Initialize security scanning
	securityRepo := security.NewSQLRepositoryWithDatabase(db)
	securityConfig := &security.ScanConfig{
		EnableVulnScan:    true,
		EnableSAST:        true,
		EnableSecretScan:  true,
		EnableLicenseScan: true,
		EnableSBOM:        true,
		FailOnCritical:    true,
		FailOnHigh:        false,
		SBOMFormat:        "spdx",
	}
	srv.securityService = security.NewService(securityConfig, securityRepo)
	srv.securityHandler = security.NewHandler(srv.securityService)
	workspaceManager := workspace.NewManager(filepath.Join(paths.DataDir(), "workspaces"))
	srv.securityHandler.SetBuildAuthorizer(func(ctx context.Context, buildID, userID int) bool {
		build, err := srv.buildService.GetByID(ctx, buildID)
		if err != nil {
			return false
		}
		project, err := srv.projectService.GetByID(ctx, build.ProjectID)
		return err == nil && project.UserID == userID
	})
	srv.securityHandler.SetScanTargetResolver(func(ctx context.Context, buildID, userID int) (string, error) {
		build, err := srv.buildService.GetByID(ctx, buildID)
		if err != nil {
			return "", err
		}
		project, err := srv.projectService.GetByID(ctx, build.ProjectID)
		if err != nil || project.UserID != userID {
			return "", fmt.Errorf("build is not accessible")
		}
		if !workspaceManager.Exists(project.ID, build.ID) {
			return "", fmt.Errorf("build workspace does not exist")
		}
		return workspaceManager.GetPath(project.ID, build.ID), nil
	})

	// Initialize notification system
	notificationRepo := notifications.NewDatabaseSQLRepository(db, cfg.EncryptionKey)
	notificationMigrationCtx, cancelNotificationMigration := context.WithTimeout(context.Background(), 30*time.Second)
	err = notificationRepo.MigratePlaintextConfigs(notificationMigrationCtx)
	cancelNotificationMigration()
	if err != nil {
		return nil, fmt.Errorf("secure stored notification credentials: %w", err)
	}
	srv.notificationService = notifications.NewService(notificationRepo)
	srv.notificationHandler = notifications.NewHandler(srv.notificationService, cfg.Server.APIVersion)
	if samlRotationStartupErr != nil {
		slog.Error("SAML SP certificate startup recovery failed", "error", samlRotationStartupErr)
		if notifyErr := srv.NotifyAdministrators(ctx, "scheduler_error", "SAML certificate rotation failed", samlRotationStartupErr.Error(), "/server/"+cfg.Server.AdminPath+"/security/auth/saml", "scheduler_error", map[string]string{"task_name": "SAML certificate rotation", "error": samlRotationStartupErr.Error()}); notifyErr != nil {
			slog.Error("SAML certificate recovery notice failed", "error", notifyErr)
		}
	}
	srv.notificationHandler.SetProjectAuthorizer(func(ctx context.Context, projectID, userID int) bool {
		project, err := srv.projectService.GetByID(ctx, projectID)
		return err == nil && project.UserID == userID
	})
	log.Printf("Notification service started with 10 workers")

	// Initialize metrics system
	srv.metricsCollector = metrics.NewCollector()
	srv.metricsExporter = metrics.NewPrometheusExporter(srv.metricsCollector)
	srv.metricsExporter.SetSyslogDroppedCounter(srv.requestLogger.SyslogDroppedEvents)
	srv.metricsHandler = metrics.NewHandler(srv.metricsExporter)
	log.Printf("Metrics collector started")

	// Connect metrics to services
	srv.buildService.SetMetrics(srv.metricsCollector)

	// Initialize credential management
	credRepo := credentials.NewRepositoryWithDatabase(db)
	srv.credentialService = credentials.NewService(credRepo, cfg.EncryptionKey)
	srv.credentialHandler = credentials.NewHandler(srv.credentialService)
	srv.infrastructureService = infrastructure.NewService(db, cfg.EncryptionKey, db.Dialect())
	srv.projectService.SetStorageValidator(func(ctx context.Context, userID int, connectionID string) error {
		connection, err := srv.infrastructureService.GetConnection(ctx, userID, connectionID)
		if err != nil {
			return err
		}
		if connection.Kind != infrastructure.KindStorage {
			return infrastructure.ErrNotFound
		}
		return nil
	})
	resolveStorage := func(ctx context.Context, buildID int, connectionID string) (artifacts.Storage, error) {
		build, err := srv.buildService.GetByID(ctx, buildID)
		if err != nil {
			return nil, err
		}
		project, err := srv.projectService.GetByID(ctx, build.ProjectID)
		if err != nil {
			return nil, err
		}
		storage, err := srv.infrastructureService.GetStorageCredentials(ctx, project.UserID, connectionID)
		if err != nil {
			return nil, err
		}
		bucket := storage.Details["bucket"]
		switch storage.Provider {
		case "s3":
			return artifacts.NewS3Storage(bucket, storage.Details["region"], storage.Credentials["access_key"], storage.Credentials["secret_key"]), nil
		case "s3_compatible":
			return artifacts.NewS3StorageWithEndpoint(bucket, storage.Details["region"], storage.Credentials["access_key"], storage.Credentials["secret_key"], storage.Details["endpoint"], storage.Details["path_style"] == "true"), nil
		case "gcs":
			return artifacts.NewGCSStorage(bucket, storage.Credentials["service_account_json"]), nil
		case "azure_blob":
			return artifacts.NewAzureStorage(bucket, storage.Credentials["account_name"], storage.Credentials["account_key"]), nil
		default:
			return nil, infrastructure.ErrInvalid
		}
	}
	srv.artifactService.SetStorageResolver(resolveStorage)
	srv.artifactService.SetProjectStorageResolver(func(ctx context.Context, buildID int) (string, string, artifacts.Storage, error) {
		build, err := srv.buildService.GetByID(ctx, buildID)
		if err != nil {
			return "", "", nil, err
		}
		project, err := srv.projectService.GetByID(ctx, build.ProjectID)
		if err != nil {
			return "", "", nil, err
		}
		if project.StorageConnectionID == "" {
			return "", "local", nil, nil
		}
		storage, err := resolveStorage(ctx, buildID, project.StorageConnectionID)
		if err != nil {
			return "", "", nil, err
		}
		connection, err := srv.infrastructureService.GetStorageCredentials(ctx, project.UserID, project.StorageConnectionID)
		if err != nil {
			return "", "", nil, err
		}
		return project.StorageConnectionID, connection.Provider, storage, nil
	})
	log.Printf("Credential management initialized")

	// Initialize audit system
	auditRepo := audit.NewSQLRepositoryWithDatabase(db)
	var auditLedger *audit.FileLedger
	if cfg.Server.Logs.Audit.Enabled {
		auditLedger, err = audit.NewFileLedgerWithPolicy(paths.LogDir(), cfg.Server.Logs.Audit.Rotate, cfg.Server.Logs.Audit.Keep, cfg.Server.Logs.Audit.Compress)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("initialize audit log: %w", err)
		}
	}
	auditConfig := &audit.Config{
		Enabled:   cfg.Server.Logs.Audit.Enabled,
		Retention: 90 * 24 * time.Hour, // 90 days default
		Ledger:    auditLedger,
	}
	srv.auditService = audit.NewService(auditRepo, auditConfig)
	srv.auditService.SetForwarder(srv.forwardAuditEvent)
	srv.auditHandler = audit.NewHandlers(srv.auditService)
	if err := srv.initializeSecretRotation(ctx); err != nil {
		cancel()
		return nil, fmt.Errorf("initialize secret rotation: %w", err)
	}
	if auditLedger != nil {
		if issue := auditLedger.ClaimChainIssue(); issue != nil {
			if err := srv.auditService.Log(ctx, &audit.AuditEvent{
				Timestamp: time.Now().UTC(), Action: "security.audit_chain_broken", Category: "security", Severity: "critical",
				Resource: "audit_log", Details: fmt.Sprintf("reason=%s file=%s line=%d", issue.Reason, issue.File, issue.Line), Success: false,
			}); err != nil {
				_ = auditLedger.Close()
				cancel()
				return nil, fmt.Errorf("record audit chain failure: %w", err)
			}
		}
	}
	if srv.installationSecretGenerated {
		if err := srv.auditService.Log(ctx, &audit.AuditEvent{
			Timestamp: time.Now().UTC(), Action: "config.secret_generated", Category: "security", Severity: "info",
			Resource: "app_secrets", Details: "name=installation_secret", Success: true,
		}); err != nil {
			cancel()
			return nil, fmt.Errorf("record installation secret generation: %w", err)
		}
	}
	if cfg.FirstStartOperatorToken != "" {
		if err := srv.auditService.Log(ctx, &audit.AuditEvent{
			Timestamp: time.Now().UTC(), Action: "config.secret_generated", Category: "security", Severity: "info",
			Resource: "secrets.yml", Details: "name=server.token", Success: true,
		}); err != nil {
			cancel()
			return nil, fmt.Errorf("record operator token generation: %w", err)
		}
	}
	if len(cfg.MigratedWebhookSecrets) > 0 {
		providers := append([]string(nil), cfg.MigratedWebhookSecrets...)
		sort.Strings(providers)
		if err := srv.auditService.Log(ctx, &audit.AuditEvent{
			Timestamp: time.Now().UTC(), Action: "config.secret_migrated", Category: "security", Severity: "info",
			Resource: "secrets.yml", Details: "from=server.security.webhook_secret to=webhooks." + strings.Join(providers, ".secret,webhooks.") + ".secret", Success: true,
		}); err != nil {
			cancel()
			return nil, fmt.Errorf("record inbound webhook secret migration: %w", err)
		}
	}
	log.Printf("Audit system initialized with 90-day retention")

	// Initialize compliance system
	complianceConfig := compliance.GetPresetConfig(compliance.ModeNone)
	srv.complianceService = compliance.NewServiceWithStandards(complianceConfig, cfg.Server.Compliance)
	if err := srv.complianceService.AttachOwnerDatabase(ctx, db); err != nil {
		cancel()
		return nil, fmt.Errorf("initialize compliance storage: %w", err)
	}
	srv.complianceService.StartReportWorker(ctx)
	srv.complianceHandler = compliance.NewHandlers(srv.complianceService)
	log.Printf("Compliance system initialized")

	// Initialize one independently stored signing secret for each supported provider.
	webhookSecrets := make(map[string]string, 5)
	for _, provider := range config.InboundWebhookProviders() {
		secret, err := config.LoadOrCreateInboundWebhookSecret(provider, cfg.EncryptionKey)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("initialize %s inbound webhook secret: %w", provider, err)
		}
		webhookSecrets[provider] = secret
	}
	srv.webhookHandler = webhooks.NewHandler(srv.projectService, srv.buildService, webhookSecrets, db)
	srv.webhookHandler.SetRejectedDeliveryAuditor(func(auditCtx context.Context, provider, reason string) {
		if srv.auditService == nil {
			return
		}
		_ = srv.auditService.Log(auditCtx, &audit.AuditEvent{
			Timestamp: time.Now().UTC(), Action: "webhook.inbound_rejected", Category: "security",
			Severity: "warn", Resource: "webhook", Details: "provider=" + provider + " reason=" + reason, Success: false,
		})
	})

	// Initialize GraphQL handler
	resolver := graphql.NewResolver()
	srv.graphqlHandler = handler.NewDefaultServer(graphql.NewExecutableSchema(graphql.Config{Resolvers: resolver}))
	log.Printf("GraphQL handler initialized")

	// Initialize executor
	// Roots come from the PART 4 path resolver, never a hardcoded /var/lib path
	executorConfig := &executor.Config{
		Type:             executor.TypeContainer,
		WorkspaceRoot:    filepath.Join(paths.DataDir(), "workspaces"),
		CacheRoot:        paths.CacheDir(),
		ArtifactsRoot:    filepath.Join(paths.DataDir(), "artifacts"),
		BuilderImage:     cfg.Server.Builds.BuilderImage,
		MemoryBytes:      cfg.Server.Builds.MemoryBytes,
		CPUCount:         cfg.Server.Builds.CPUCount,
		DiskBytes:        cfg.Server.Builds.DiskBytes,
		MaxProcesses:     cfg.Server.Builds.MaxProcesses,
		Timeout:          cfg.Server.Builds.Timeout,
		EgressProxy:      cfg.Server.Builds.EgressProxy,
		EgressProxyToken: cfg.Server.Builds.EgressProxyToken,
	}

	buildExecutor, executorErr := executor.NewContainerExecutor(executorConfig, srv.securityService)
	if executorErr != nil {
		srv.buildUnavailableReason = "disk_quota_unsupported"
		log.Printf("Build feature unavailable: %v; configure Docker Engine overlay2 on XFS with pquota and restart the server", executorErr)
	} else {
		srv.executor = buildExecutor
	}

	// Initialize build queue
	srv.buildQueue = queue.NewBuildQueue(srv.buildService, srv.executor, 5)
	srv.buildQueue.SetOwnerResolver(projectOwnerResolver(srv.projectService))
	srv.buildHandler.SetBuildCanceller(srv.buildQueue)
	srv.projectService.SetBuildCleaner(srv.buildQueue)
	srv.buildQueue.Start(srv.ctx)

	log.Printf("Build queue started with 5 workers")

	if cfg.Cluster.Enabled {
		// Cluster nodes share heartbeat state; standalone SQLite does not have nodes.
		srv.startBackgroundTask(func() { srv.nodeService.StartHealthCheck(srv.ctx) })
		log.Printf("Cluster node health check started")
	}
	service, geoErr := geoip.New(geoip.Options{Directory: filepath.Join(paths.SecurityDir(), "geoip")})
	if geoErr != nil {
		log.Printf("WARN: GeoIP is unavailable; requests will fail open for country policy: %v", geoErr)
	} else {
		srv.geoIPService = service
	}
	manager, blockErr := blocklist.New(filepath.Join(paths.SecurityDir(), "blocklists"), nil)
	if blockErr != nil {
		log.Printf("WARN: blocklist service is unavailable: %v", blockErr)
	} else {
		srv.blocklistManager = manager
		for _, source := range cfg.Server.Blocklists.ExtraSources {
			if err := manager.AddSource(source); err != nil {
				log.Printf("WARN: blocklist source %q could not be loaded: %v", source.ID, err)
			}
		}
	}

	// Setup routes
	srv.setupRoutes()
	if !srv.adminService.PrimaryRecoveryPending() {
		setupToken, created, err := srv.adminTokenStore.Ensure(adminCount)
		if err != nil {
			cancel()
			return nil, fmt.Errorf("failed to initialize first-run setup token: %w", err)
		}
		if created {
			srv.setupTokenForConsole = setupToken
		}
	}
	srv.startBackgroundTask(func() { srv.runRequestStatsPersistence(ctx) })
	srv.startBackgroundTask(func() { srv.runRateLimitPersistence(ctx) })
	srv.startBackgroundTask(func() { srv.metricsCollector.Run(ctx) })
	if cfg.Cluster.Enabled && db.Dialect() != "sqlite" {
		srv.startBackgroundTask(func() { srv.runClusterSecurityKeySync(ctx) })
	}

	// Trusted proxy context is established before CSP and CORS resolve learned
	// origins. Security headers also wrap path rejection responses.
	handler := frontendOutputMiddleware(srv.apiMethodGuard(srv.router))
	handler = srv.CSRFMiddleware(handler)
	handler = srv.inFlightMiddleware(handler)
	handler = srv.CSRFPageCookieMiddleware(handler)
	handler = srv.passwordChangeGate(handler)
	handler = srv.userActivityMiddleware(handler)
	handler = srv.RateLimitMiddleware(handler)
	handler = srv.userMiddleware.OptionalAuth(handler)
	handler = srv.CORSMiddleware(handler)
	handler = srv.buildLifecycleMiddleware(handler)
	handler = srv.GeoIPMiddleware(handler)
	handler = srv.BlocklistMiddleware(handler)
	handler = srv.AllowlistMiddleware(handler)
	handler = PathSecurityMiddleware(handler)
	handler = srv.SecurityHeadersMiddleware(handler)
	handler = srv.BaseURLMiddleware(handler)
	handler = srv.TrustedProxyMiddleware(handler)
	handler = RequestIDMiddleware(handler)
	handler = URLNormalizeMiddleware(handler)
	handler = srv.privacySignalMiddleware(handler)
	trackedHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		r = r.WithContext(i18n.WithLanguage(r.Context(), requestPageLanguage(r)))
		finish := srv.requestStats.beginRequest(time.Now(), countedRequest(r.URL.Path))
		started := time.Now()
		response := &trackedResponseWriter{ResponseWriter: w}
		defer func() {
			logRequest := r
			if requestID := response.Header().Get("X-Request-ID"); requestID != "" {
				logRequest = r.Clone(r.Context())
				logRequest.Header = r.Header.Clone()
				logRequest.Header.Set("X-Request-ID", requestID)
			}
			if recovered := recover(); recovered != nil {
				response.status = http.StatusInternalServerError
				duration := time.Since(started)
				if srv.metricsCollector != nil && strings.HasPrefix(r.URL.Path, "/api/") && countedRequest(r.URL.Path) {
					srv.metricsCollector.RecordAPIRequest(apiMetricEndpoint(r.Method, r.URL.Path), http.StatusInternalServerError, duration)
				}
				if err := srv.requestLogger.write(logRequest, http.StatusInternalServerError, response.bytes, duration); err != nil {
					log.Printf("write access log: %v", err)
				}
				finish()
				panic(recovered)
			}
			status := response.status
			if status == 0 {
				status = http.StatusOK
			}
			duration := time.Since(started)
			if srv.metricsCollector != nil && strings.HasPrefix(r.URL.Path, "/api/") && countedRequest(r.URL.Path) {
				srv.metricsCollector.RecordAPIRequest(apiMetricEndpoint(r.Method, r.URL.Path), status, duration)
			}
			if err := srv.requestLogger.write(logRequest, status, response.bytes, duration); err != nil {
				log.Printf("write access log: %v", err)
			}
			finish()
		}()
		if cfg.Server.SEO.NoIndex || !publicIndexableServerPage(r.URL.Path, cfg) {
			response.Header().Set("X-Robots-Tag", "noindex, nofollow")
		} else {
			response.Header().Set("X-Robots-Tag", "index, follow")
		}
		if srv.maintenance.Load() && !isHealthEndpointPath(r.URL.Path, cfg.Server.APIVersion) {
			response.Header().Set("Retry-After", "30")
			apiresponse.ErrorWithStatus(response, http.StatusServiceUnavailable, "MAINTENANCE", "server restore is in progress")
			return
		}
		if srv.clusterRemoved.Load() && !clusterRemovalGateAllows(r, srv.config) {
			response.Header().Set("Retry-After", "30")
			http.Error(response, "node removed from cluster; rejoin before serving requests", http.StatusServiceUnavailable)
			return
		}
		handler.ServeHTTP(response, r)
	})

	// Create HTTP server
	srv.server = &http.Server{
		Addr:              fmt.Sprintf("%s:%d", cfg.Server.Host, cfg.Server.Port),
		Handler:           trackedHandler,
		ReadTimeout:       30 * time.Second,
		ReadHeaderTimeout: 30 * time.Second,
		WriteTimeout:      30 * time.Second,
		IdleTimeout:       120 * time.Second,
		// TLS 1.0/1.1 are not acceptable - AI.md PART 11 requires TLS 1.2+.
		// server.ssl.min_version can raise the floor further; it can never
		// lower it, since TLSVersion falls back to 1.2 for anything else.
		TLSConfig: &tls.Config{MinVersion: config.TLSVersion(cfg.Server.TLSMinVersion)},
	}
	srv.runtimeHandler = trackedHandler
	srv.startOverlayServices()

	return srv, nil
}

func isAPIRoutePattern(pattern string) bool {
	_, path, hasMethod := strings.Cut(pattern, " ")
	if hasMethod {
		pattern = path
	}
	return strings.HasPrefix(pattern, "/api/")
}

func (s *Server) apiMethodGuard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.URL.Path, "/api/") || r.URL.Path == "/api/"+s.config.Server.APIVersion+"/" {
			next.ServeHTTP(w, r)
			return
		}
		if _, pattern := s.router.Handler(r); isAPIRoutePattern(pattern) {
			next.ServeHTTP(w, r)
			return
		}
		allowed := make([]string, 0, 3)
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost, http.MethodPut, http.MethodPatch, http.MethodDelete} {
			probe := r.Clone(r.Context())
			probe.Method = method
			if _, matched := s.router.Handler(probe); isAPIRoutePattern(matched) {
				allowed = append(allowed, method)
			}
		}
		if len(allowed) > 0 {
			w.Header().Set("Allow", strings.Join(allowed, ", "))
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
			return
		}
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.not_found")
	})
}

func (s *Server) startBackgroundTask(task func()) {
	s.backgroundTasks.Add(1)
	go func() {
		defer s.backgroundTasks.Done()
		task()
	}()
}

func (s *Server) RecordScheduledTaskFailureAudit(ctx context.Context, action, taskName string, taskErr error) error {
	if s == nil || s.auditService == nil {
		return nil
	}
	if taskErr == nil {
		return fmt.Errorf("scheduled task failure error is required")
	}
	category := "scheduler"
	resource := "scheduler"
	if action == "backup.failed" {
		category = "backup"
		resource = "backup"
	} else if action != "scheduler.task_failed" {
		return fmt.Errorf("unsupported scheduled task failure audit action %q", action)
	}
	return s.auditService.Log(ctx, &audit.AuditEvent{
		Timestamp: time.Now().UTC(), ActorType: "system", Action: action,
		Category: category, Severity: "error", Resource: resource,
		Details: fmt.Sprintf("task_name=%q", taskName), Error: taskErr.Error(), Success: false,
	})
}

// RecordBackupAudit records a system-owned backup maintenance event.
func (s *Server) RecordBackupAudit(ctx context.Context, action, details string, success bool) error {
	if s == nil || s.auditService == nil {
		return nil
	}
	switch action {
	case "backup.created", "backup.skipped_disk_full", "backup.daily_updated", "backup.retention_cleanup":
	default:
		return fmt.Errorf("unsupported scheduled backup audit action %q", action)
	}
	severity := "info"
	if !success {
		severity = "error"
	}
	return s.auditService.Log(ctx, &audit.AuditEvent{
		Timestamp: time.Now().UTC(), ActorType: "system", Action: action,
		Category: "backup", Severity: severity, Resource: "backup",
		Details: details, Success: success,
	})
}

// HTTPHandler returns the fully configured request stack for a shared listener.
func (s *Server) HTTPHandler() http.Handler { return s.runtimeHandler }

// AdoptHTTPServer makes graceful shutdown own the listener already serving this
// server's handler.
func (s *Server) AdoptHTTPServer(runtimeServer *http.Server, additional ...*http.Server) {
	s.server = runtimeServer
	if len(additional) > 0 {
		s.httpsServer = additional[0]
	}
	s.startOptionalDatasetUpdates()
}

func (s *Server) startOptionalDatasetUpdates() {
	s.datasetUpdateOnce.Do(func() {
		s.startGeoIPUpdateIfNeeded()
		s.startBlocklistUpdateIfNeeded()
	})
}

func projectOwnerResolver(service *projects.Service) queue.OwnerResolver {
	return queue.OwnerResolverFunc(func(ctx context.Context, projectID int) (int, error) {
		project, err := service.GetByID(ctx, projectID)
		if err != nil {
			return 0, err
		}
		return project.UserID, nil
	})
}

// TakeSetupTokenForConsole returns the one-time token exactly once and clears it.
func (s *Server) TakeSetupTokenForConsole() string {
	token := s.setupTokenForConsole
	s.setupTokenForConsole = ""
	return token
}

// SetScheduler attaches the process scheduler before the HTTP listener starts.
func (s *Server) SetScheduler(value *scheduler.Scheduler) {
	s.schedulerMu.Lock()
	defer s.schedulerMu.Unlock()
	s.scheduler = value
	status := "error"
	if value != nil && value.IsRunning() {
		status = "ok"
	}
	if s.healthState != nil {
		s.healthState.setScheduler(status)
	}
}

// SetShuttingDown marks health endpoints unavailable while graceful shutdown runs.
func (s *Server) SetShuttingDown(value bool) {
	s.shuttingDown.Store(value)
}

// SetBackupRestoreChannel attaches the process lifecycle channel used by
// online restore. A nil channel keeps restore unavailable in embedded servers.
func (s *Server) SetBackupRestoreChannel(value chan<- BackupRestoreRequest) {
	s.backupRestoreChannel = value
}

// SetUpdateRestartChannel connects an accepted update action to the process
// lifecycle so the supervisor can restart into the staged candidate.
func (s *Server) SetUpdateRestartChannel(channel chan<- struct{}, elevated bool) {
	s.updateRestartChannel = channel
	s.startedElevated = elevated
}

func (s *Server) registerHealthRoutes(api string) {
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: "/healthz",
		OperationID: "getRootHealth", Summary: "Read the optional root health page",
		Auth: "none", MountedWhen: "healthz.root.enabled", Handler: s.healthzHeadHandler(s.handleHealthzRoot),
	})
	for _, path := range []string{api + "/server/healthz", api + "/server/healthz.txt", "/api/healthz"} {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(http.MethodGet, path), Summary: "Read server health status",
			Auth: "none", Listed: true, Handler: s.healthzHeadHandler(s.handleHealthzHTML),
		})
	}
}

func (s *Server) routeConditionEnabled(name string) bool {
	if s == nil || s.config == nil {
		return false
	}
	providerEnabled := func(kind identity.ProviderType, predicate func(identity.Provider) bool) bool {
		if s.identityProviders == nil {
			return false
		}
		for _, provider := range s.identityProviders.List(kind) {
			if provider.Enabled && (predicate == nil || predicate(provider)) {
				return true
			}
		}
		return false
	}
	switch name {
	case "healthz.root.enabled":
		return s.config.Server.HealthzRootEnabled
	case "page.contact.enabled":
		return s.contactPageEnabled()
	case "privacy.data.sold":
		return s.config.Privacy.DataSold
	case "auth.oidc.enabled":
		return providerEnabled(identity.ProviderOIDC, nil)
	case "auth.ldap.enabled":
		return providerEnabled(identity.ProviderLDAP, nil)
	case "auth.saml.enabled":
		return providerEnabled(identity.ProviderSAML, nil)
	case "auth.external.enabled":
		return providerEnabled(identity.ProviderOIDC, nil) || providerEnabled(identity.ProviderLDAP, nil) || providerEnabled(identity.ProviderSAML, nil)
	case "auth.oidc.backchannel.enabled":
		return providerEnabled(identity.ProviderOIDC, func(provider identity.Provider) bool {
			return provider.OIDC != nil && provider.OIDC.BackchannelLogout
		})
	case "auth.register.open":
		return s.config.Server.UsersEnabled && s.config.Server.RegistrationMode == "open"
	case "users.enabled":
		return s.config.Server.UsersEnabled
	default:
		return false
	}
}

func (s *Server) healthzHeadHandler(handler http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodHead {
			serveHeadResponse(w, r, handler)
			return
		}
		handler(w, r)
	}
}

func (s *Server) handleHealthzRoot(w http.ResponseWriter, r *http.Request) {
	if !s.config.Server.HealthzRootEnabled {
		http.NotFound(w, r)
		return
	}
	s.handleHealthzHTML(w, r)
}

func apiPathPrefix(version string) string {
	version = strings.Trim(version, "/")
	if version == "" {
		version = "v1"
	}
	return "/api/" + version
}

// setupRoutes configures all HTTP routes
func (s *Server) setupRoutes() {
	apiRoot := apiPathPrefix(s.config.Server.APIVersion)
	for _, route := range []struct {
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{apiRoot, "Read the current API discovery document", s.handleAPIRoot},
		{"/api/autodiscover", "Discover the current API version and public server origins", s.handleAutodiscover},
	} {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(http.MethodGet, route.path), Summary: route.summary,
			Auth: "none", Listed: true, Handler: route.handler,
		})
	}
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassAPI), Path: apiRoot + "/cli/binaries/{filename}",
		OperationID: routeOperationID(http.MethodGet, apiRoot+"/cli/binaries/{filename}"),
		Summary:     "Download a verified CLI release binary", Auth: "none", Listed: true,
		Binary: "application/octet-stream", Handler: s.handleCLIBinary,
	})
	// API version prefix is operator-configurable (server.api_version), so no
	// route may hardcode /api/v1
	api := apiRoot
	registerAdminAPI := func(method, path, summary string, handler http.Handler) {
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(method, path), Summary: summary,
			Auth: "operator", Handler: handler.ServeHTTP,
		})
	}
	adminAgentsAPI := api + "/server/" + s.config.Server.AdminPath + "/agents"
	adminLogsAPI := api + "/server/" + s.config.Server.AdminPath + "/logs"
	adminStatusAPI := api + "/server/" + s.config.Server.AdminPath
	registerAdminAPI(http.MethodGet, adminStatusAPI+"/status", "Read administrative server status", s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminStatusAPI)))
	registerAdminAPI(http.MethodGet, adminStatusAPI+"/stats", "Read aggregate server statistics", s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminStatsAPI)))
	adminSettingsAPI := adminStatusAPI + "/settings"
	adminSettingsHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminServerSettingsAPI))
	registerAdminAPI(http.MethodGet, adminSettingsAPI, "Read server settings", adminSettingsHandler)
	registerAdminAPI(http.MethodPatch, adminSettingsAPI, "Update server settings", adminSettingsHandler)
	s.registerAdminSecurityRoutes(api)
	adminLogsHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminLogsAPI))
	for _, route := range []struct {
		method  string
		path    string
		summary string
	}{
		{http.MethodGet, adminLogsAPI, "List server log files"},
		{http.MethodGet, adminLogsAPI + "/{type}", "Read server log entries"},
		{http.MethodGet, adminLogsAPI + "/{type}/download", "Download a server log file"},
		{http.MethodDelete, adminLogsAPI + "/{type}", "Clear a server log"},
		{http.MethodGet, adminLogsAPI + "/settings", "Read log format and syslog settings"},
		{http.MethodPatch, adminLogsAPI + "/settings", "Update log format and syslog settings"},
		{http.MethodGet, adminLogsAPI + "/{type}/export", "Export filtered server log entries"},
		{http.MethodGet, adminLogsAPI + "/security/fail2ban", "Generate Fail2ban filter and jail files for manual installation"},
		{http.MethodPost, adminLogsAPI + "/test-format", "Render a sample server log entry in a selected format"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: adminLogsHandler.ServeHTTP,
		})
	}
	adminDatabaseAPI := api + "/server/" + s.config.Server.AdminPath + "/settings/database"
	adminDatabaseHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminDatabaseSettingsAPI))
	for _, route := range []struct {
		method  string
		path    string
		summary string
	}{
		{http.MethodPut, adminDatabaseAPI, "Replace database connection settings for the next start"},
		{http.MethodPost, adminDatabaseAPI + "/test", "Test submitted database connection settings"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: adminDatabaseHandler.ServeHTTP,
		})
	}
	userAgentsAPI := api + "/users/agents"
	adminAgentManagement := s.requireAdminUserAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleAgentManagementAPI(w, r, "admin") }))
	userAgentManagement := s.requireUserBearerAPI(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleAgentManagementAPI(w, r, "user") }))
	for _, scope := range []struct {
		base       string
		ownerAuth  string
		management http.Handler
		ownerType  string
	}{
		{adminAgentsAPI, "operator", adminAgentManagement, "admin"},
		{userAgentsAPI, "owner", userAgentManagement, "user"},
	} {
		for _, route := range []struct {
			method  string
			suffix  string
			summary string
			auth    string
			handler http.Handler
		}{
			{http.MethodGet, "", "List agents", scope.ownerAuth, scope.management},
			{http.MethodPost, "", "Create an agent token", scope.ownerAuth, scope.management},
			{http.MethodGet, "/{name}", "Get agent details", scope.ownerAuth, scope.management},
			{http.MethodPatch, "/{name}", "Update agent name and tags", scope.ownerAuth, scope.management},
			{http.MethodDelete, "/{name}", "Remove an agent", scope.ownerAuth, scope.management},
			{http.MethodPost, "/{name}/token", "Regenerate an agent token", scope.ownerAuth, scope.management},
			{http.MethodGet, "/{name}/metrics", "Read agent metrics history", scope.ownerAuth, scope.management},
			{http.MethodPost, "/register", "Register an agent with its one-time token", "token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleAgentRegistration(w, r, scope.ownerType) })},
			{http.MethodPost, "/heartbeat", "Record agent health and liveness", "token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleAgentHealth(w, r, scope.ownerType) })},
			{http.MethodPost, "/report", "Submit agent-collected metrics", "token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleAgentHealth(w, r, scope.ownerType) })},
			{http.MethodGet, "/policy", "Poll signed instructions for this agent", "token", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleAgentPolicy(w, r, scope.ownerType) })},
		} {
			path := scope.base + route.suffix
			s.addRegisteredRoute(Route{
				Method: route.method, Kind: string(RouteClassAPI), Path: path,
				OperationID: routeOperationID(route.method, path), Summary: route.summary,
				Auth: route.auth, Listed: route.auth != "operator", Handler: route.handler.ServeHTTP,
			})
		}
	}
	for _, base := range []string{adminAgentsAPI, userAgentsAPI} {
		path := base + "/agent/binaries/{project_name}-agent-{os}-{arch}"
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(http.MethodGet, path),
			Summary:     "Download a published agent release binary", Auth: "token", Listed: true,
			Binary: "application/octet-stream", Handler: s.handleAgentBinary,
		})
	}
	for _, path := range []string{api + "/server/mcp", "/api/mcp", "/mcp"} {
		s.addRegisteredRoute(Route{
			Method: http.MethodPost, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(http.MethodPost, path), Summary: "Connect to the Model Context Protocol endpoint",
			Auth: "token", Listed: true, Handler: s.handleMCP,
		})
	}

	// Web UI Routes (TEMPLATE.md compliant - HTML endpoints)
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: "/server",
		OperationID: routeOperationID(http.MethodGet, "/server"), Summary: "Redirect to the server information page",
		Auth: "none", Handler: s.handleServerRoot,
	})
	s.addRegisteredRoute(Route{
		Method: http.MethodPost, Kind: string(RouteClassPage), Path: "/server/announcements/dismiss",
		OperationID: routeOperationID(http.MethodPost, "/server/announcements/dismiss"), Summary: "Dismiss a server announcement",
		Auth: "none", Handler: s.handleAnnouncementDismiss,
	})
	// The root handler serves special public paths and preserves the fallback 404.
	rootHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasPrefix(r.URL.Path, "/sitemap-") && strings.HasSuffix(r.URL.Path, ".xml") {
			s.handleSitemapPart(w, r)
			return
		}
		if r.URL.Path == "/server/" {
			s.handleServerRoot(w, r)
			return
		}
		if r.URL.Path != "/" {
			s.handle404(w, r)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			http.Error(w, http.StatusText(http.StatusMethodNotAllowed), http.StatusMethodNotAllowed)
			return
		}
		s.handleIndex(w, r)
	})
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: "/",
		OperationID: routeOperationID(http.MethodGet, "/"), Summary: "Render the homepage",
		Auth: "none", Listed: true, Handler: rootHandler.ServeHTTP,
	})
	s.router.Handle("/", rootHandler)
	// The canonical health routes and their content-negotiated text aliases share one handler.
	s.registerHealthRoutes(api)

	// Admin pages live under /server/{admin_path} and require an authenticated
	// administrator. The segment is operator-configurable, never a literal.
	adminRoot := "/server/" + s.config.Server.AdminPath
	registerAdminPage := func(method, path, summary string, handler http.HandlerFunc) {
		authenticated := s.requireServerAdmin(handler)
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassPage), Path: path,
			OperationID: routeOperationID(method, path), Summary: summary,
			Auth: "operator", Handler: authenticated.ServeHTTP,
		})
	}
	registerUserPage := func(method, path, summary, auth string, handler http.Handler) {
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassPage), Path: path,
			OperationID: routeOperationID(method, path), Summary: summary,
			Auth: auth, Handler: handler.ServeHTTP,
		})
	}
	adminURLPage := s.requireServerAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		account := s.requireAdmin(w, r)
		if account != nil {
			s.handleAdminURLPage(w, r, account)
		}
	}))
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.Handler
	}{
		{http.MethodGet, adminRoot + "/url", "Read URL detection settings", adminURLPage},
		{http.MethodPost, adminRoot + "/url", "Update URL detection settings", adminURLPage},
		{http.MethodPost, adminRoot + "/backup/settings", "Update backup settings", s.requireServerAdmin(http.HandlerFunc(s.handleAdminSection))},
		{http.MethodPost, adminRoot + "/backup/password", "Set backup password", s.requireServerAdmin(http.HandlerFunc(s.handleAdminSection))},
		{http.MethodPost, adminRoot + "/backup/password/remove", "Remove backup password", s.requireServerAdmin(http.HandlerFunc(s.handleAdminSection))},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassPage), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: route.handler.ServeHTTP,
		})
	}
	for _, route := range []string{
		"POST " + adminRoot + "/network/blocklists",
		"POST " + adminRoot + "/network/blocklists/sources",
		"POST " + adminRoot + "/network/blocklists/sources/{id}",
		"POST " + adminRoot + "/network/blocklists/sources/{id}/remove",
		"POST " + adminRoot + "/network/blocklists/update",
		"POST " + adminRoot + "/network/blocklists/update/{id}",
	} {
		s.addRegisteredRoute(Route{
			Method: http.MethodPost, Kind: string(RouteClassPage), Path: strings.TrimPrefix(route, "POST "),
			OperationID: routeOperationID(http.MethodPost, strings.TrimPrefix(route, "POST ")),
			Summary:     "Manage server blocklist sources and updates", Auth: "operator",
			Handler: s.requireServerAdmin(http.HandlerFunc(s.handleAdminSection)).ServeHTTP,
		})
	}
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.Handler
	}{
		{http.MethodGet, adminRoot + "/security", "Security settings", s.requireServerAdmin(http.HandlerFunc(s.handleAdminOperatorSecurityPage))},
		{http.MethodPost, adminRoot + "/security/token/regenerate", "Regenerate the operator token", s.requireServerAdmin(http.HandlerFunc(s.handleAdminOperatorSecurityPage))},
		{http.MethodGet, adminRoot + "/security/settings", "Security settings", s.requireServerAdmin(http.HandlerFunc(s.handleAdminSecuritySettingsPage))},
		{http.MethodPost, adminRoot + "/security/settings", "Update security settings", s.requireServerAdmin(http.HandlerFunc(s.handleAdminSecuritySettingsPage))},
		{http.MethodGet, adminRoot + "/security/ratelimit", "Rate limiting settings", s.requireServerAdmin(http.HandlerFunc(s.handleAdminRateLimitSettingsPage))},
		{http.MethodPost, adminRoot + "/security/ratelimit", "Update rate limiting settings", s.requireServerAdmin(http.HandlerFunc(s.handleAdminRateLimitSettingsPage))},
		{http.MethodGet, adminRoot + "/security/policy", "Disclosure policy", s.requireServerAdmin(http.HandlerFunc(s.handleAdminSecurityPolicyPage))},
		{http.MethodPost, adminRoot + "/security/policy", "Update disclosure policy", s.requireServerAdmin(http.HandlerFunc(s.handleAdminSecurityPolicyPage))},
		{http.MethodPost, adminRoot + "/security/policy/reset", "Reset disclosure policy", s.requireServerAdmin(http.HandlerFunc(s.handleAdminSecurityPolicyPage))},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassPage), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Handler: route.handler.ServeHTTP,
		})
	}
	registerAdminPage(http.MethodPost, adminRoot+"/{admin_username}/profile/security/totp/disable", "Disable administrator authenticator two-factor authentication", s.handleAdminTOTPDisableAPI)
	registerAdminPage(http.MethodPost, adminRoot+"/{admin_username}/profile/security/reauthenticate/passkey/challenge", "Create an administrator passkey reauthentication challenge", func(w http.ResponseWriter, r *http.Request) {
		s.handleAdminReauthenticatePasskeyChallengeWeb(w, r, r.PathValue("admin_username"))
	})
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.Handler
	}{
		{http.MethodGet, adminRoot + "/setup", "Render the administrator setup wizard", http.HandlerFunc(s.handleAdminSetup)},
		{http.MethodPost, adminRoot + "/setup", "Verify the administrator setup token", http.HandlerFunc(s.handleSetupVerifyWeb)},
		{http.MethodPost, adminRoot + "/setup/account", "Create the initial administrator account", s.requireSetupFormToken(s.handleSetupAccountAPI)},
		{http.MethodPost, adminRoot + "/setup/recovery", "Recover the primary administrator account", s.requireSetupFormToken(s.handleSetupRecovery)},
		{http.MethodPost, adminRoot + "/setup/token", "Create the initial administrator token", s.requireSetupFormToken(s.handleSetupTokenAPI)},
		{http.MethodPost, adminRoot + "/setup/config", "Save initial server configuration", s.requireSetupFormToken(s.handleSetupConfigAPI)},
		{http.MethodPost, adminRoot + "/setup/security", "Save initial security settings", s.requireSetupFormToken(s.handleSetupSecurityAPI)},
		{http.MethodPost, adminRoot + "/setup/totp/setup", "Start setup two-factor enrollment", s.requireSetupFormToken(s.handleSetupTOTPSetup)},
		{http.MethodPost, adminRoot + "/setup/totp/verify", "Verify setup two-factor enrollment", s.requireSetupFormToken(s.handleSetupTOTPVerify)},
		{http.MethodPost, adminRoot + "/setup/totp/recovery-keys/ack", "Acknowledge setup recovery keys", s.requireSetupFormToken(s.handleSetupTOTPRecoveryAck)},
		{http.MethodPost, adminRoot + "/setup/services", "Configure initial server services", s.requireSetupFormToken(s.handleSetupServicesAPI)},
		{http.MethodPost, adminRoot + "/setup/complete", "Complete the setup wizard", s.requireSetupFormToken(s.handleSetupCompleteAPI)},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassPage), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "none", Handler: route.handler.ServeHTTP,
		})
	}
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: adminRoot,
		OperationID: routeOperationID(http.MethodGet, adminRoot), Summary: "Administrator dashboard",
		Auth: "operator", Handler: s.handleAdminRoot,
	})
	registerAdminPage(http.MethodGet, adminRoot+"/logs/audit", "Audit log", s.handleAdminAudit)
	registerAdminPage(http.MethodGet, adminRoot+"/security/reports", "Security reports", s.handleAdminSecurityReports)
	registerAdminPage(http.MethodGet, adminRoot+"/security/reports/{tracking_id}", "Security report details", s.handleAdminSecurityReports)
	registerAdminPage(http.MethodPost, adminRoot+"/security/reports/{tracking_id}", "Update a security report", s.handleAdminSecurityReports)
	s.registerAdminSecurityPolicyAPIRoutes(api)
	s.registerAdminSecurityReportsAPIRoutes(api)
	adminBrandingAPI := api + "/server/" + s.config.Server.AdminPath + "/branding"
	adminBrandingHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminBrandingAPI))
	registerAdminAPI(http.MethodGet, adminBrandingAPI, "Read server branding settings", adminBrandingHandler)
	registerAdminAPI(http.MethodPatch, adminBrandingAPI, "Update server branding settings", adminBrandingHandler)
	adminNetworkAPI := api + "/server/" + s.config.Server.AdminPath + "/network"
	adminAuthenticationAPI := api + "/server/" + s.config.Server.AdminPath + "/security/auth"
	adminAuthenticationHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminAuthenticationSettingsAPI))
	registerAdminAPI(http.MethodGet, adminAuthenticationAPI, "Read shared authentication settings", adminAuthenticationHandler)
	registerAdminAPI(http.MethodPatch, adminAuthenticationAPI, "Update shared authentication settings", adminAuthenticationHandler)
	adminNetworkHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminNetworkAPI))
	registerAdminAPI(http.MethodGet, adminNetworkAPI, "Read network settings", adminNetworkHandler)
	registerAdminAPI(http.MethodPatch, adminNetworkAPI, "Update network settings", adminNetworkHandler)
	adminGeoIPHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminGeoIPAPI))
	registerAdminAPI(http.MethodGet, adminNetworkAPI+"/geoip", "Read GeoIP policy settings", adminGeoIPHandler)
	registerAdminAPI(http.MethodPatch, adminNetworkAPI+"/geoip", "Update GeoIP policy settings", adminGeoIPHandler)
	registerAdminAPI(http.MethodPost, adminNetworkAPI+"/geoip/update", "Refresh the GeoIP database", adminGeoIPHandler)
	adminRobotsAPI := api + "/server/" + s.config.Server.AdminPath + "/web/robots"
	adminRobotsHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminRobotsAPI))
	registerAdminAPI(http.MethodGet, adminRobotsAPI, "Read robots.txt settings", adminRobotsHandler)
	registerAdminAPI(http.MethodPatch, adminRobotsAPI, "Update robots.txt settings", adminRobotsHandler)
	registerAdminAPI(http.MethodGet, adminRobotsAPI+"/preview", "Preview robots.txt output", adminRobotsHandler)
	adminSecurityTxtAPI := api + "/server/" + s.config.Server.AdminPath + "/web/security"
	adminSecurityTxtHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminSecurityTxtAPI))
	registerAdminAPI(http.MethodGet, adminSecurityTxtAPI, "Read security.txt settings", adminSecurityTxtHandler)
	registerAdminAPI(http.MethodPatch, adminSecurityTxtAPI, "Update security.txt settings", adminSecurityTxtHandler)
	registerAdminAPI(http.MethodGet, adminSecurityTxtAPI+"/preview", "Preview security.txt output", adminSecurityTxtHandler)
	adminWebAPI := api + "/server/" + s.config.Server.AdminPath + "/web"
	adminURLAPI := api + "/server/" + s.config.Server.AdminPath + "/url/settings"
	adminURLHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminURLSettingsAPI))
	registerAdminAPI(http.MethodGet, adminURLAPI, "Read URL detection settings", adminURLHandler)
	registerAdminAPI(http.MethodPatch, adminURLAPI, "Update URL detection settings", adminURLHandler)
	adminWebHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminWebSettingsAPI))
	registerAdminAPI(http.MethodGet, adminWebAPI, "Read web settings", adminWebHandler)
	registerAdminAPI(http.MethodPatch, adminWebAPI, "Update web settings", adminWebHandler)
	adminWellKnownAPI := adminWebAPI + "/well-known"
	adminWellKnownHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminWellKnownAPI))
	registerAdminAPI(http.MethodGet, adminWellKnownAPI, "Read well-known entry settings", adminWellKnownHandler)
	registerAdminAPI(http.MethodGet, adminWellKnownAPI+"/preview/{name}", "Preview a well-known entry", adminWellKnownHandler)
	adminAnnouncementsAPI := api + "/server/" + s.config.Server.AdminPath + "/announcements"
	adminAnnouncementsHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminAnnouncementsAPI))
	registerAdminAPI(http.MethodGet, adminAnnouncementsAPI, "Read announcement settings", adminAnnouncementsHandler)
	registerAdminAPI(http.MethodPatch, adminAnnouncementsAPI, "Update announcement settings", adminAnnouncementsHandler)
	adminFooterAPI := api + "/server/" + s.config.Server.AdminPath + "/footer"
	adminFooterHandler := s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleAdminFooterAPI))
	registerAdminAPI(http.MethodGet, adminFooterAPI, "Read footer settings", adminFooterHandler)
	registerAdminAPI(http.MethodPatch, adminFooterAPI, "Update footer settings", adminFooterHandler)
	registerAdminPage(http.MethodGet, adminRoot+"/logs/{type}/download", "Download a server log", s.handleAdminLogSubroutes)
	registerAdminPage(http.MethodGet, adminRoot+"/logs/{type}/export", "Export filtered server log entries", s.handleAdminLogSubroutes)
	adminBlockedIPDetailPage := func(w http.ResponseWriter, r *http.Request) {
		account := s.requireAdmin(w, r)
		if account != nil {
			s.handleAdminBlockedIPDetailPage(w, r, account)
		}
	}
	registerAdminPage(http.MethodGet, adminRoot+"/security/blocked-ips/{ip}", "Blocked IP details", adminBlockedIPDetailPage)
	adminFail2banPage := func(w http.ResponseWriter, r *http.Request) {
		account := s.requireAdmin(w, r)
		if account != nil {
			s.handleAdminFail2banPage(w, r, account)
		}
	}
	registerAdminPage(http.MethodGet, adminRoot+"/logs/security/fail2ban", "Fail2ban rules", adminFail2banPage)
	registerAdminPage(http.MethodGet, adminRoot+"/logs/security/fail2ban/download", "Download a Fail2ban file", adminFail2banPage)
	registerAdminPage(http.MethodGet, adminRoot+"/settings", "Server settings", s.handleAdminSettings)
	registerAdminPage(http.MethodPost, adminRoot+"/settings", "Save server settings", s.handleAdminSettings)
	registerAdminPage(http.MethodPost, adminRoot+"/updates", "Save update settings", s.handleAdminSection)
	registerAdminPage(http.MethodGet, adminRoot+"/announcements", "Announcements", s.handleAdminAnnouncementsPage)
	registerAdminPage(http.MethodPost, adminRoot+"/announcements", "Update announcements", s.handleAdminAnnouncementsPage)
	registerAdminPage(http.MethodGet, adminRoot+"/footer", "Footer", s.handleAdminFooterPage)
	registerAdminPage(http.MethodPost, adminRoot+"/footer", "Update footer", s.handleAdminFooterPage)
	registerAdminPage(http.MethodGet, adminRoot+"/metrics", "Metrics", s.handleAdminMetrics)
	registerAdminPage(http.MethodPost, adminRoot+"/metrics", "Update metrics settings", s.handleAdminMetricsSettingsPagePost)
	registerAdminPage(http.MethodGet, adminRoot+"/info", "Server information", s.handleAdminInfo)
	registerAdminPage(http.MethodGet, adminRoot+"/pages/help", "Help page editor", s.handleAdminHelpPages)
	registerAdminPage(http.MethodGet, adminRoot+"/pages", "Page editor", s.handleAdminPageEditor)
	registerAdminPage(http.MethodGet, adminRoot+"/pages/{page}", "Edit a server page", s.handleAdminPageEditor)
	registerAdminPage(http.MethodPost, adminRoot+"/pages/{page}", "Save a server page", s.handleAdminPageEditor)
	registerAdminPage(http.MethodPost, adminRoot+"/pages/{page}/preview", "Preview a server page", s.handleAdminPageEditor)
	registerAdminPage(http.MethodPost, adminRoot+"/pages/{page}/delete", "Reset a server page", s.handleAdminPageEditor)
	if s.config.Server.UsersEnabled {
		registerAdminPage(http.MethodGet, adminRoot+"/users", "Regular users", s.handleAdminUsers)
		registerAdminPage(http.MethodPost, adminRoot+"/users", "Create a regular user", s.handleAdminUsers)
		rolesPage := adminRoot + "/users/roles"
		for _, route := range []struct{ path, summary string }{
			{rolesPage, "List regular-user roles"},
			{rolesPage + "/{id}", "Edit a regular-user role"},
		} {
			s.addRegisteredRoute(Route{
				Method: http.MethodGet, Kind: string(RouteClassPage), Path: route.path,
				OperationID: routeOperationID(http.MethodGet, route.path), Summary: route.summary,
				Auth: "operator", Handler: s.requireServerAdmin(http.HandlerFunc(s.handleAdminRolesPage)).ServeHTTP,
			})
		}
		registerAdminPage(http.MethodGet, adminRoot+"/moderation/users/{id}", "Moderate a regular user", s.handleAdminModerationUserPage)
		registerAdminPage(http.MethodPost, adminRoot+"/moderation/users/{id}/sessions/revoke", "Revoke user sessions", s.handleAdminModerationUserPage)
		registerAdminPage(http.MethodPost, adminRoot+"/moderation/users/{id}/role", "Update user role", s.handleAdminModerationUserPage)
		registerAdminPage(http.MethodPost, adminRoot+"/moderation/users/{id}/disable", "Disable a regular user", s.handleAdminModerationUserPage)
		registerAdminPage(http.MethodPost, adminRoot+"/moderation/users/{id}/enable", "Enable a regular user", s.handleAdminModerationUserPage)
		registerAdminPage(http.MethodPost, adminRoot+"/moderation/users/{id}/delete", "Delete a regular user", s.handleAdminModerationUserPage)
		registerAdminPage(http.MethodPost, adminRoot+"/moderation/users/{id}/password-reset", "Send a regular user password reset link", s.handleAdminModerationUserPage)
		moderationMFAAction := adminRoot + "/moderation/users/{id}/2fa/disable"
		webHandler := s.requireServerAdmin(http.HandlerFunc(s.handleAdminModerationUserPage))
		s.addRegisteredRoute(Route{
			Method: http.MethodPost, Kind: string(RouteClassPage), Path: moderationMFAAction,
			OperationID: routeOperationID(http.MethodPost, moderationMFAAction), Summary: "Disable a user's two-factor authentication after identity verification",
			Auth: "operator", Handler: http.HandlerFunc(webHandler.ServeHTTP),
		})
	}
	if !s.config.Server.UsersEnabled {
		for _, path := range []string{adminRoot + "/users", adminRoot + "/moderation/users", adminRoot + "/users/invites"} {
			s.router.Handle(http.MethodGet+" "+path, http.NotFoundHandler())
		}
	}
	registerAdminPage(http.MethodGet, adminRoot+"/scheduler", "Scheduler", s.handleAdminScheduler)
	for _, action := range []struct{ suffix, summary string }{
		{"", "Update a scheduled task"}, {"/run", "Run a scheduled task"},
		{"/enable", "Enable a scheduled task"}, {"/disable", "Disable a scheduled task"},
	} {
		registerAdminPage(http.MethodPost, adminRoot+"/scheduler/{id}"+action.suffix, action.summary, s.handleAdminScheduler)
	}
	registerAdminPage(http.MethodGet, adminRoot+"/compliance/report", "Compliance report", s.handleAdminComplianceReportForm)
	registerAdminPage(http.MethodPost, adminRoot+"/compliance/report", "Generate compliance report", s.handleAdminComplianceReportForm)
	registerAdminPage(http.MethodGet, adminRoot+"/compliance/report/{report_id}", "Download a completed compliance report", s.handleAdminComplianceReportDownloadPage)
	complianceBreachesPage := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			s.handleAdminComplianceBreachForm(w, r)
			return
		}
		s.handleAdminComplianceBreachesPage(w, r)
	})
	registerAdminPage(http.MethodGet, adminRoot+"/compliance/breaches", "Compliance breaches", complianceBreachesPage)
	registerAdminPage(http.MethodPost, adminRoot+"/compliance/breaches", "Create a compliance breach", complianceBreachesPage)
	registerAdminPage(http.MethodGet, adminRoot+"/compliance/breaches/{breach_id}", "Compliance breach details", s.handleAdminComplianceBreachPage)
	registerAdminPage(http.MethodPost, adminRoot+"/compliance/breaches/{breach_id}", "Update a compliance breach", s.handleAdminComplianceBreachPage)
	registerAdminPage(http.MethodGet, adminRoot+"/compliance/breaches/{breach_id}/investigate", "Investigate a compliance breach", s.handleAdminComplianceBreachPage)
	registerAdminPage(http.MethodGet, adminRoot+"/compliance/breaches/{breach_id}/report", "Download a breach authority report", s.handleAdminComplianceBreachReportPage)
	registerAdminPage(http.MethodPost, adminRoot+"/compliance/breaches/{breach_id}/{action}", "Update compliance breach status", s.handleAdminComplianceBreachPage)
	registerAdminPage(http.MethodGet, adminRoot+"/compliance/standards", "Compliance standards", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		account := s.requireAdmin(w, r)
		if account != nil {
			s.handleAdminComplianceDashboard(w, r, account)
		}
	}))
	registerAdminPage(http.MethodGet, adminRoot+"/agents", "Agents", s.handleAdminAgentsPage)
	registerAdminPage(http.MethodGet, adminRoot+"/agents/add", "Add agent", s.handleAdminAgentsPage)
	registerAdminPage(http.MethodGet, adminRoot+"/agents/remove", "Remove agent", s.handleAdminAgentsPage)
	registerAdminPage(http.MethodGet, adminRoot+"/agents/{agent_path}", "Agent details", s.handleAdminAgentsPage)
	registerAdminPage(http.MethodGet, adminRoot+"/nodes/settings", "Node settings", s.handleAdminNodeSettingsPage)
	registerAdminPage(http.MethodPost, adminRoot+"/nodes/settings", "Save node settings", s.handleAdminNodeSettingsPage)
	registerAdminPage(http.MethodPost, adminRoot+"/nodes/api-key", "Set cluster API key", s.handleAdminNodeSettingsPage)
	registerAdminPage(http.MethodPost, adminRoot+"/nodes/api-key/remove", "Remove cluster API key", s.handleAdminNodeSettingsPage)
	registerAdminPage(http.MethodGet, adminRoot+"/nodes/add", "Add node", s.handleAdminNodeAddPage)
	registerAdminPage(http.MethodPost, adminRoot+"/nodes/add", "Create node join token", s.handleAdminNodeAddPage)
	registerAdminPage(http.MethodPost, adminRoot+"/nodes/add/join", "Join node to cluster", s.handleAdminNodeJoinPage)
	registerAdminPage(http.MethodGet, adminRoot+"/nodes", "Cluster nodes", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		account := s.requireAdmin(w, r)
		if account == nil {
			return
		}
		s.handleAdminNodesPage(w, r, account)
	}))
	registerAdminPage(http.MethodGet, adminRoot+"/nodes/remove", "Leave cluster", s.handleAdminNodeRemovePage)
	registerAdminPage(http.MethodPost, adminRoot+"/nodes/remove", "Leave cluster", s.handleAdminNodeRemovePage)
	registerAdminPage(http.MethodGet, adminRoot+"/nodes/{node}", "Node details", s.handleAdminNodeDetailPage)
	s.registerAdminProfileRoutes()
	s.registerAdminPersonalNotificationRoutes(api)
	for _, route := range []struct{ method, path, summary string }{
		{http.MethodGet, adminRoot + "/{admin_username}/profile", "Administrator profile"},
		{http.MethodGet, adminRoot + "/{admin_username}/preferences", "Administrator preferences"},
		{http.MethodGet, adminRoot + "/{admin_username}/notifications", "Administrator notifications"},
		{http.MethodGet, adminRoot + "/{admin_username}/notifications/preferences", "Administrator notification preferences"},
		{http.MethodGet, adminRoot + "/{admin_username}/notifications/ws", "Administrator notification WebSocket"},
		{http.MethodGet, adminRoot + "/{admin_username}/profile/security", "Administrator profile security"},
		{http.MethodGet, adminRoot + "/{admin_username}/profile/security/totp/setup", "Authenticator setup"},
		{http.MethodGet, adminRoot + "/{admin_username}/profile/security/passkey/setup", "Passkey setup"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile", "Update administrator profile"},
		{http.MethodPost, adminRoot + "/{admin_username}/preferences", "Update administrator preferences"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/password", "Change administrator password"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/token", "Create or rotate administrator profile token"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/token/existing", "Use an existing administrator token as the profile token"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/security/totp/setup", "Start authenticator setup"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/security/totp/verify", "Verify authenticator setup"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/security/totp/recovery-keys", "Regenerate administrator recovery keys"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/security/passkey/setup", "Start passkey setup"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/security/passkey/register", "Register an administrator passkey"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/security/passkey/{id}/rename", "Rename an administrator passkey"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/security/passkey/{id}/delete", "Delete an administrator passkey"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/security/recovery-keys/ack", "Acknowledge administrator recovery keys"},
		{http.MethodPost, adminRoot + "/{admin_username}/profile/security/sessions/{id}/revoke", "Revoke an administrator session"},
		{http.MethodPost, adminRoot + "/{admin_username}/notifications/preferences", "Update administrator notification preferences"},
		{http.MethodPost, adminRoot + "/{admin_username}/notifications/read-all", "Mark administrator notifications read"},
		{http.MethodPost, adminRoot + "/{admin_username}/notifications/{notification_id}/read", "Mark an administrator notification read"},
		{http.MethodPost, adminRoot + "/{admin_username}/notifications/clear", "Clear administrator notifications"},
	} {
		registerAdminPage(route.method, route.path, route.summary, s.handleAdminAccountSubroutes)
	}
	for _, action := range []struct{ path, summary string }{
		{"/branding", "Update server branding"},
		{"/network", "Update network settings"},
		{"/privacy", "Update privacy settings"},
		{"/network/geoip", "Update GeoIP policy"},
		{"/network/geoip/update", "Refresh GeoIP databases"},
		{"/notifications", "Update notification settings"},
		{"/web", "Update web settings"},
		{"/web/robots", "Update robots settings"},
		{"/web/security", "Update security.txt settings"},
		{"/security/thanks", "Update security researcher acknowledgments"},
		{"/tracking", "Update tracking settings"},
		{"/backup", "Create a backup"},
		{"/compliance/standards", "Update compliance standards"},
	} {
		registerAdminPage(http.MethodPost, adminRoot+action.path, action.summary, s.handleAdminSection)
	}
	for _, section := range adminSectionDefinitions {
		if section.Path == "/security/firewall" {
			registerAdminPage(http.MethodGet, adminRoot+section.Path, section.Title, s.handleAdminSection)
			continue
		}
		if section.Path == "/security" || section.Path == "/security/auth" || section.Path == "/security/reports" || section.Path == "/security/tokens" || section.Path == "/security/ratelimit" || section.Path == "/email" || section.Path == "/ssl" || section.Path == "/users/invites" || section.Path == "/nodes" || section.Path == "/admins" {
			continue
		}
		if section.Path == "/moderation/users" && !s.config.Server.UsersEnabled {
			continue
		}
		if section.Path == "/logs/settings" {
			continue
		}
		sectionPath := adminRoot + section.Path
		registerAdminPage(http.MethodGet, sectionPath, section.Title, s.handleAdminSection)
	}
	registerAdminPage(http.MethodGet, adminRoot+"/compliance/data-requests", "Data requests", s.handleAdminDataRequestsPage)
	registerAdminPage(http.MethodGet, adminRoot+"/logs/settings", "Log Settings", func(w http.ResponseWriter, r *http.Request) {
		account := s.requireAdmin(w, r)
		if account != nil {
			s.handleAdminLogsSettingsPage(w, r, account)
		}
	})
	registerAdminPage(http.MethodGet, adminRoot+"/security/auth", "Authentication settings", s.handleAdminAuthenticationSettingsPage)
	registerAdminPage(http.MethodPost, adminRoot+"/security/auth", "Update authentication settings", s.handleAdminAuthenticationSettingsPage)
	registerAdminPage(http.MethodPost, adminRoot+"/tracking/test", "Test tracking endpoint", s.handleAdminTrackingTest)
	registerAdminPage(http.MethodPost, adminRoot+"/security/allowlist", "Update the IP allowlist", s.handleAdminSection)
	registerAdminPage(http.MethodPost, adminRoot+"/security/allowlist/{id}/delete", "Remove an allowlisted IP", func(w http.ResponseWriter, r *http.Request) {
		r.URL.Path = adminRoot + "/security/allowlist"
		s.handleAdminSection(w, r)
	})
	adminLogTypePage := func(w http.ResponseWriter, r *http.Request) {
		account := s.requireAdmin(w, r)
		if account == nil {
			return
		}
		query := r.URL.Query()
		query.Set("type", r.PathValue("type"))
		r.URL.RawQuery = query.Encode()
		s.handleAdminLogs(w, r, account)
	}
	registerAdminPage(http.MethodGet, adminRoot+"/logs/{type}", "View a server log", adminLogTypePage)
	registerAdminPage(http.MethodPost, adminRoot+"/logs/{type}/clear", "Clear a server log", adminLogTypePage)
	registerAdminPage(http.MethodPost, adminRoot+"/network/tor", "Save Tor settings", s.handleAdminSection)
	registerAdminPage(http.MethodPost, adminRoot+"/network/i2p", "Save I2P settings", s.handleAdminSection)
	registerAdminPage(http.MethodPost, adminRoot+"/security/allowlist/check", "Check an IP against the allowlist", s.handleAdminSection)
	for _, action := range []struct{ suffix, summary string }{
		{"validate", "Validate Tor settings"}, {"restart", "Restart Tor"},
		{"regenerate", "Regenerate the Tor address"}, {"import", "Import Tor keys"},
		{"vanity", "Start Tor vanity generation"}, {"vanity/apply", "Apply a Tor vanity address"},
		{"vanity/cancel", "Cancel Tor vanity generation"},
	} {
		registerAdminPage(http.MethodPost, adminRoot+"/network/tor/"+action.suffix, action.summary, func(w http.ResponseWriter, r *http.Request) {
			r.URL.Path = adminRoot + "/network/tor"
			s.handleAdminSection(w, r)
		})
	}
	for _, action := range []struct{ suffix, summary string }{
		{"validate", "Validate I2P settings"}, {"restart", "Restart I2P"}, {"regenerate", "Regenerate the I2P address"},
	} {
		registerAdminPage(http.MethodPost, adminRoot+"/network/i2p/"+action.suffix, action.summary, func(w http.ResponseWriter, r *http.Request) {
			r.URL.Path = adminRoot + "/network/i2p"
			s.handleAdminSection(w, r)
		})
	}
	for _, action := range []struct{ suffix, summary string }{
		{"test", "Verify a backup"}, {"restore", "Restore a backup"},
	} {
		registerAdminPage(http.MethodPost, adminRoot+"/backup/"+action.suffix, action.summary, func(w http.ResponseWriter, r *http.Request) {
			r.URL.Path = adminRoot + "/backup"
			s.handleAdminSection(w, r)
		})
	}
	registerAdminPage(http.MethodPost, adminRoot+"/backup/{id}/delete", "Delete a backup", s.handleAdminBackupDeletePage)
	registerAdminPage(http.MethodGet, adminRoot+"/security/locked-accounts", "Locked accounts", s.handleAdminLockedAccountsPage)
	registerAdminPage(http.MethodPost, adminRoot+"/security/locked-accounts/{kind}/{id}/unlock", "Unlock a locked account", s.handleAdminLockedAccountsPage)
	adminFirewallPage := func(w http.ResponseWriter, r *http.Request) {
		account := s.requireAdmin(w, r)
		if account != nil {
			s.handleAdminFirewall(w, r, account)
		}
	}
	for _, route := range []struct {
		method, path, summary string
	}{
		{http.MethodGet, adminRoot + "/security/blocked-ips", "Blocked IPs"},
		{http.MethodGet, adminRoot + "/security/blocked-ips/export", "Export blocked IPs"},
		{http.MethodPost, adminRoot + "/security/blocked-ips", "Add a blocked IP"},
		{http.MethodPost, adminRoot + "/security/blocked-ips/bulk", "Unblock selected IPs"},
		{http.MethodPost, adminRoot + "/security/blocked-ips/expired/delete", "Purge expired IP blocks"},
		{http.MethodPost, adminRoot + "/security/blocked-ips/{ip}/delete", "Unblock an IP"},
		{http.MethodPost, adminRoot + "/security/blocked-ips/{ip}/extend", "Extend an IP block"},
		{http.MethodPost, adminRoot + "/security/blocked-ips/{ip}/permanent", "Make an IP block permanent"},
	} {
		registerAdminPage(route.method, route.path, route.summary, adminFirewallPage)
	}
	s.registerAdminUpdatePageRoutes(adminRoot)
	s.registerIdentityProviderRoutes(api, adminRoot)
	s.registerAdminBlocklistRoutes(api)
	s.registerAdminFirewallRoutes(api)
	s.registerAdminUpdateRoutes(api)
	s.registerAdminOverlayRoutes(api)
	s.registerAdminTokenRoutes()
	s.registerAdminBackupRoutes(api)
	s.registerClusterNodeRoutes(api)
	setupAPI := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/setup"
	s.registerAdminPagesAPI(api)
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, setupAPI, "Read setup wizard progress", s.requireSetupBearer(s.handleSetupStatusAPI)},
		{http.MethodPost, setupAPI + "/verify", "Verify the setup token", s.requireSetupBearer(s.handleSetupVerifyAPI)},
		{http.MethodPost, setupAPI + "/account", "Create the initial administrator account", s.requireSetupBearer(s.handleSetupAccountAPI)},
		{http.MethodPost, setupAPI + "/recovery", "Recover the primary administrator account", s.handleSetupRecovery},
		{http.MethodPost, setupAPI + "/token", "Create the initial administrator token", s.requireSetupBearer(s.handleSetupTokenAPI)},
		{http.MethodPost, setupAPI + "/config", "Save initial server configuration", s.requireSetupBearer(s.handleSetupConfigAPI)},
		{http.MethodPost, setupAPI + "/security", "Save initial security settings", s.requireSetupBearer(s.handleSetupSecurityAPI)},
		{http.MethodPost, setupAPI + "/totp/setup", "Start setup two-factor enrollment", s.handleSetupTOTPSetup},
		{http.MethodPost, setupAPI + "/totp/verify", "Verify setup two-factor enrollment", s.handleSetupTOTPVerify},
		{http.MethodPost, setupAPI + "/totp/recovery-keys/ack", "Acknowledge setup recovery keys", s.handleSetupTOTPRecoveryAck},
		{http.MethodPost, setupAPI + "/services", "Configure initial server services", s.requireSetupBearer(s.handleSetupServicesAPI)},
		{http.MethodPost, setupAPI + "/complete", "Complete the setup wizard", s.requireSetupBearer(s.handleSetupCompleteAPI)},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "setup", Handler: route.handler,
		})
	}
	for _, route := range []struct {
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{"passkey/challenge", "Issue a passkey authentication challenge", s.handleAdminPasskeyLoginChallengeAPI},
		{"passkey/verify", "Verify a passkey authentication response", s.handleAdminPasskeyLoginVerifyAPI},
	} {
		pagePath := "/server/auth/" + route.path
		s.addRegisteredRoute(Route{
			Method: http.MethodPost, Kind: string(RouteClassPage), Path: pagePath,
			OperationID: routeOperationID(http.MethodPost, pagePath), Summary: route.summary,
			Auth: "none", Handler: route.handler,
		})
		apiPath := api + "/server/auth/" + route.path
		s.addRegisteredRoute(Route{
			Method: http.MethodPost, Kind: string(RouteClassAPI), Path: apiPath,
			OperationID: routeOperationID(http.MethodPost, apiPath), Summary: route.summary,
			Auth: "none", Listed: true, Handler: route.handler,
		})
	}
	for _, route := range []struct {
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{"2fa", "Complete two-factor authentication", s.handleAdminTOTPVerifyAPI},
		{"recovery/use", "Use a two-factor recovery key", s.handleAdminTOTPRecoveryAPI},
	} {
		path := api + "/server/auth/" + route.path
		s.addRegisteredRoute(Route{
			Method: http.MethodPost, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(http.MethodPost, path), Summary: route.summary,
			Auth: "none", Listed: true, Handler: route.handler,
		})
	}
	schedulerAPI := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/scheduler"
	schedulerHandler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminSchedulerAPI))
	for _, route := range []struct {
		method  string
		path    string
		summary string
	}{
		{http.MethodGet, schedulerAPI, "List scheduled tasks"},
		{http.MethodGet, schedulerAPI + "/{id}", "Get scheduled task details"},
		{http.MethodPatch, schedulerAPI + "/{id}", "Update a scheduled task"},
		{http.MethodPost, schedulerAPI + "/{id}/run", "Run a scheduled task now"},
		{http.MethodPost, schedulerAPI + "/{id}/enable", "Enable a scheduled task"},
		{http.MethodPost, schedulerAPI + "/{id}/disable", "Disable a scheduled task"},
		{http.MethodGet, schedulerAPI + "/{id}/history", "Get paginated scheduled task execution history"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Listed: false, Handler: schedulerHandler.ServeHTTP,
		})
	}
	adminEmailAPI := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/email"
	adminSSLAPI := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/ssl"
	adminMetricsAPI := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/metrics"
	adminMetricsHandler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminMetricsSettingsAPI))
	registerAdminAPI(http.MethodGet, adminMetricsAPI, "Read metrics settings", adminMetricsHandler)
	registerAdminAPI(http.MethodPatch, adminMetricsAPI, "Update metrics settings", adminMetricsHandler)
	adminSSLHandler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminSSLAPI))
	registerAdminAPI(http.MethodGet, adminSSLAPI, "Read SSL settings", adminSSLHandler)
	registerAdminAPI(http.MethodPatch, adminSSLAPI, "Update SSL settings", adminSSLHandler)
	registerAdminAPI(http.MethodPost, adminSSLAPI+"/renew", "Force renewal of an app-managed certificate", adminSSLHandler)
	adminSSLDNSHandler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminSSLDNSCredentialsAPI))
	registerAdminAPI(http.MethodGet, adminSSLAPI+"/dns-credentials", "Read DNS-01 credential status", adminSSLDNSHandler)
	registerAdminAPI(http.MethodPatch, adminSSLAPI+"/dns-credentials", "Update DNS-01 credentials", adminSSLDNSHandler)
	adminPrivacyAPI := "/api/" + s.config.Server.APIVersion + "/server/" + s.config.Server.AdminPath + "/privacy"
	adminPrivacyHandler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminPrivacyAPI))
	registerAdminAPI(http.MethodGet, adminPrivacyAPI, "Read privacy settings", adminPrivacyHandler)
	registerAdminAPI(http.MethodPatch, adminPrivacyAPI, "Update privacy settings", adminPrivacyHandler)
	adminEmailHandler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminEmailAPI))
	registerAdminAPI(http.MethodGet, adminEmailAPI, "Read email settings", adminEmailHandler)
	registerAdminAPI(http.MethodPatch, adminEmailAPI, "Update email settings", adminEmailHandler)
	registerAdminAPI(http.MethodPost, adminEmailAPI+"/test", "Send a test email", adminEmailHandler)
	registerAdminAPI(http.MethodGet, adminEmailAPI+"/templates", "List email templates", adminEmailHandler)
	registerAdminAPI(http.MethodGet, adminEmailAPI+"/templates/{name}", "Read an email template", adminEmailHandler)
	registerAdminAPI(http.MethodPut, adminEmailAPI+"/templates/{name}", "Update an email template", adminEmailHandler)
	registerAdminAPI(http.MethodPost, adminEmailAPI+"/templates/{name}/reset", "Reset an email template", adminEmailHandler)
	registerAdminAPI(http.MethodPost, adminEmailAPI+"/templates/{name}/preview", "Preview an email template", adminEmailHandler)
	registerAdminAPI(http.MethodPost, adminEmailAPI+"/templates/{name}/test", "Send a rendered email template test", adminEmailHandler)
	registerAdminPage(http.MethodGet, adminRoot+"/email", "Email settings", s.handleAdminEmailPage)
	registerAdminPage(http.MethodPost, adminRoot+"/email", "Save email settings", s.handleAdminEmailPage)
	registerAdminPage(http.MethodPost, adminRoot+"/email/test", "Send a test email", s.handleAdminEmailPage)
	registerAdminPage(http.MethodGet, adminRoot+"/ssl", "SSL settings", s.handleAdminSSLPage)
	registerAdminPage(http.MethodPost, adminRoot+"/ssl", "Save SSL settings", s.handleAdminSSLPage)
	registerAdminPage(http.MethodPost, adminRoot+"/ssl/dns-credentials", "Save DNS credentials", s.handleAdminSSLPage)
	registerAdminPage(http.MethodPost, adminRoot+"/ssl/renew", "Renew the TLS certificate", s.handleAdminSSLPage)
	registerAdminPage(http.MethodGet, adminRoot+"/email/templates", "Email templates", s.handleAdminEmailTemplatesPage)
	registerAdminPage(http.MethodGet, adminRoot+"/email/templates/{name}", "Edit an email template", s.handleAdminEmailTemplatesPage)
	registerAdminPage(http.MethodPost, adminRoot+"/email/templates/{name}", "Save an email template", s.handleAdminEmailTemplatesPage)
	registerAdminPage(http.MethodPost, adminRoot+"/email/templates/{name}/reset", "Reset an email template", s.handleAdminEmailTemplatesPage)
	registerAdminPage(http.MethodPost, adminRoot+"/email/templates/{name}/preview", "Preview an email template", s.handleAdminEmailTemplatesPage)
	registerAdminPage(http.MethodPost, adminRoot+"/email/templates/{name}/test", "Send an email template test", s.handleAdminEmailTemplateTestPage)
	if s.config.Server.UsersEnabled {
		registerAdminPage(http.MethodGet, adminRoot+"/users/invites", "Regular user invitations", s.handleAdminInvitesPage)
		registerAdminPage(http.MethodPost, adminRoot+"/users/invites", "Create a regular user invitation", s.handleAdminInvitesPage)
		registerAdminPage(http.MethodPost, adminRoot+"/users/invites/{id}/revoke", "Revoke a regular user invitation", s.handleAdminUserInviteRevokePage)
	}
	registerAdminPage(http.MethodPost, adminRoot+"/admins/invite", "Create an administrator invitation", s.handleAdminInvitesPage)
	registerAdminPage(http.MethodPost, adminRoot+"/admins/manage", "Manage a server administrator", s.handleAdminManagePage)
	registerAdminPage(http.MethodGet, adminRoot+"/admins", "Administrator invitations", s.handleAdminInvitesPage)
	registerAdminPage(http.MethodPost, adminRoot+"/admins/invites/{id}/revoke", "Revoke an administrator invitation", s.handleAdminServerInviteRevokePage)

	// Public server information APIs use the same registry metadata as discovery.
	for _, route := range []struct {
		path     string
		summary  string
		handler  http.HandlerFunc
		response any
	}{
		{api + "/server/about", "Get public About content", s.handleServerAboutAPI, publicTextDocument{}},
		{api + "/server/privacy", "Get the public privacy policy", s.handleServerPrivacyAPI, map[string]any{}},
		{api + "/server/terms", "Get the public terms of service", s.handleServerTermsAPI, publicTextDocument{}},
		{api + "/server/dpo", "Get the public data protection contact", s.handleServerDPOAPI, publicDPOContact{}},
	} {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(http.MethodGet, route.path), Summary: route.summary,
			Auth: "none", Listed: true, Response: route.response, Handler: route.handler,
		})
	}
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		request := any(nil)
		if method == http.MethodPost {
			request = publicContactSubmission{}
		}
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: api + "/server/contact",
			OperationID: routeOperationID(method, api+"/server/contact"),
			Summary:     "Read or submit the public contact form", Auth: "none", Listed: true,
			MountedWhen: "page.contact.enabled", Request: request, Response: map[string]any{},
			Handler: s.handleServerContactAPI,
		})
	}
	// Help/documentation
	registerServerPageRoutes(s)
	for _, route := range []struct {
		method      string
		path        string
		summary     string
		mountedWhen string
		handler     http.HandlerFunc
	}{
		{http.MethodGet, "/server/tracking.js", "Load consent-gated tracking code", "", s.handleTrackingScript},
		{http.MethodPost, "/server/consent", "Save browser cookie-consent choices", "", s.handleCookieConsent},
		{http.MethodPost, "/server/ccpa", "Save the browser privacy opt-out choice", "privacy.data.sold", s.handleCCPAOptOut},
		{http.MethodGet, "/server/auth/csrf", "Refresh the browser CSRF token", "", s.handleCSRFRefresh},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassPage), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "none", MountedWhen: route.mountedWhen, Handler: route.handler,
		})
	}
	if s.config.Server.UsersEnabled {
		for _, route := range []struct {
			method  string
			path    string
			summary string
			handler http.Handler
		}{
			{http.MethodGet, "/server/auth/activate/{token}", "Render the direct user activation form", http.HandlerFunc(s.handleAuthActivationPage)},
			{http.MethodPost, "/server/auth/activate/{token}", "Activate a user account", http.HandlerFunc(s.handleAuthActivationPage)},
			{http.MethodGet, "/server/auth/verify/{token}", "Render the email verification confirmation", http.HandlerFunc(s.handleAuthVerifyPage)},
			{http.MethodPost, "/server/auth/verify/{token}", "Verify the user email address", http.HandlerFunc(s.handleAuthVerifyPage)},
			{http.MethodGet, "/server/auth/invite/user/{token}", "Render a user invite acceptance form", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleInvitePage(w, r, invites.User) })},
			{http.MethodPost, "/server/auth/invite/user/{token}", "Accept a user invite", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleInvitePage(w, r, invites.User) })},
		} {
			registerUserPage(route.method, route.path, route.summary, "none", route.handler)
		}
	}
	serverInvitePage := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleInvitePage(w, r, invites.Server) })
	registerUserPage(http.MethodGet, "/server/auth/invite/server/{token}", "Render a server invite acceptance form", "none", serverInvitePage)
	registerUserPage(http.MethodPost, "/server/auth/invite/server/{token}", "Accept a server invite", "none", serverInvitePage)
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: "/server/auth/register",
		OperationID: routeOperationID(http.MethodGet, "/server/auth/register"), Summary: "Render the user registration page",
		Auth: "none", MountedWhen: "auth.register.open", Handler: s.handleRegisterPage,
	})
	s.addRegisteredRoute(Route{
		Method: http.MethodPost, Kind: string(RouteClassPage), Path: "/server/auth/register",
		OperationID: routeOperationID(http.MethodPost, "/server/auth/register"), Summary: "Register a user account",
		Auth: "none", MountedWhen: "auth.register.open", Handler: s.handleRegisterPage,
	})
	if s.config.Server.UsersEnabled {
		for _, route := range []struct {
			method  string
			path    string
			summary string
			handler http.Handler
		}{
			{http.MethodGet, "/users", "Read the signed-in user's profile", http.HandlerFunc(s.handleUserProfile)},
			{http.MethodGet, "/users/tokens", "List signed-in user API tokens", http.HandlerFunc(s.handleUserTokens)},
			{http.MethodPost, "/users/tokens", "Create a user API token", http.HandlerFunc(s.handleUserTokens)},
			{http.MethodPost, "/users/tokens/{token_id}/delete", "Revoke a user API token", http.HandlerFunc(s.handleUserTokenDeleteForm)},
			{http.MethodPost, "/users/tokens/{token_id}/rotate", "Rotate a user API token", http.HandlerFunc(s.handleUserTokenRotationForm)},
			{http.MethodGet, "/users/infrastructure", "List user infrastructure connections", http.HandlerFunc(s.handleUserInfrastructurePage)},
			{http.MethodPost, "/users/infrastructure", "Manage a user infrastructure connection", http.HandlerFunc(s.handleUserInfrastructurePage)},
			{http.MethodGet, "/users/budgets", "Read user spending budgets", http.HandlerFunc(s.handleUserBudgetsPage)},
			{http.MethodPost, "/users/budgets", "Update user spending budgets", http.HandlerFunc(s.handleUserBudgetsPage)},
			{http.MethodGet, "/projects", "List user projects", http.HandlerFunc(s.handleUserProjects)},
			{http.MethodPost, "/projects", "Create a user project", http.HandlerFunc(s.handleUserProjects)},
			{http.MethodGet, "/projects/{project_id}", "Read an owned project", http.HandlerFunc(s.handleUserProjectPage)},
			{http.MethodPost, "/projects/{project_id}", "Update an owned project", http.HandlerFunc(s.handleUserProjectPage)},
			{http.MethodGet, "/builds/{build_id}", "Read an owned build", http.HandlerFunc(s.handleUserBuildPage)},
			{http.MethodPost, "/builds/{build_id}", "Cancel an owned build", http.HandlerFunc(s.handleUserBuildPage)},
			{http.MethodGet, "/users/{username}", "Read a public user profile", http.HandlerFunc(s.handlePublicUserProfile)},
			{http.MethodGet, "/users/avatar", "Read the signed-in user's avatar", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserAvatar))},
			{http.MethodPost, "/users/avatar", "Update the signed-in user's avatar", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserAvatar))},
			{http.MethodGet, "/users/security", "Read user account security settings", http.HandlerFunc(s.handleUserSecurityPage)},
			{http.MethodPost, "/users/security", "Update the user account password", http.HandlerFunc(s.handleUserSecurityPage)},
			{http.MethodGet, "/users/security/password", "Open the user password-change form", http.HandlerFunc(s.handleUserSecurityPage)},
			{http.MethodGet, "/users/security/2fa", "Open user two-factor settings", http.HandlerFunc(s.handleUserSecurityPage)},
			{http.MethodPost, "/users/security/2fa/start", "Start user TOTP enrollment", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleUserTOTPSetupPage(w, r, "start") })},
			{http.MethodPost, "/users/security/2fa/verify", "Verify user TOTP enrollment", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleUserTOTPSetupPage(w, r, "verify") })},
			{http.MethodPost, "/users/security/2fa/disable", "Disable user TOTP", http.HandlerFunc(s.handleUserTOTPDisablePage)},
			{http.MethodGet, "/users/security/recovery", "Read user recovery-key status", http.HandlerFunc(s.handleUserRecoveryPage)},
			{http.MethodPost, "/users/security/recovery/regenerate", "Regenerate user recovery keys", http.HandlerFunc(s.handleUserRecoveryPage)},
			{http.MethodPost, "/users/security/recovery-keys/ack", "Acknowledge saved user recovery keys", http.HandlerFunc(s.handleUserRecoveryKeysAckPage)},
			{http.MethodGet, "/users/security/sessions", "List user sessions", http.HandlerFunc(s.handleUserSecuritySessionsPage)},
			{http.MethodPost, "/users/security/sessions/{session_id}/revoke", "Revoke an eligible user session", http.HandlerFunc(s.handleUserSecuritySessionsPage)},
			{http.MethodGet, "/users/security/passkeys", "List user passkeys", http.HandlerFunc(s.handleUserPasskeysPage)},
			{http.MethodPost, "/users/security/passkeys", "Manage user passkeys", http.HandlerFunc(s.handleUserPasskeysPage)},
			{http.MethodPost, "/users/security/passkeys/registration/start", "Start user passkey registration", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleUserPasskeyRegistrationWeb(w, r, "start") })},
			{http.MethodPost, "/users/security/passkeys/registration/complete", "Complete user passkey registration", http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleUserPasskeyRegistrationWeb(w, r, "complete") })},
			{http.MethodGet, "/users/settings", "Read user account settings", http.HandlerFunc(s.handleUserSettings)},
			{http.MethodPost, "/users/settings", "Update user account settings", http.HandlerFunc(s.handleUserSettings)},
			{http.MethodGet, "/users/settings/privacy", "Read user privacy settings", http.HandlerFunc(s.handleUserPrivacySettings)},
			{http.MethodPost, "/users/settings/privacy", "Update user privacy settings", http.HandlerFunc(s.handleUserPrivacySettings)},
			{http.MethodGet, "/users/settings/appearance", "Read user appearance settings", http.HandlerFunc(s.handleUserAppearanceSettings)},
			{http.MethodPost, "/users/settings/appearance", "Update user appearance settings", http.HandlerFunc(s.handleUserAppearanceSettings)},
			{http.MethodGet, "/users/settings/email", "Read user email settings", http.HandlerFunc(s.handleUserEmailSettingsPage)},
			{http.MethodPost, "/users/settings/email/account", "Change the user account email", http.HandlerFunc(s.handleUserEmailSettingsAction)},
			{http.MethodPost, "/users/settings/email/notification", "Update the user notification email", http.HandlerFunc(s.handleUserEmailSettingsAction)},
			{http.MethodPost, "/users/settings/email/notification/remove", "Remove the user notification email", http.HandlerFunc(s.handleUserEmailSettingsAction)},
			{http.MethodPost, "/users/settings/email/use-account", "Use the account email for notifications", http.HandlerFunc(s.handleUserEmailSettingsAction)},
			{http.MethodGet, "/users/consents", "Read user consent records", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserConsents))},
			{http.MethodPost, "/users/consents", "Update user consent preferences", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserConsents))},
			{http.MethodPost, "/users/consents/import", "Import user consent records", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserConsentsImport))},
			{http.MethodGet, "/users/notifications", "Read user notifications", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserNotifications))},
			{http.MethodGet, "/users/notifications/ws", "Open the user notification WebSocket", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserNotificationsWebSocket))},
			{http.MethodPost, "/users/notifications/read-all", "Mark user notifications read", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserNotifications))},
			{http.MethodPost, "/users/notifications/clear", "Clear user notifications", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserNotifications))},
			{http.MethodPost, "/users/notifications/{notification_id}/read", "Mark one user notification read", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserNotifications))},
			{http.MethodGet, "/users/settings/notifications", "Read user notification delivery preferences", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserNotificationSettings))},
			{http.MethodPost, "/users/settings/notifications", "Update user notification delivery preferences", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserNotificationSettings))},
			{http.MethodGet, "/users/data/export", "Read personal data export status", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserDataExportPage))},
			{http.MethodPost, "/users/data/export", "Request a personal data export", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserDataExportPage))},
			{http.MethodGet, "/users/data/export/{id}", "Download a ready personal data export", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserDataExportDownload))},
			{http.MethodGet, "/users/data/delete", "Read account deletion controls and status", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserDataDelete))},
			{http.MethodPost, "/users/data/delete", "Request account deletion", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserDataDelete))},
			{http.MethodGet, "/users/data/requests/{request_id}", "Read an owned data request", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserDataRequestState))},
			{http.MethodGet, "/users/data/requests/{request_id}/status", "Render the deletion status capability form", http.HandlerFunc(s.handleUserDataRequestStatusCapability)},
			{http.MethodPost, "/users/data/requests/{request_id}/status", "Read deletion status using its capability", http.HandlerFunc(s.handleUserDataRequestStatusCapability)},
			{http.MethodPost, "/users/data/delete/{request_id}/cancel", "Cancel a pending account deletion", s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserDataDeleteCancel))},
			{http.MethodGet, "/users/agents", "List owned user agents", http.HandlerFunc(s.handleUserAgentsPage)},
			{http.MethodPost, "/users/agents", "Manage owned user agents", http.HandlerFunc(s.handleUserAgentsPage)},
		} {
			auth := "owner"
			if route.path == "/users/{username}" || strings.HasSuffix(route.path, "/status") {
				auth = "none"
			}
			registerUserPage(route.method, route.path, route.summary, auth, route.handler)
		}
	}

	// Well-known URIs (RFC 8615). security.txt is required on every project;
	// every other entry 404s rather than redirecting.
	for _, route := range []struct {
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{"/robots.txt", "Read crawler access rules", s.handleRobotsTXT},
		{"/sitemap.xml", "Read the public page sitemap", s.handleSitemapXML},
		{"/sitemap-{n}.xml", "Read a split public page sitemap", s.handleSitemapPart},
		{"/feed.xml", "Read the Atom news feed", s.handleAtomFeed},
		{"/rss.xml", "Read the RSS news feed", s.handleRSSFeed},
		{"/.well-known/security.txt", "Read vulnerability disclosure contacts", s.handleSecurityTxt},
		{"/.well-known/pgp-key.asc", "Read the security report public key", s.handlePGPPublicKey},
		{"/.well-known/", "Resolve implemented well-known resources", s.handleWellKnown},
	} {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassPage), Path: route.path,
			OperationID: routeOperationID(http.MethodGet, route.path), Summary: route.summary,
			Auth: "none", Handler: route.handler,
		})
	}
	if s.config.Server.UsersEnabled {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassPage), Path: "/.well-known/change-password",
			OperationID: "getWellKnownChangePassword", Summary: "Open the current password change flow",
			Auth: "none", Handler: s.handleWellKnownChangePassword,
		})
	}
	for _, path := range []string{"/.well-known/llms.txt", "/llms.txt"} {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassPage), Path: path,
			OperationID: routeOperationID(http.MethodGet, path), Summary: "Read the AI integration guide",
			Auth: "none", Handler: s.handleLLMsTxt,
		})
	}
	if challenges := s.config.Server.TLSLetsEncrypt.Challenges; challenges != nil {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassPage), Path: "/.well-known/acme-challenge/",
			OperationID: "getACMEChallenge", Summary: "Serve an ACME HTTP-01 challenge",
			Auth: "none", Handler: challenges.HTTPHandler().ServeHTTP,
		})
	}

	// Public security overview and coordinated-disclosure policy.
	for _, route := range []struct {
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{api + "/server/security", "Read public security reporting contacts", s.handleSecurityOverviewAPI},
		{api + "/server/security/policy", "Read the coordinated disclosure policy", s.handleSecurityPolicyAPI},
		{api + "/server/security/thanks", "Read public researcher acknowledgments", s.handleSecurityThanksAPI},
	} {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(http.MethodGet, route.path), Summary: route.summary,
			Auth: "none", Listed: true, Handler: route.handler,
		})
	}

	// Static files (embedded). staticRoot is the embedded tree re-rooted at its
	// "static" directory — without that, stripping the /static/ request prefix
	// leaves a path that does not exist in the FS and every stylesheet, script
	// and image 404s.
	for _, route := range []struct {
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{"/static/", "Serve embedded static assets", s.staticHandler().ServeHTTP},
		{"/static/css/runtime.css", "Serve generated runtime CSS", s.handleRuntimeCSS},
		{"/static/css/swagger-theme.css", "Serve generated Swagger UI theme CSS", s.handleSwaggerThemeCSS},
		{"/static/css/graphql-theme.css", "Serve generated GraphiQL theme CSS", s.handleGraphQLThemeCSS},
		{"/assets/{filename}", "Serve a configured branding asset", s.handleConfigAsset},
		{"/branding-cache/{filename}", "Serve a cached branding asset", s.handleBrandingCache},
		{"/locales/", "Serve a locale catalog", s.handleLocale},
		{"/favicon.ico", "Serve the application favicon", s.handleFavicon},
		{"/manifest.json", "Serve application installation metadata", s.handleManifest},
		{"/sw.js", "Serve the application service worker", s.handleServiceWorker},
	} {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassPage), Path: route.path,
			OperationID: routeOperationID(http.MethodGet, route.path), Summary: route.summary,
			Auth: "none", Handler: route.handler,
		})
	}

	// Swagger UI (HTML) at the canonical documentation route. The exact path is
	// rewritten internally to index.html so the UI renders without a redirect.
	swaggerUIHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		prefix := baseURLFromRequest(r, s.resolvedURLSettings().BaseURL)
		specURL := templatePath(prefix, api+"/server/swagger")
		baseHandler := httpSwagger.Handler(httpSwagger.URL(specURL))
		s.serveThemedDocumentationPage(w, r, baseHandler, "/static/css/swagger-theme.css", swagger.ThemeCSS())
	})
	swaggerDocumentHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rewritten := r.Clone(r.Context())
		rewritten.URL.Path = "/server/docs/swagger/index.html"
		rewritten.RequestURI = rewritten.URL.RequestURI()
		swaggerUIHandler.ServeHTTP(w, rewritten)
	})
	swaggerPageHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveDocumentationPageShell(w, r, swaggerDocumentHandler, "/static/css/swagger-theme.css", swagger.ThemeCSS(), i18n.T(requestPageLanguage(r), "help_content.openapi"), "/server/docs/swagger/")
	})
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: "/server/docs/swagger",
		OperationID: "getServerDocsSwagger", Summary: "Open the interactive REST API documentation",
		Auth: "none", Handler: swaggerPageHandler.ServeHTTP,
	})
	// Swagger UI static assets
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: "/server/docs/swagger/",
		OperationID: "getServerDocsSwaggerAssets", Summary: "Load interactive REST API documentation assets",
		Auth: "none", Handler: swaggerUIHandler.ServeHTTP,
	})
	// OpenAPI JSON spec with the documented unversioned alias
	for _, path := range []string{api + "/server/swagger", "/api/swagger"} {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(http.MethodGet, path), Summary: "Read the OpenAPI API description",
			Auth: "none", Listed: true, Handler: s.serveOpenAPIJSON,
		})
	}

	// GraphQL: GraphiQL UI on the web route, POST endpoint on the API route
	// with the documented unversioned alias
	graphqlHandler := s.graphqlAuthHandler(s.graphqlHandler)
	for _, path := range []string{api + "/server/graphql", "/api/graphql"} {
		for _, method := range []string{http.MethodGet, http.MethodPost} {
			s.addRegisteredRoute(Route{
				Method: method, Kind: string(RouteClassAPI), Path: path,
				OperationID: routeOperationID(method, path), Summary: "Execute a GraphQL query or mutation",
				Auth: "none", Listed: true, Handler: graphqlHandler.ServeHTTP,
			})
		}
	}
	graphqlUI := playground.Handler("TachyonCI GraphQL", api+"/server/graphql")
	themedGraphQLUI := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.serveDocumentationPageShell(w, r, graphqlUI, "/static/css/graphql-theme.css", graphql.ThemeCSS(), i18n.T(requestPageLanguage(r), "help_content.graphql"), "/server/docs/graphql/")
	})
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: "/server/docs/graphql",
		OperationID: "getServerDocsGraphql", Summary: "Open the interactive GraphQL documentation",
		Auth: "none", Handler: themedGraphQLUI.ServeHTTP,
	})

	// Health check and metrics endpoints (public).
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, api + "/server/preferences", "Read guest preferences", s.handlePreferenceAPI},
		{http.MethodPost, api + "/server/preferences", "Update guest preferences", s.handlePreferenceAPI},
		{http.MethodGet, api + "/server/preferences/sync", "Export guest preferences for synchronization", s.handlePreferenceAPI},
		{http.MethodGet, api + "/server/preferences/sync/import", "Import synchronized guest preferences", s.handlePreferenceAPI},
		{http.MethodGet, api + "/server/help", "Read the help content and registered help pages", s.handleServerHelpAPI},
		{http.MethodGet, api + "/server/help/mcp", "Read MCP connection guidance", s.handleServerMCPHelpAPI},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "none", Listed: true, Handler: route.handler,
		})
	}
	for _, route := range []struct {
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{"/readyz", "Check whether the server is ready to serve traffic", s.metricsHandler.ServeReadiness},
		{"/livez", "Check whether the server process is alive", s.metricsHandler.ServeLiveness},
	} {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassPage), Path: route.path,
			OperationID: routeOperationID(http.MethodGet, route.path), Summary: route.summary,
			Auth: "none", Handler: route.handler,
		})
	}
	// Operational metrics use independent per-service bearer tokens.
	metricsHandler := http.HandlerFunc(s.handleInternalMetrics)
	metricPaths := []string{
		"/server/metrics", "/server/metrics/{service}",
		api + "/server/metrics", api + "/server/metrics/{service}",
		"/api/metrics", "/api/metrics/{service}",
		"/metrics", "/metrics/{service}",
	}
	for _, service := range []string{"prometheus", "grafana", "loki"} {
		metricPaths = append(metricPaths, "/server/metrics/"+service, "/metrics/"+service)
	}
	for _, path := range metricPaths {
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassInternal), Path: path,
			OperationID: routeOperationID(http.MethodGet, path), Summary: "Read operational metrics",
			Auth: "service", Internal: true, Handler: metricsHandler,
		})
	}

	// Authentication endpoints (public)
	s.registerUserAuthRoute(api)
	s.registerExternalIdentityRoutes(api)
	registerAuthAPI := func(method, path, summary, auth string, listed bool, handler http.HandlerFunc) {
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(method, path), Summary: summary,
			Auth: auth, Listed: listed, Handler: handler,
		})
	}
	registerAuthAPI(http.MethodGet, api+"/server/auth/check", "Validate a supplied bearer token", "token", true, s.handleAuthCheck)
	registerAuthAPI(http.MethodPost, api+"/server/auth/login", "Log in as a server administrator or regular user", "none", true, s.handleLoginAPI)
	registerAuthAPI(http.MethodPost, api+"/server/auth/refresh", "Refresh a web session and rotate its session id", "session", true, s.handleSessionRefresh)
	registerAuthAPI(http.MethodPost, api+"/server/auth/password/change-required", "Change a password required by policy", "token", true, s.handlePasswordChangeRequiredAPI)
	registerAuthAPI(http.MethodPost, api+"/server/auth/logout", "Revoke the supplied bearer token", "token", true, s.handleAPILogout)
	registerAuthAPI(http.MethodPost, api+"/server/auth/password/forgot", "Request a password reset", "none", true, s.handleAuthPasswordForgotAPI)
	registerAuthAPI(http.MethodPost, api+"/server/auth/password/reset", "Reset a password with a one-time token", "none", true, s.handleAuthPasswordResetAPI)
	registerAuthAPI(http.MethodGet, api+"/server/auth/activate/{token}", "Validate a direct account activation token", "none", true, s.handleAuthActivationAPI)
	registerAuthAPI(http.MethodPost, api+"/server/auth/activate/{token}", "Activate an account and set its password", "none", true, s.handleAuthActivationAPI)
	registerAuthAPI(http.MethodPost, api+"/server/auth/username/forgot", "Request a username reminder", "none", true, s.handleAuthUsernameForgotAPI)
	registerAuthAPI(http.MethodPost, api+"/server/auth/verify", "Verify an email address", "none", true, s.handleAuthVerifyAPI)
	if s.config.Server.UsersEnabled {
		registerAuthAPI(http.MethodGet, api+"/server/auth/invite/user/{token}", "Validate a regular user invitation", "none", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleInviteAPI(w, r, invites.User) }))
		registerAuthAPI(http.MethodPost, api+"/server/auth/invite/user/{token}", "Accept a regular user invitation", "none", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleInviteAPI(w, r, invites.User) }))
	}
	registerAuthAPI(http.MethodGet, api+"/server/auth/invite/server/{token}", "Validate a server administrator invitation", "none", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleInviteAPI(w, r, invites.Server) }))
	registerAuthAPI(http.MethodPost, api+"/server/auth/invite/server/{token}", "Accept a server administrator invitation", "none", true, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { s.handleInviteAPI(w, r, invites.Server) }))
	// Public browser telemetry is anonymous, bounded, sanitized, and log-only.
	reportPath := api + "/server/reports/{name}"
	s.addRegisteredRoute(Route{
		Method: http.MethodPost, Kind: string(RouteClassAPI), Path: reportPath,
		OperationID: routeOperationID(http.MethodPost, reportPath), Summary: "Accept an anonymous browser report",
		Auth: "none", Listed: true, Handler: s.handleBrowserReport,
	})
	for _, reportType := range []string{"csp", "nel", "deprecation", "intervention", "crash", "error", "default"} {
		path := api + "/server/reports/" + reportType
		s.addRegisteredRoute(Route{
			Method: http.MethodPost, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(http.MethodPost, path), Summary: "Accept an anonymous " + reportType + " browser report",
			Auth: "none", Listed: true, Handler: s.handleBrowserReport,
		})
	}

	// User endpoints (authenticated)
	registerAuthAPI(http.MethodGet, api+"/users/tokens", "List the current user's API tokens", "owner", true, s.userMiddleware.RequireAuth(http.HandlerFunc(s.userHandler.APITokens)).ServeHTTP)
	registerAuthAPI(http.MethodPost, api+"/users/tokens", "Create a current user's API token", "owner", true, s.userMiddleware.RequireAuth(http.HandlerFunc(s.userHandler.APITokens)).ServeHTTP)
	registerAuthAPI(http.MethodGet, api+"/users/tokens/{token_id}", "Read current user's API token metadata", "owner", true, s.userMiddleware.RequireAuth(http.HandlerFunc(s.userHandler.APIToken)).ServeHTTP)
	registerAuthAPI(http.MethodDelete, api+"/users/tokens/{token_id}", "Revoke a current user's API token", "owner", true, s.userMiddleware.RequireAuth(http.HandlerFunc(s.userHandler.APIToken)).ServeHTTP)
	registerAuthAPI(http.MethodPost, api+"/users/tokens/{token_id}/rotate", "Rotate a current user's API token", "owner", true, s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserAPITokenRotation)).ServeHTTP)
	publicProfilePath := api + "/users/{username}"
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassAPI), Path: publicProfilePath,
		OperationID: routeOperationID(http.MethodGet, publicProfilePath), Summary: "Read a public user profile",
		Auth: "none", Listed: true, MountedWhen: "users.enabled", Handler: s.handlePublicUserProfile,
	})
	avatarPath := api + "/users/avatar"
	avatarHandler := s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleUserAvatar)).ServeHTTP
	for _, route := range []struct {
		method  string
		summary string
	}{
		{http.MethodGet, "Get the current user's avatar URL"},
		{http.MethodPost, "Upload a new user avatar"},
		{http.MethodPatch, "Update the user avatar type"},
		{http.MethodDelete, "Reset the user avatar to Gravatar"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: avatarPath,
			OperationID: routeOperationID(route.method, avatarPath), Summary: route.summary,
			Auth: "owner", Listed: true, MountedWhen: "users.enabled", Handler: avatarHandler,
		})
	}
	avatarAssetPath := "/uploads/avatars/{filename}"
	s.addRegisteredRoute(Route{
		Method: http.MethodGet, Kind: string(RouteClassPage), Path: avatarAssetPath,
		OperationID: routeOperationID(http.MethodGet, avatarAssetPath), Summary: "Serve an owner-authorized avatar variant",
		Auth: "none", MountedWhen: "users.enabled", Handler: s.handleAvatarAsset,
	})
	userAPIHandler := func(handler http.HandlerFunc) http.HandlerFunc {
		return http.HandlerFunc(s.userMiddleware.RequireAuth(handler).ServeHTTP)
	}
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, "/users/security", "Get current user security settings", s.handleUserTOTPStatusAPI},
		{http.MethodPost, "/users/security/password", "Change current user password", s.handleUserPasswordChangeAPI},
		{http.MethodGet, "/users/security/sessions", "List current user sessions", s.handleUserSecuritySessionsAPI},
		{http.MethodDelete, "/users/security/sessions/{session_id}", "Revoke a current user session", s.handleUserSecuritySessionsAPI},
		{http.MethodGet, "/users/settings", "Get current user settings", s.handleUserSettings},
		{http.MethodPatch, "/users/settings", "Update current user settings", s.handleUserSettings},
		{http.MethodGet, "/users/settings/privacy", "Get current user privacy settings", s.handleUserPrivacySettings},
		{http.MethodPatch, "/users/settings/privacy", "Update current user privacy settings", s.handleUserPrivacySettings},
		{http.MethodGet, "/users/settings/appearance", "Get current user appearance settings", s.handleUserAppearanceSettings},
		{http.MethodPatch, "/users/settings/appearance", "Update current user appearance settings", s.handleUserAppearanceSettings},
		{http.MethodGet, "/users/consents", "Get current user consents", s.handleUserConsents},
		{http.MethodPatch, "/users/consents", "Update current user consents", s.handleUserConsents},
		{http.MethodPost, "/users/consents/import", "Import current user consent snapshot", s.handleUserConsentsImport},
		{http.MethodPost, "/users/reauthenticate", "Reauthenticate current user", s.handleUserReauthenticate},
		{http.MethodPost, "/users/reauthenticate/passkey/challenge", "Create current user passkey reauthentication challenge", s.handleUserReauthenticatePasskeyChallenge},
		{http.MethodGet, "/users/notifications", "List current user notifications", s.handleUserNotifications},
		{http.MethodGet, "/users/notifications/ws", "Open current user notification stream", s.handleUserNotificationsWebSocket},
		{http.MethodDelete, "/users/notifications", "Clear current user notifications", s.handleUserNotifications},
		{http.MethodPost, "/users/notifications/read-all", "Mark all current user notifications read", s.handleUserNotifications},
		{http.MethodPost, "/users/notifications/{notification_id}/read", "Mark a current user notification read", s.handleUserNotifications},
		{http.MethodGet, "/users/notifications/preferences", "Get current user notification preferences", s.handleUserNotifications},
		{http.MethodPatch, "/users/notifications/preferences", "Update current user notification preferences", s.handleUserNotifications},
		{http.MethodPost, "/users/data/export", "Request current user data export", s.handleUserDataExportAPI},
		{http.MethodGet, "/users/data/export/{export_id}", "Download current user data export", s.handleUserDataExportDownload},
		{http.MethodPost, "/users/data/delete", "Request current user account deletion", s.handleUserDataDelete},
		{http.MethodGet, "/users/data/requests/{request_id}", "Read current user data request", s.handleUserDataRequestState},
		{http.MethodPost, "/users/data/delete/{request_id}/cancel", "Cancel current user data deletion", s.handleUserDataDeleteCancel},
		{http.MethodGet, "/users/security/2fa", "Get current user two-factor status", s.handleUserTOTPStatusAPI},
		{http.MethodPost, "/users/security/2fa/start", "Start current user two-factor enrollment", s.handleUserTOTPStartAPI},
		{http.MethodPost, "/users/security/2fa/verify", "Verify current user two-factor enrollment", s.handleUserTOTPVerifyAPI},
		{http.MethodPost, "/users/security/2fa/disable", "Disable current user two-factor authentication", s.handleUserTOTPDisableAPI},
		{http.MethodPost, "/users/security/recovery-keys/ack", "Acknowledge current user recovery keys", s.handleUserRecoveryAckAPI},
		{http.MethodGet, "/users/security/recovery", "Get current user recovery key status", s.handleUserRecoveryAPI},
		{http.MethodPost, "/users/security/recovery/regenerate", "Regenerate current user recovery keys", s.handleUserRecoveryRegenerateAPI},
		{http.MethodGet, "/users/security/passkeys", "List current user passkeys", s.handleUserPasskeysAPI},
		{http.MethodPost, "/users/security/passkeys/registration/start", "Start current user passkey registration", s.handleUserPasskeyRegistrationStartAPI},
		{http.MethodPost, "/users/security/passkeys/registration/complete", "Complete current user passkey registration", s.handleUserPasskeyRegistrationCompleteAPI},
		{http.MethodDelete, "/users/security/passkeys/{passkey_id}", "Remove a current user passkey", s.handleUserPasskeySubroute},
	} {
		path := api + route.path
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(route.method, path), Summary: route.summary,
			Auth: "owner", Listed: true, MountedWhen: "users.enabled", Handler: userAPIHandler(route.handler),
		})
	}

	// The canonical users resource always addresses the authenticated caller.
	currentUserPath := api + "/users"
	for _, route := range []struct {
		method  string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, "Get current user profile", s.userHandler.GetMe},
		{http.MethodPatch, "Update current user profile", s.userHandler.UpdateMe},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: currentUserPath,
			OperationID: routeOperationID(route.method, currentUserPath), Summary: route.summary,
			Auth: "owner", Listed: true, MountedWhen: "users.enabled", Handler: http.HandlerFunc(s.userMiddleware.RequireAuth(route.handler).ServeHTTP),
		})
	}
	// Other-user management is isolated under the configured admin API path.
	adminUsersAPI := api + "/server/" + s.config.Server.AdminPath + "/users"
	adminRolesAPI := api + "/server/" + s.config.Server.AdminPath + "/roles"
	roleAPIHandler := s.requireAdminUserAPI(http.HandlerFunc(s.handleAdminRolesAPI))
	for _, route := range []struct{ method, path, summary string }{
		{http.MethodGet, adminRolesAPI, "List regular-user roles"},
		{http.MethodPost, adminRolesAPI, "Create a regular-user role"},
		{http.MethodGet, adminRolesAPI + "/{id}", "Read a regular-user role"},
		{http.MethodPatch, adminRolesAPI + "/{id}", "Update a regular-user role"},
		{http.MethodDelete, adminRolesAPI + "/{id}", "Delete a regular-user role"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Listed: false, MountedWhen: "users.enabled", Handler: http.HandlerFunc(roleAPIHandler.ServeHTTP),
		})
	}
	s.registerInviteAPIRoutes(adminUsersAPI + "/invites")
	adminUserAPIHandler := func(handler http.HandlerFunc) http.HandlerFunc {
		return http.HandlerFunc(s.requireAdminUserAPI(handler).ServeHTTP)
	}
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, adminUsersAPI, "List regular users", s.userHandler.ListUsers},
		{http.MethodPost, adminUsersAPI, "Create a pending regular user", s.handleAdminUserCreateAPI},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Listed: false, MountedWhen: "users.enabled", Handler: adminUserAPIHandler(route.handler),
		})
	}
	adminInvitesAPI := api + "/server/" + s.config.Server.AdminPath + "/admins/invites"
	adminCountAPI := api + "/server/" + s.config.Server.AdminPath + "/admins/count"
	adminInviteHandler := func(handler http.HandlerFunc) http.HandlerFunc {
		return http.HandlerFunc(s.requireAdminUserAPI(handler).ServeHTTP)
	}
	adminCountHandler := func(w http.ResponseWriter, r *http.Request) {
		count, err := s.adminService.Count(r.Context())
		if err != nil {
			apiresponse.ErrorForStatusKey(w, r, http.StatusServiceUnavailable, "errors.admin_store_unavailable")
			return
		}
		apiresponse.Success(w, map[string]int{"count": count})
	}
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, adminInvitesAPI, "List the current administrator's invites", s.handleAdminInvitesAPI},
		{http.MethodDelete, adminInvitesAPI + "/{id}", "Revoke an invite owned by the current administrator", s.handleAdminInvitesAPI},
		{http.MethodPost, api + "/server/" + s.config.Server.AdminPath + "/admins/invite", "Create a server administrator invite", s.handleAdminServerInviteAPI},
		{http.MethodGet, adminCountAPI, "Total administrator count", adminCountHandler},
		{http.MethodDelete, api + "/server/" + s.config.Server.AdminPath + "/admins/{username}", "Delete a server administrator", s.handleAdminLifecycleAPI},
		{http.MethodPost, api + "/server/" + s.config.Server.AdminPath + "/admins/{username}/disable", "Disable a server administrator", s.handleAdminLifecycleAPI},
		{http.MethodPost, api + "/server/" + s.config.Server.AdminPath + "/admins/{username}/enable", "Enable a server administrator", s.handleAdminLifecycleAPI},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Listed: false, Handler: adminInviteHandler(route.handler),
		})
	}
	// Moderation endpoints require a distinct server-admin credential.
	moderationUsersRoot := api + "/server/" + s.config.Server.AdminPath + "/moderation/users"
	moderationRoot := moderationUsersRoot + "/{id}"
	moderationAPIHandler := func(handler http.HandlerFunc) http.HandlerFunc {
		return http.HandlerFunc(s.adminMiddleware.RequireAdmin(handler).ServeHTTP)
	}
	moderationRoutes := []struct {
		method  string
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, moderationUsersRoot, "List regular users for moderation", s.userHandler.ListUsers},
		{http.MethodGet, moderationRoot, "Get regular user moderation details", s.handleModerationUserAPI},
		{http.MethodDelete, moderationRoot, "Delete a regular user", s.handleModerationUserDeleteAPI},
		{http.MethodPost, moderationRoot + "/disable", "Disable a regular user", func(w http.ResponseWriter, r *http.Request) { s.handleModerationUserStatusAPI(w, r, "disabled") }},
		{http.MethodPost, moderationRoot + "/enable", "Enable a regular user", func(w http.ResponseWriter, r *http.Request) { s.handleModerationUserStatusAPI(w, r, "active") }},
		{http.MethodPost, moderationRoot + "/sessions/revoke", "Revoke all regular user sessions", s.handleModerationSessionsRevokeAPI},
		{http.MethodPut, moderationRoot + "/role", "Assign a regular user role", s.handleModerationUserRoleAPI},
		{http.MethodPost, moderationRoot + "/password-reset", "Send a regular user password reset link", s.handleModerationUserPasswordResetAPI},
		{http.MethodPost, moderationRoot + "/2fa/disable", "Disable a regular user's two-factor authentication", s.handleModerationUserMFADisableAPI},
	}
	for _, route := range moderationRoutes {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Listed: false, MountedWhen: "users.enabled", Handler: moderationAPIHandler(route.handler),
		})
	}

	projectAPIHandler := func(handler http.HandlerFunc) http.HandlerFunc {
		return http.HandlerFunc(s.userMiddleware.RequireAuth(handler).ServeHTTP)
	}
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, "/projects", "List owned projects", s.projectHandler.List},
		{http.MethodPost, "/projects", "Create a project", s.projectHandler.Create},
		{http.MethodGet, "/projects/{project_id}", "Read an owned project", s.handleProjectSubroutes},
		{http.MethodPatch, "/projects/{project_id}", "Update an owned project", s.handleProjectSubroutes},
		{http.MethodDelete, "/projects/{project_id}", "Delete an owned project", s.handleProjectSubroutes},
		{http.MethodGet, "/projects/{project_id}/pipelines", "List project pipelines", s.handleProjectSubroutes},
		{http.MethodGet, "/projects/{project_id}/pipelines/{pipeline_id}", "Read a project pipeline", s.handleProjectSubroutes},
		{http.MethodGet, "/projects/{project_id}/builds", "List project builds", s.handleProjectSubroutes},
		{http.MethodPost, "/projects/{project_id}/builds", "Trigger a project build", s.handleProjectSubroutes},
		{http.MethodGet, "/builds/{build_id}", "Read build state", s.handleBuildSubroutes},
		{http.MethodPost, "/builds/{build_id}/cancel", "Cancel an active build", s.handleBuildSubroutes},
		{http.MethodGet, "/builds/{build_id}/logs", "Read or stream build logs", s.handleBuildSubroutes},
		{http.MethodGet, "/builds/{build_id}/artifacts", "List build artifacts", s.handleBuildSubroutes},
		{http.MethodGet, "/builds/{build_id}/artifacts/{artifact_id}", "Download an owned build artifact", s.handleBuildSubroutes},
	} {
		path := api + route.path
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(route.method, path), Summary: route.summary,
			Auth: "owner", Listed: true, MountedWhen: "users.enabled", Handler: projectAPIHandler(route.handler),
		})
	}
	for _, route := range []struct {
		method  string
		path    string
		summary string
		handler http.HandlerFunc
	}{
		{http.MethodGet, "/infrastructure/connections", "List owned infrastructure connections", s.handleInfrastructureConnectionsAPI},
		{http.MethodPost, "/infrastructure/connections", "Create an infrastructure connection", s.handleInfrastructureConnectionsAPI},
		{http.MethodGet, "/infrastructure/connections/{connection_id}", "Read an owned infrastructure connection", s.handleInfrastructureConnectionAPI},
		{http.MethodPatch, "/infrastructure/connections/{connection_id}", "Update an owned infrastructure connection", s.handleInfrastructureConnectionAPI},
		{http.MethodDelete, "/infrastructure/connections/{connection_id}", "Delete an owned infrastructure connection", s.handleInfrastructureConnectionAPI},
		{http.MethodPost, "/infrastructure/hourly-instances/destroy-all", "Destroy all owned hourly instances", s.handleDestroyHourlyInstancesAPI},
		{http.MethodGet, "/budgets", "Read owned infrastructure budgets", s.handleUserBudgetsAPI},
		{http.MethodPut, "/budgets", "Update owned infrastructure budgets", s.handleUserBudgetsAPI},
	} {
		path := api + route.path
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(route.method, path), Summary: route.summary,
			Auth: "owner", Listed: true, MountedWhen: "users.enabled", Handler: projectAPIHandler(route.handler),
		})
	}

	// Single registration for every /api/v1/builds/{id}/... sub-resource
	// (registered above with the product routes)

	// Node registration and cluster-node heartbeats use node-scoped credentials.
	nodeHeartbeatPath := api + "/nodes/{node_id}/heartbeat"
	s.addRegisteredRoute(Route{
		Method: http.MethodPost, Kind: string(RouteClassAPI), Path: nodeHeartbeatPath,
		OperationID: routeOperationID(http.MethodPost, nodeHeartbeatPath), Summary: "Submit node health and capacity",
		Auth: "token", Listed: true, Handler: s.nodeHandler.Heartbeat,
	})
	adminNodeDrainPath := api + "/server/" + s.config.Server.AdminPath + "/nodes/{node_id}/drain"
	registerAdminAPI(http.MethodPost, adminNodeDrainPath, "Drain a cluster node from new work", s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.nodeHandler.Drain)))

	registerUserAPI := func(method, path, summary string, handler http.HandlerFunc) {
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(method, path), Summary: summary,
			Auth: "owner", Listed: true, MountedWhen: "users.enabled",
			Handler: http.HandlerFunc(s.userMiddleware.RequireAuth(handler).ServeHTTP),
		})
	}
	registerOperatorAPI := func(method, path, summary string, handler http.HandlerFunc) {
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: path,
			OperationID: routeOperationID(method, path), Summary: summary,
			Auth: "operator", Listed: false,
			Handler: http.HandlerFunc(s.adminMiddleware.RequireAdmin(handler).ServeHTTP),
		})
	}
	registerUserAPI(http.MethodGet, api+"/security/reports", "List owned security reports", s.securityHandler.ListSecurityReports)
	registerUserAPI(http.MethodGet, api+"/security/reports/{report_id}", "Read an owned security report", s.securityHandler.GetSecurityReport)
	registerOperatorAPI(http.MethodGet, api+"/security/statistics", "Read security scan statistics", s.securityHandler.GetStatistics)
	registerOperatorAPI(http.MethodGet, api+"/security/config", "Read security scan settings", s.securityHandler.GetConfig)
	registerOperatorAPI(http.MethodPut, api+"/security/config", "Update security scan settings", s.securityHandler.UpdateConfig)
	registerUserAPI(http.MethodGet, api+"/notifications", "List owned notification integrations", s.notificationHandler.ListConfigs)
	registerUserAPI(http.MethodPost, api+"/notifications", "Create a notification integration", s.notificationHandler.CreateConfig)
	registerUserAPI(http.MethodGet, api+"/notifications/{notification_id}", "Read an owned notification integration", s.notificationHandler.GetConfig)
	registerUserAPI(http.MethodPut, api+"/notifications/{notification_id}", "Replace an owned notification integration", s.notificationHandler.UpdateConfig)
	registerUserAPI(http.MethodPatch, api+"/notifications/{notification_id}", "Update an owned notification integration", s.notificationHandler.UpdateConfig)
	registerUserAPI(http.MethodDelete, api+"/notifications/{notification_id}", "Delete an owned notification integration", s.notificationHandler.DeleteConfig)
	registerUserAPI(http.MethodPost, api+"/notifications/{notification_id}/test", "Send a notification integration test", s.notificationHandler.TestConfig)
	registerUserAPI(http.MethodGet, api+"/notifications/types", "List supported notification channels", s.notificationHandler.GetSupportedTypes)
	registerUserAPI(http.MethodGet, api+"/notifications/events", "List supported notification event types", s.notificationHandler.GetEventTypes)
	registerUserAPI(http.MethodGet, api+"/credentials/user", "List owned user credentials", s.credentialHandler.ListUserCredentials)
	registerUserAPI(http.MethodPost, api+"/credentials/user", "Create a user credential", s.credentialHandler.CreateUserCredential)
	registerUserAPI(http.MethodGet, api+"/credentials/user/{credential_id}", "Read owned user credential metadata", s.credentialHandler.GetUserCredential)
	registerUserAPI(http.MethodPut, api+"/credentials/user/{credential_id}", "Replace an owned user credential", s.credentialHandler.UpdateUserCredential)
	registerUserAPI(http.MethodPatch, api+"/credentials/user/{credential_id}", "Update an owned user credential", s.credentialHandler.UpdateUserCredential)
	registerUserAPI(http.MethodDelete, api+"/credentials/user/{credential_id}", "Delete an owned user credential", s.credentialHandler.DeleteUserCredential)
	registerUserAPI(http.MethodGet, api+"/credentials/project/{project_id}/{credential_id}", "Read owned project credential metadata", s.credentialHandler.GetProjectCredential)
	registerUserAPI(http.MethodPut, api+"/credentials/project/{project_id}/{credential_id}", "Replace an owned project credential", s.credentialHandler.UpdateProjectCredential)
	registerUserAPI(http.MethodPatch, api+"/credentials/project/{project_id}/{credential_id}", "Update an owned project credential", s.credentialHandler.UpdateProjectCredential)
	registerUserAPI(http.MethodDelete, api+"/credentials/project/{project_id}/{credential_id}", "Delete an owned project credential", s.credentialHandler.DeleteProjectCredential)

	// API v1 discovery is registered with the public discovery routes above.
	registerUserAPI(http.MethodGet, api+"/audit/events", "Query owned audit events", s.auditHandler.ListEvents)
	registerOperatorAPI(http.MethodGet, api+"/audit/status", "Read audit subsystem status", s.auditHandler.GetStatus)
	registerOperatorAPI(http.MethodGet, api+"/audit/config", "Read audit retention settings", s.auditHandler.GetStatus)
	registerOperatorAPI(http.MethodPut, api+"/audit/config", "Update audit retention settings", s.auditHandler.UpdateConfig)
	registerOperatorAPI(http.MethodPatch, api+"/audit/config", "Update audit retention settings", s.auditHandler.UpdateConfig)
	registerOperatorAPI(http.MethodPost, api+"/audit/cleanup", "Run audit retention cleanup", s.auditHandler.TriggerCleanup)
	registerOperatorAPI(http.MethodGet, api+"/compliance/config", "Read compliance settings", s.complianceHandler.GetConfig)
	registerOperatorAPI(http.MethodPut, api+"/compliance/config", "Replace compliance settings", s.complianceHandler.UpdateConfig)
	registerOperatorAPI(http.MethodPatch, api+"/compliance/config", "Update compliance settings", s.complianceHandler.UpdateConfig)
	registerOperatorAPI(http.MethodGet, api+"/compliance/modes", "List compliance modes", s.complianceHandler.ListModes)
	registerOperatorAPI(http.MethodPost, api+"/compliance/mode", "Set compliance mode", s.complianceHandler.SetMode)
	registerOperatorAPI(http.MethodPut, api+"/compliance/mode", "Set compliance mode", s.complianceHandler.SetMode)
	registerOperatorAPI(http.MethodGet, api+"/compliance/preset", "Read compliance preset", s.complianceHandler.GetPreset)
	registerOperatorAPI(http.MethodPost, api+"/compliance/check", "Run a compliance check", s.complianceHandler.RunCompliance)
	complianceRoot := api + "/server/" + s.config.Server.AdminPath + "/compliance"
	registerOperatorAPI(http.MethodGet, complianceRoot, "Read compliance status", s.handleComplianceStatusAPI)
	registerOperatorAPI(http.MethodGet, complianceRoot+"/standards", "List compliance standards", s.handleComplianceStandardsAPI)
	registerOperatorAPI(http.MethodPatch, complianceRoot+"/standards", "Update a compliance standard", s.handleComplianceStandardsAPI)
	registerOperatorAPI(http.MethodPost, complianceRoot+"/report", "Generate a compliance report", s.handleComplianceReportAPI)
	registerOperatorAPI(http.MethodGet, complianceRoot+"/report/{report_id}", "Read or download a compliance report", s.handleComplianceReportAPI)
	registerOperatorAPI(http.MethodGet, complianceRoot+"/audit", "Read compliance audit log", s.handleComplianceAuditAPI)
	for _, route := range []struct {
		method  string
		path    string
		summary string
	}{
		{http.MethodGet, complianceRoot + "/breaches", "List compliance breaches"},
		{http.MethodPost, complianceRoot + "/breaches", "Report a compliance breach"},
		{http.MethodGet, complianceRoot + "/breaches/{breach_id}", "Read a compliance breach"},
		{http.MethodPatch, complianceRoot + "/breaches/{breach_id}", "Update a compliance breach"},
		{http.MethodPost, complianceRoot + "/breaches/{breach_id}/investigate", "Start a breach investigation"},
		{http.MethodPost, complianceRoot + "/breaches/{breach_id}/contain", "Contain a compliance breach"},
		{http.MethodPost, complianceRoot + "/breaches/{breach_id}/notify", "Notify affected users about a breach"},
		{http.MethodPost, complianceRoot + "/breaches/{breach_id}/resolve", "Resolve a compliance breach"},
		{http.MethodGet, complianceRoot + "/breaches/{breach_id}/affected", "Read aggregate breach impact"},
		{http.MethodGet, complianceRoot + "/breaches/{breach_id}/timeline", "Read compliance breach timeline"},
		{http.MethodGet, complianceRoot + "/breaches/{breach_id}/report", "Read a breach authority report"},
	} {
		s.addRegisteredRoute(Route{
			Method: route.method, Kind: string(RouteClassAPI), Path: route.path,
			OperationID: routeOperationID(route.method, route.path), Summary: route.summary,
			Auth: "operator", Listed: false, Handler: http.HandlerFunc(s.adminMiddleware.RequireAdmin(http.HandlerFunc(s.handleComplianceBreachesAPI)).ServeHTTP),
		})
	}

	// Jenkins compatibility routes
	for _, method := range []string{http.MethodGet, http.MethodPost} {
		s.addRegisteredRoute(Route{
			Method: method, Kind: string(RouteClassAPI), Path: "/api/json",
			OperationID: routeOperationID(method, "/api/json"), Summary: "Read Jenkins-compatible API discovery data",
			Auth: "owner", Handler: s.userMiddleware.RequireAuth(http.HandlerFunc(s.handleJenkinsAPI)).ServeHTTP,
		})
	}

	// Provider signatures authenticate inbound webhook deliveries.
	s.addRegisteredRoute(Route{
		Method: http.MethodPost, Kind: string(RouteClassAPI), Path: api + "/webhooks/{provider}",
		OperationID: "receiveProviderWebhook", Summary: "Accept a provider-signed event",
		Auth: "none", Listed: true, Handler: s.webhookHandler.ServeHTTP,
	})

	s.registerDebugRoutes()
}

func (s *Server) graphqlAuthHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx := graphql.WithHTTPRequest(r.Context(), r)
		ctx = graphql.WithPublicUserLookup(ctx, s.lookupGraphQLPublicUser)
		ctx = graphql.WithPublicHealthLookup(ctx, func(context.Context) (*graphql.HealthStatus, error) {
			return graphQLHealthResponse(s.healthResponse(r)), nil
		})
		ctx = graphql.WithPublicAutodiscoverLookup(ctx, func(context.Context) (*graphql.Autodiscover, error) {
			return graphQLAutodiscoverData(s.autodiscoverData(r)), nil
		})
		ctx = graphql.WithPublicMCPHelpLookup(ctx, func(context.Context) (*graphql.PublicMCPHelp, error) {
			return s.graphQLMCPHelpData(r), nil
		})
		ctx = graphql.WithPublicSecurityOverviewLookup(ctx, func(context.Context) (*graphql.PublicSecurityOverview, error) {
			contacts := make([]*graphql.SecurityContact, 0, 3)
			if reportURL := s.config.Server.Security.ReportURL; reportURL != "" {
				contacts = append(contacts, &graphql.SecurityContact{Type: "github", Value: reportURL})
			}
			if reportURL := s.securityReportURL(r); reportURL != "" {
				contacts = append(contacts, &graphql.SecurityContact{Type: "contact_form", Value: reportURL})
			}
			if email := s.securityContactEmail(r); email != "" {
				contacts = append(contacts, &graphql.SecurityContact{Type: "email", Value: "mailto:" + email})
			}
			pgp := &graphql.PublicPGPKey{Available: false}
			return &graphql.PublicSecurityOverview{
				Contacts: contacts, Expires: s.config.Server.Security.Expires, PGP: pgp,
				PolicyURL: s.BuildURL(r, "/server/security/policy"),
				ThanksURL: s.BuildURL(r, "/server/security/thanks"),
				ReportURL: s.BuildURL(r, "/server/contact"),
			}, nil
		})
		ctx = graphql.WithPublicSecurityPolicyLookup(ctx, func(context.Context) (string, error) {
			return s.securityPolicyMarkdown(r), nil
		})
		ctx = graphql.WithPublicSecurityThanksLookup(ctx, func(ctx context.Context) ([]*graphql.SecurityThankYou, error) {
			entries, err := s.securityReportService.Thanks(ctx)
			if err != nil {
				return nil, err
			}
			publicEntries := make([]*graphql.SecurityThankYou, 0, len(entries))
			for _, entry := range entries {
				publicEntries = append(publicEntries, &graphql.SecurityThankYou{
					Credit: entry.Credit, Date: entry.Date, Severity: entry.Severity,
				})
			}
			return publicEntries, nil
		})
		r = r.WithContext(ctx)
		account, err := s.adminMiddleware.SessionFromRequest(r)
		if err != nil && strings.HasPrefix(strings.TrimSpace(r.Header.Get("Authorization")), "Bearer adm_") {
			account, err = s.adminMiddleware.AccountFromRequest(r)
		}
		if err == nil && account != nil {
			s.reissuePreviousSessionCookie(w, r)
			ctx := admin.WithContext(r.Context(), account)
			next.ServeHTTP(w, r.WithContext(ctx))
			return
		}
		s.userMiddleware.OptionalAuth(next).ServeHTTP(w, r)
	})
}

func (s *Server) registerUserAuthRoute(api string) {
	path := api + "/server/auth/register"
	s.addRegisteredRoute(Route{
		Method: http.MethodPost, Kind: string(RouteClassAPI), Path: path,
		OperationID: routeOperationID(http.MethodPost, path), Summary: "Register a regular user account",
		Auth: "none", Listed: true, MountedWhen: "auth.register.open", Handler: s.handleUserRegisterAPI,
	})
}

// requireServerAdmin redirects guests and regular users to the destinations
// specified for the protected server WebUI in AI.md PART 17.
func (s *Server) requireServerAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		account, err := s.adminMiddleware.SessionFromRequest(r)
		if err != nil {
			if users.GetUserFromContext(r.Context()) != nil {
				http.Redirect(w, r, "/users", http.StatusSeeOther)
				return
			}
			http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
			return
		}
		if account == nil {
			http.Redirect(w, r, "/users", http.StatusSeeOther)
			return
		}
		s.reissuePreviousSessionCookie(w, r)
		ctx := admin.WithContext(r.Context(), account)
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func (s *Server) requireAdminUserAPI(next http.Handler) http.Handler {
	return s.adminMiddleware.RequireAdmin(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		account := admin.FromContext(r.Context())
		ctx := context.WithValue(r.Context(), users.UserContextKey, &users.User{ID: -1, Username: account.Username, IsAdmin: true})
		next.ServeHTTP(w, r.WithContext(ctx))
	}))
}

// handleProjectSubroutes dispatches every /api/v1/projects/... request. All
// project sub-resources share one mux pattern, so the remaining path segments
// and the method select the handler.
func (s *Server) handleProjectSubroutes(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch {
	case contains(path, "/pipelines"):
		s.handleProjectPipelines(w, r)

	case contains(path, "/builds"):
		switch {
		case contains(path, "/builds/stats"):
			s.buildHandler.GetStats(w, r)
		case r.Method == http.MethodPost && !contains(path, "/builds/"):
			// POST /api/v1/projects/{id}/builds - Trigger build
			if s.executor == nil {
				apiresponse.ErrorWithStatus(w, http.StatusServiceUnavailable, "BUILD_UNAVAILABLE", "build execution is unavailable: "+s.buildUnavailableReason)
				return
			}
			s.buildHandler.Trigger(w, r)
		case r.Method == http.MethodGet:
			// GET /api/v1/projects/{id}/builds - List builds
			s.buildHandler.ListByProject(w, r)
		default:
			localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}

	case contains(path, "/notifications"):
		if r.Method == http.MethodGet {
			s.notificationHandler.GetProjectConfigs(w, r)
			return
		}
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")

	case contains(path, "/credentials"):
		switch r.Method {
		case http.MethodGet:
			s.credentialHandler.ListProjectCredentials(w, r)
		case http.MethodPost:
			s.credentialHandler.CreateProjectCredential(w, r)
		default:
			localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}

	default:
		// CRUD on the project itself
		switch r.Method {
		case http.MethodPost:
			s.projectHandler.Create(w, r)
		case http.MethodGet:
			s.projectHandler.Get(w, r)
		case http.MethodPatch:
			s.projectHandler.Update(w, r)
		case http.MethodDelete:
			s.projectHandler.Delete(w, r)
		default:
			apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		}
	}
}

// handleBuildSubroutes dispatches every /api/v1/builds/... request from the
// single mux pattern that owns that prefix.
func (s *Server) handleBuildSubroutes(w http.ResponseWriter, r *http.Request) {
	buildPrefix := "/api/" + s.config.Server.APIVersion + "/builds/"
	parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, buildPrefix), "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		http.NotFound(w, r)
		return
	}
	methodNotAllowed := func(allow string) {
		w.Header().Set("Allow", allow)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
	}
	if len(parts) == 1 {
		if r.Method != http.MethodGet {
			methodNotAllowed("GET")
			return
		}
		s.buildHandler.Get(w, r)
		return
	}
	if len(parts) == 3 && parts[1] == "security" && parts[2] == "scan" {
		if r.Method != http.MethodPost {
			methodNotAllowed("POST")
			return
		}
		s.securityHandler.TriggerScan(w, r)
		return
	}
	if len(parts) != 2 {
		if len(parts) == 3 && parts[1] == "artifacts" {
			if r.Method != http.MethodGet {
				apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
				return
			}
			s.handleBuildArtifactDownload(w, r, parts[2])
			return
		}
		http.NotFound(w, r)
		return
	}
	switch parts[1] {
	case "artifacts":
		if r.Method != http.MethodGet {
			apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
			return
		}
		s.handleBuildArtifacts(w, r)
	case "logs":
		if r.Method != http.MethodGet {
			methodNotAllowed("GET")
			return
		}
		s.buildHandler.GetLog(w, r)
	case "cancel":
		if r.Method != http.MethodPost {
			methodNotAllowed("POST")
			return
		}
		s.buildHandler.Cancel(w, r)
	case "security":
		if r.Method != http.MethodGet {
			methodNotAllowed("GET")
			return
		}
		s.securityHandler.GetBuildSecurityReports(w, r)
	case "notifications":
		if r.Method != http.MethodGet {
			methodNotAllowed("GET")
			return
		}
		s.notificationHandler.GetBuildLogs(w, r)
	default:
		http.NotFound(w, r)
	}
}

// Helper function to check if string contains substring
func contains(s, substr string) bool {
	return strings.Contains(s, substr)
}

// Start starts the HTTP server
func (s *Server) Start() error {
	s.installRuntimeLogging()
	log.Printf("Starting server on %s:%d", s.config.Server.Host, s.config.Server.Port)
	if s.config.Server.HTTPSPort > 0 {
		httpListener, err := net.Listen("tcp", s.server.Addr)
		if err != nil {
			s.restoreRuntimeLogging()
			return err
		}
		httpsAddress := fmt.Sprintf("%s:%d", s.config.Server.Host, s.config.Server.HTTPSPort)
		httpsListener, err := net.Listen("tcp", httpsAddress)
		if err != nil {
			_ = httpListener.Close()
			s.restoreRuntimeLogging()
			return err
		}
		return s.StartWithListeners(httpListener, httpsListener)
	}

	if s.config.Server.TLSEnabled {
		listener, err := net.Listen("tcp", s.server.Addr)
		if err != nil {
			s.restoreRuntimeLogging()
			return err
		}
		return s.StartWithListener(listener)
	}

	listener, err := net.Listen("tcp", s.server.Addr)
	if err != nil {
		s.restoreRuntimeLogging()
		return err
	}
	return s.StartWithListener(listener)
}

// StartWithListener serves HTTP on a socket bound during privileged startup.
// TLS is layered on that socket after the process has dropped privileges.
func (s *Server) StartWithListener(listener net.Listener) error {
	s.installRuntimeLogging()
	if s.config.Server.TLSEnabled {
		tlsConfig, err := s.serverTLSConfig()
		if err != nil {
			_ = listener.Close()
			s.restoreRuntimeLogging()
			return err
		}
		listener = tls.NewListener(listener, tlsConfig)
	}
	s.startOptionalDatasetUpdates()
	return s.server.Serve(listener)
}

// StartWithListeners serves HTTP and HTTPS on their separate configured sockets.
func (s *Server) StartWithListeners(httpListener, httpsListener net.Listener) error {
	s.installRuntimeLogging()
	if httpsListener == nil {
		return s.StartWithListener(httpListener)
	}
	if httpListener == nil || !s.config.Server.TLSEnabled {
		s.restoreRuntimeLogging()
		return fmt.Errorf("dual listeners require an HTTP listener and enabled TLS")
	}
	tlsConfig, err := s.serverTLSConfig()
	if err != nil {
		_ = httpListener.Close()
		_ = httpsListener.Close()
		s.restoreRuntimeLogging()
		return err
	}
	s.startOptionalDatasetUpdates()
	s.httpsServer = &http.Server{
		Addr: fmt.Sprintf("%s:%d", s.config.Server.Host, s.config.Server.HTTPSPort), Handler: s.server.Handler,
		ReadTimeout: s.server.ReadTimeout, ReadHeaderTimeout: s.server.ReadHeaderTimeout,
		WriteTimeout: s.server.WriteTimeout, IdleTimeout: s.server.IdleTimeout, TLSConfig: tlsConfig,
	}
	serveErrors := make(chan error, 2)
	go func() { serveErrors <- s.server.Serve(httpListener) }()
	go func() { serveErrors <- s.httpsServer.Serve(tls.NewListener(httpsListener, tlsConfig)) }()
	serveErr := <-serveErrors
	shutdownCtx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := s.server.Shutdown(shutdownCtx); err != nil && serveErr == nil {
		serveErr = err
	}
	if err := s.httpsServer.Shutdown(shutdownCtx); err != nil && serveErr == nil {
		serveErr = err
	}
	return serveErr
}

func (s *Server) serverTLSConfig() (*tls.Config, error) {
	host := configuredTLSHost(s.config.Server.Domain)
	certificate, _, certErr := ssl.Resolve(paths.ConfigDir(), host, time.Now())
	if certErr != nil {
		configured, configuredErr := ssl.LoadConfigured(s.config.Server.TLSCertPath, s.config.Server.TLSKeyPath, host, time.Now())
		if configuredErr == nil {
			certificate = configured
			certErr = nil
		}
	}
	manager := s.config.Server.TLSLetsEncrypt.Manager
	challenge := strings.ToLower(strings.TrimSpace(s.config.Server.TLSLetsEncrypt.Challenge))
	if certErr != nil && manager != nil && challenge == ssl.ChallengeDNS01 {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
		certificate, certErr = manager.EnsureCertificate(ctx)
		cancel()
	}
	if certErr != nil && (manager == nil || challenge != ssl.ChallengeTLSALPN01) {
		return nil, fmt.Errorf("TLS is enabled but no valid certificate was found for %q: %w", host, certErr)
	}
	tlsConfig := s.server.TLSConfig.Clone()
	if certificate.Pair.PrivateKey != nil && (manager == nil || s.config.Server.TLSLetsEncrypt.Challenges == nil) {
		tlsConfig.Certificates = append(tlsConfig.Certificates, certificate.Pair)
	}
	if manager != nil && s.config.Server.TLSLetsEncrypt.Challenges != nil {
		tlsConfig.NextProtos = append(tlsConfig.NextProtos, "acme-tls/1")
		tlsConfig.GetCertificate = func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			if challengeCertificate, handled, challengeErr := s.config.Server.TLSLetsEncrypt.Challenges.TLSCertificate(hello); handled {
				if challengeErr != nil {
					return nil, challengeErr
				}
				if challengeCertificate == nil {
					return nil, fmt.Errorf("TLS-ALPN challenge is not active for requested host")
				}
				return challengeCertificate, nil
			}
			name := hello.ServerName
			if name == "" {
				name = host
			}
			resolved, _, resolveErr := ssl.Resolve(paths.ConfigDir(), name, time.Now())
			if resolveErr == nil {
				return &resolved.Pair, nil
			}
			configured, configuredErr := ssl.LoadConfigured(s.config.Server.TLSCertPath, s.config.Server.TLSKeyPath, name, time.Now())
			if configuredErr == nil {
				return &configured.Pair, nil
			}
			return nil, fmt.Errorf("no valid TLS certificate for %q: %w", name, resolveErr)
		}
	}
	if certErr != nil && manager != nil && challenge == ssl.ChallengeTLSALPN01 {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
			defer cancel()
			if _, err := manager.EnsureCertificate(ctx); err != nil {
				log.Printf("initial Let's Encrypt certificate request failed: %v", err)
			}
		}()
	}
	return tlsConfig, nil
}

// Shutdown gracefully shuts down the server
func (s *Server) Shutdown(ctx context.Context) error {
	log.Println("Shutting down server...")
	s.SetShuttingDown(true)

	// Stop listeners and drain their in-flight requests before closing services.
	shutdownCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	var shutdownErr error
	if s.server != nil {
		if err := s.server.Shutdown(shutdownCtx); err != nil {
			shutdownErr = fmt.Errorf("shutdown HTTP listener: %w", err)
			if closeErr := s.server.Close(); closeErr != nil {
				log.Printf("Warning: Failed to force-close HTTP connections: %v", closeErr)
			}
		}
	}
	if s.httpsServer != nil {
		if err := s.httpsServer.Shutdown(shutdownCtx); err != nil {
			if shutdownErr == nil {
				shutdownErr = fmt.Errorf("shutdown HTTPS listener: %w", err)
			}
			if closeErr := s.httpsServer.Close(); closeErr != nil {
				log.Printf("Warning: Failed to force-close HTTPS connections: %v", closeErr)
			}
		}
	}
	s.overlayServersMu.Lock()
	overlayServers := make([]*http.Server, 0, len(s.overlayServers))
	for overlayServer := range s.overlayServers {
		overlayServers = append(overlayServers, overlayServer)
	}
	s.overlayServersMu.Unlock()
	for _, overlayServer := range overlayServers {
		if err := overlayServer.Shutdown(shutdownCtx); err != nil {
			if shutdownErr == nil {
				shutdownErr = fmt.Errorf("stop overlay HTTP listener: %w", err)
			}
			if closeErr := overlayServer.Close(); closeErr != nil {
				log.Printf("Warning: Failed to force-close overlay HTTP connections: %v", closeErr)
			}
		}
	}

	if s.contactWebhookRetryQueue != nil {
		log.Println("Stopping contact webhook retry queue...")
		s.contactWebhookRetryQueue.Close()
	}
	if s.buildQueue != nil {
		log.Println("Stopping build queue...")
		s.buildQueue.Stop()
	}
	if s.notificationService != nil {
		log.Println("Stopping notification service...")
		s.notificationService.Close()
	}
	if s.cancelFunc != nil {
		s.cancelFunc()
	}
	if s.securityService != nil {
		log.Println("Stopping security scan workers...")
		s.securityService.Close()
	}
	if s.executor != nil {
		if closer, ok := s.executor.(interface{ Close() error }); ok {
			if err := closer.Close(); err != nil {
				log.Printf("Warning: Failed to close executor: %v", err)
			}
		}
	}
	if s.torManager != nil {
		if err := s.torManager.Close(); err != nil && shutdownErr == nil {
			shutdownErr = fmt.Errorf("close Tor service: %w", err)
		}
	}
	if s.i2pManager != nil {
		if err := s.i2pManager.Close(); err != nil && shutdownErr == nil {
			shutdownErr = fmt.Errorf("close I2P service: %w", err)
		}
	}
	s.backgroundTasks.Wait()
	if s.geoIPService != nil {
		if err := s.geoIPService.Close(); err != nil && shutdownErr == nil {
			shutdownErr = fmt.Errorf("close GeoIP databases: %w", err)
		}
	}
	if s.auditService != nil {
		if err := s.auditService.Close(); err != nil && shutdownErr == nil {
			shutdownErr = fmt.Errorf("close audit log: %w", err)
		}
	}
	if s.requestStats != nil {
		if err := s.requestStats.refreshAndPersist(shutdownCtx, s.db, time.Now()); err != nil {
			if shutdownErr != nil {
				shutdownErr = fmt.Errorf("server shutdown failed: %v; request statistics flush failed: %w", shutdownErr, err)
			} else {
				shutdownErr = fmt.Errorf("flush request statistics: %w", err)
			}
		}
	}
	if err := persistRateLimitCounters(shutdownCtx, s.db, s.requestLimiter, s.loginLimiter); err != nil {
		if shutdownErr == nil {
			shutdownErr = fmt.Errorf("flush rate-limit counters: %w", err)
		} else {
			shutdownErr = fmt.Errorf("%v; flush rate-limit counters: %w", shutdownErr, err)
		}
	}
	if err := s.flushTokenUsage(shutdownCtx); err != nil {
		if shutdownErr == nil {
			shutdownErr = fmt.Errorf("flush token use times: %w", err)
		} else {
			shutdownErr = fmt.Errorf("%v; flush token use times: %w", shutdownErr, err)
		}
	}
	if s.requestLogger != nil {
		s.requestLogger.stopSyslogQueue()
	}
	s.restoreRuntimeLogging()
	if s.cacheRuntime != nil {
		if err := s.cacheRuntime.client.Close(); err != nil && shutdownErr == nil {
			shutdownErr = fmt.Errorf("close cache client: %w", err)
		}
	}
	return shutdownErr
}

func (s *Server) runRateLimitPersistence(ctx context.Context) {
	ticker := time.NewTicker(30 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			flushCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
			if err := persistRateLimitCounters(flushCtx, s.db, s.requestLimiter, s.loginLimiter); err != nil {
				log.Printf("WARN: could not flush rate-limit counters: %v", err)
			}
			if err := s.flushTokenUsage(flushCtx); err != nil {
				log.Printf("WARN: could not flush token use times: %v", err)
			}
			cancel()
		}
	}
}

func (s *Server) flushTokenUsage(ctx context.Context) error {
	if s == nil || s.db == nil || (s.userService == nil && s.adminService == nil) {
		return nil
	}
	finalizers := make([]func(), 0, 4)
	err := s.db.WriteForTable(ctx, "tokens", func(tx *sql.Tx) error {
		if s.userService != nil {
			finalize, err := s.userService.FlushAPITokenLastUsedTx(ctx, tx)
			if err != nil {
				return err
			}
			finalizers = append(finalizers, finalize)
		}
		if s.adminService != nil {
			finalize, err := s.adminService.FlushAPITokenLastUsedTx(ctx, tx)
			if err != nil {
				return err
			}
			finalizers = append(finalizers, finalize)
		}
		if s.authManager != nil {
			finalize, err := s.authManager.FlushSessionActivityTx(ctx, tx)
			if err != nil {
				return err
			}
			finalizers = append(finalizers, finalize)
		}
		if s.adminSessions != nil {
			finalize, err := s.adminSessions.FlushSessionActivityTx(ctx, tx)
			if err != nil {
				return err
			}
			finalizers = append(finalizers, finalize)
		}
		return nil
	})
	if err != nil {
		return err
	}
	for _, finalize := range finalizers {
		finalize()
	}
	return nil
}

func (s *Server) runRequestStatsPersistence(ctx context.Context) {
	ticker := time.NewTicker(time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if err := s.requestStats.refreshAndPersist(ctx, s.db, time.Now()); err != nil {
				log.Printf("WARN: could not refresh public request statistics: %v", err)
			}
		}
	}
}

func (s *Server) handleJenkinsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	_, _ = fmt.Fprint(w, `{
		"mode": "NORMAL",
		"nodeDescription": "TachyonCI Server",
		"numExecutors": 2,
		"useSecurity": true,
		"jobs": []
	}`)
}

// serveOpenAPIJSON serves the OpenAPI specification in JSON format
func (s *Server) serveOpenAPIJSON(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, no-store")
	var document map[string]any
	if err := json.Unmarshal(swagger.SwaggerJSON, &document); err != nil {
		log.Printf("ERROR: embedded OpenAPI document is invalid: %v", err)
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.openapi_unavailable")
		return
	}
	if s.routeRegistry == nil {
		log.Printf("ERROR: OpenAPI route registry is unavailable")
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.openapi_unavailable")
		return
	}
	visible := make(map[string]map[string]struct{})
	for _, route := range s.routeRegistry.OpenAPIRoutes() {
		if visible[route.Path] == nil {
			visible[route.Path] = make(map[string]struct{})
		}
		visible[route.Path][strings.ToLower(route.Method)] = struct{}{}
	}
	paths, ok := document["paths"].(map[string]any)
	if !ok {
		log.Printf("ERROR: embedded OpenAPI document has no paths object")
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.openapi_unavailable")
		return
	}
	for path, rawItem := range paths {
		item, ok := rawItem.(map[string]any)
		if !ok {
			log.Printf("ERROR: embedded OpenAPI path %q is invalid", path)
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.openapi_unavailable")
			return
		}
		hasOperation := false
		for method := range item {
			if !isOpenAPIMethod(method) {
				continue
			}
			if _, found := visible[path][method]; found {
				hasOperation = true
				continue
			}
			delete(item, method)
		}
		if !hasOperation {
			delete(paths, path)
		}
	}
	if serverURL := s.publicServerURL(r); serverURL != "" {
		document["servers"] = []map[string]string{{"url": serverURL}}
	}
	encoded, err := json.MarshalIndent(document, "", "  ")
	if err != nil {
		log.Printf("ERROR: could not serialize request-specific OpenAPI document: %v", err)
		localizedHTTPError(w, r, http.StatusInternalServerError, "errors.openapi_unavailable")
		return
	}
	if _, err := w.Write(append(encoded, '\n')); err != nil {
		log.Printf("WARN: could not write OpenAPI document: %v", err)
	}
}

func isOpenAPIMethod(method string) bool {
	switch method {
	case "get", "post", "put", "patch", "delete", "head", "options", "trace":
		return true
	default:
		return false
	}
}
