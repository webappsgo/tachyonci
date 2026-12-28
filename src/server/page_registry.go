package server

import (
	"net/http"
	"sort"
	"strings"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"github.com/webappsgo/tachyonci/src/config"
)

type HubPage struct {
	Path        string
	Title       string
	Description string
	Order       int
}

type pageRegistryEntry struct {
	Path                   string
	PageTitle              string
	PageDescription        string
	TitleKey               string
	DescriptionKey         string
	Order                  int
	Hub                    bool
	FooterLabelKey         string
	Enabled                func(*config.Config) bool
	HandlerID              string
	SitemapChangeFrequency string
	SitemapPriority        string
}

// registeredPageCatalog combines the public page registry with the currently
// mounted public and administrator pages. Admin paths are resolved from the
// configured path segment so metadata follows the actual router configuration.
func registeredPageCatalog(cfg *config.Config) []pageRegistryEntry {
	entries := append([]pageRegistryEntry(nil), serverPageRegistry...)
	seen := make(map[string]struct{}, len(entries))
	for _, entry := range entries {
		seen[entry.Path] = struct{}{}
	}
	appendEntry := func(entry pageRegistryEntry) {
		if _, exists := seen[entry.Path]; exists {
			return
		}
		seen[entry.Path] = struct{}{}
		entries = append(entries, entry)
	}
	for _, entry := range []pageRegistryEntry{
		{Path: "/", PageTitle: "Home", SitemapChangeFrequency: "daily", SitemapPriority: "1.0"},
		{Path: "/server/about", PageTitle: "About", SitemapChangeFrequency: "weekly", SitemapPriority: "0.8"},
		{Path: "/server/privacy", PageTitle: "Privacy", SitemapChangeFrequency: "weekly", SitemapPriority: "0.8"},
		{Path: "/server/terms", PageTitle: "Terms of Service", SitemapChangeFrequency: "weekly", SitemapPriority: "0.8"},
		{Path: "/server/dpo", PageTitle: "Data Protection Contact", SitemapChangeFrequency: "weekly", SitemapPriority: "0.8"},
		pageRegistryEntry{Path: "/server/contact", PageTitle: "Contact", Enabled: contactPageEnabled},
		pageRegistryEntry{Path: "/server/healthz", PageTitle: "Health", HandlerID: pageHandlerHealth},
		{Path: "/server/security", PageTitle: "Security", SitemapChangeFrequency: "weekly", SitemapPriority: "0.8"},
		{Path: "/server/security/policy", PageTitle: "Coordinated Disclosure Policy", SitemapChangeFrequency: "weekly", SitemapPriority: "0.8"},
		{Path: "/server/security/thanks", PageTitle: "Thank You", SitemapChangeFrequency: "weekly", SitemapPriority: "0.8"},
		pageRegistryEntry{Path: "/server/auth/login", PageTitle: "Sign in"},
		pageRegistryEntry{Path: "/server/auth/2fa", PageTitle: "Two-factor verification"},
		pageRegistryEntry{Path: "/server/auth/password/forgot", PageTitle: "Forgot Password"},
		pageRegistryEntry{Path: "/server/auth/password/reset/{token}", PageTitle: "Reset Password"},
		pageRegistryEntry{Path: "/server/auth/invite/server/{token}", PageTitle: "Accept Administrator Invitation"},
		pageRegistryEntry{Path: "/server/auth/username/forgot", PageTitle: "Forgot Username"},
		pageRegistryEntry{Path: "/server/security/report/{tracking_id}", PageTitle: "Security Report Status"},
		{Path: "/server/docs/swagger", PageTitle: "API Documentation", SitemapChangeFrequency: "weekly", SitemapPriority: "0.7"},
		{Path: "/server/docs/graphql", PageTitle: "GraphQL Documentation", SitemapChangeFrequency: "weekly", SitemapPriority: "0.7"},
	} {
		appendEntry(entry)
	}
	if cfg != nil && cfg.Server.UsersEnabled {
		for _, entry := range []pageRegistryEntry{
			{Path: "/server/auth/activate/{token}", PageTitle: "Activate Account"},
			{Path: "/server/auth/verify/{token}", PageTitle: "Verify Email"},
			{Path: "/server/auth/invite/user/{token}", PageTitle: "Accept User Invitation"},
			{Path: "/server/auth/register", PageTitle: "Create Account", Enabled: openRegistrationPagesEnabled},
			{Path: "/users", PageTitle: "Your Profile"},
			{Path: "/users/tokens", PageTitle: "API Tokens"},
			{Path: "/users/infrastructure", PageTitle: "Infrastructure Connections"},
			{Path: "/users/budgets", PageTitle: "Spending Budgets"},
			{Path: "/users/agents", PageTitle: "Agents"},
			{Path: "/users/{username}", PageTitle: "Public Profile"},
			{Path: "/projects", PageTitle: "Projects"},
			{Path: "/projects/{project_id}", PageTitle: "Project Details"},
			{Path: "/builds/{build_id}", PageTitle: "Build Details"},
			{Path: "/users/security", PageTitle: "Account Security"},
			{Path: "/users/security/password", PageTitle: "Change Password"},
			{Path: "/users/security/2fa", PageTitle: "Two-Factor Authentication"},
			{Path: "/users/security/recovery", PageTitle: "Recovery Keys"},
			{Path: "/users/security/sessions", PageTitle: "Active Sessions"},
			{Path: "/users/security/passkeys", PageTitle: "Passkeys"},
			{Path: "/users/settings", PageTitle: "Account Settings"},
			{Path: "/users/settings/privacy", PageTitle: "Privacy Settings"},
			{Path: "/users/settings/appearance", PageTitle: "Appearance Settings"},
			{Path: "/users/consents", PageTitle: "Privacy Consents"},
			{Path: "/users/notifications", PageTitle: "Notifications"},
			{Path: "/users/settings/notifications", PageTitle: "Notification Preferences"},
			{Path: "/users/data/export", PageTitle: "Export Your Data"},
			{Path: "/users/data/delete", PageTitle: "Delete Your Account"},
			{Path: "/users/data/requests/{request_id}", PageTitle: "Data Request Status"},
			{Path: "/users/data/requests/{request_id}/status", PageTitle: "Deletion Status"},
		} {
			appendEntry(entry)
		}
	}
	if cfg != nil && cfg.Server.HealthzRootEnabled {
		appendEntry(pageRegistryEntry{Path: "/healthz", PageTitle: "Health"})
	}
	adminRoot := "/server/administration"
	if cfg != nil && cfg.Server.AdminPath != "" {
		adminRoot = "/server/" + strings.Trim(cfg.Server.AdminPath, "/")
	}
	for _, entry := range []pageRegistryEntry{
		{Path: adminRoot + "/setup", PageTitle: "Administrator Setup"},
		{Path: adminRoot, PageTitle: "Dashboard"},
		{Path: adminRoot + "/settings", PageTitle: "Server Settings"},
		{Path: adminRoot + "/announcements", PageTitle: "Announcements"},
		{Path: adminRoot + "/footer", PageTitle: "Footer"},
		{Path: adminRoot + "/url", PageTitle: "URL Detection"},
		{Path: adminRoot + "/metrics", PageTitle: "Metrics"},
		{Path: adminRoot + "/info", PageTitle: "Server Info"},
		{Path: adminRoot + "/pages", PageTitle: "Pages"},
		{Path: adminRoot + "/pages/help", PageTitle: "Help Page"},
		{Path: adminRoot + "/pages/{page}", PageTitle: "Edit Page"},
		{Path: adminRoot + "/users", PageTitle: "Users"},
		{Path: adminRoot + "/users/roles", PageTitle: "Roles", Enabled: userPagesEnabled},
		{Path: adminRoot + "/users/roles/{id}", PageTitle: "Edit Role", Enabled: userPagesEnabled},
		{Path: adminRoot + "/scheduler", PageTitle: "Scheduler"},
		{Path: adminRoot + "/agents", PageTitle: "Agents"},
		{Path: adminRoot + "/agents/add", PageTitle: "Add Agent"},
		{Path: adminRoot + "/agents/remove", PageTitle: "Remove Agent"},
		{Path: adminRoot + "/agents/{agent}", PageTitle: "Agent Details"},
		{Path: adminRoot + "/email", PageTitle: "Email"},
		{Path: adminRoot + "/email/templates", PageTitle: "Email Templates"},
		{Path: adminRoot + "/email/templates/{name}", PageTitle: "Edit Email Template"},
		{Path: adminRoot + "/users/invites", PageTitle: "Invitations", Enabled: userPagesEnabled},
		{Path: adminRoot + "/logs/audit", PageTitle: "Audit Logs"},
		{Path: adminRoot + "/compliance", PageTitle: "Compliance"},
		{Path: adminRoot + "/compliance/breaches", PageTitle: "Compliance Breaches"},
		{Path: adminRoot + "/compliance/breaches/{breach_id}", PageTitle: "Breach Details"},
		{Path: adminRoot + "/compliance/breaches/{breach_id}/investigate", PageTitle: "Investigate Breach"},
		{Path: adminRoot + "/security/blocked-ips", PageTitle: "Blocked IPs"},
		{Path: adminRoot + "/security/settings", PageTitle: "Security Settings"},
		{Path: adminRoot + "/security/ratelimit", PageTitle: "Rate Limiting"},
		{Path: adminRoot + "/security/policy", PageTitle: "Disclosure Policy"},
		{Path: adminRoot + "/security/locked-accounts", PageTitle: "Locked Accounts"},
		{Path: adminRoot + "/security/reports", PageTitle: "Security Reports"},
		{Path: adminRoot + "/security/reports/{tracking_id}", PageTitle: "Security Report"},
		{Path: adminRoot + "/security/auth", PageTitle: "Authentication Settings"},
		{Path: adminRoot + "/security/auth/{kind}", PageTitle: "Identity Providers"},
		{Path: adminRoot + "/security/auth/oidc", PageTitle: "Identity Providers"},
		{Path: adminRoot + "/security/auth/oidc/new", PageTitle: "Add OIDC Provider"},
		{Path: adminRoot + "/security/auth/oidc/{provider}", PageTitle: "OIDC Provider"},
		{Path: adminRoot + "/security/auth/ldap", PageTitle: "LDAP Providers"},
		{Path: adminRoot + "/security/auth/ldap/new", PageTitle: "Add LDAP Provider"},
		{Path: adminRoot + "/security/auth/ldap/{provider}", PageTitle: "LDAP Provider"},
		{Path: adminRoot + "/security/auth/saml", PageTitle: "SAML Providers"},
		{Path: adminRoot + "/security/auth/saml/new", PageTitle: "Add SAML Provider"},
		{Path: adminRoot + "/security/auth/saml/{provider}", PageTitle: "SAML Provider"},
		{Path: adminRoot + "/nodes", PageTitle: "Nodes"},
		{Path: adminRoot + "/nodes/add", PageTitle: "Add Node"},
		{Path: adminRoot + "/nodes/settings", PageTitle: "Node Settings"},
		{Path: adminRoot + "/nodes/remove", PageTitle: "Remove Node"},
		{Path: adminRoot + "/nodes/{node}", PageTitle: "Node Details"},
		{Path: adminRoot + "/admins", PageTitle: "Administrators"},
		{Path: adminRoot + "/moderation/users/{id}", PageTitle: "User Moderation", Enabled: userPagesEnabled},
		{Path: adminRoot + "/{admin_username}/profile", PageTitle: "Administrator Profile"},
		{Path: adminRoot + "/{admin_username}/profile/security", PageTitle: "Administrator Security"},
		{Path: adminRoot + "/{admin_username}/preferences", PageTitle: "Administrator Preferences"},
		{Path: adminRoot + "/{admin_username}/notifications", PageTitle: "Administrator Notifications"},
		{Path: adminRoot + "/{admin_username}/notifications/preferences", PageTitle: "Administrator Notification Preferences"},
	} {
		if strings.HasSuffix(entry.Path, "/users") {
			entry.Enabled = userPagesEnabled
		}
		appendEntry(entry)
	}
	for _, section := range adminSectionDefinitions {
		if section.Path == "/moderation/users" || section.Path == "/users/invites" {
			if cfg == nil || !cfg.Server.UsersEnabled {
				continue
			}
		}
		appendEntry(pageRegistryEntry{
			Path: adminRoot + section.Path, PageTitle: section.Title, PageDescription: section.Description,
		})
	}
	for i := range entries {
		if entries[i].PageTitle == "" && entries[i].TitleKey != "" {
			entries[i].PageTitle = i18n.T("en", entries[i].TitleKey)
		}
		if entries[i].PageDescription == "" && entries[i].DescriptionKey != "" {
			entries[i].PageDescription = i18n.T("en", entries[i].DescriptionKey)
		}
	}
	return entries
}

type pageActionEntry struct {
	Path      string
	Method    string
	Auth      string
	Enabled   func(*config.Config) bool
	HandlerID string
}

const (
	pageHandlerAbout          = "about"
	pageHandlerPrivacy        = "privacy"
	pageHandlerTerms          = "terms"
	pageHandlerDPO            = "dpo"
	pageHandlerContact        = "contact"
	pageHandlerSecurity       = "security"
	pageHandlerSecurityPolicy = "security-policy"
	pageHandlerSecurityThanks = "security-thanks"
	pageHandlerSecurityReport = "security-report"
	pageHandlerAdminSection   = "admin-section"
	pageHandlerAdminRoles     = "admin-roles"
	pageHandlerLogin          = "login"
	pageHandlerLogout         = "logout"
	pageHandlerPasswordChange = "password-change"
	pageHandlerPasswordForgot = "password-forgot"
	pageHandlerPasswordReset  = "password-reset"
	pageHandlerUsernameForgot = "username-forgot"
	pageHandlerTOTPLogin      = "totp-login"
	pageHandlerTOTPRecovery   = "totp-recovery"
	pageHandlerHelp           = "help"
	pageHandlerPreferences    = "preferences"
	pageHandlerSync           = "sync"
	pageHandlerMCPHelp        = "mcp-help"
	pageHandlerPasskeyLogin   = "passkey-login"
	pageHandlerHealth         = "health"
)

var serverPageRegistry = []pageRegistryEntry{
	{Path: "/server/auth/login", TitleKey: "login.title", HandlerID: pageHandlerLogin},
	{Path: "/server/auth/password/change-required", TitleKey: "forced_password.title", HandlerID: pageHandlerPasswordChange},
	{Path: "/server/auth/password/forgot", TitleKey: "password_forgot.title", HandlerID: pageHandlerPasswordForgot},
	{Path: "/server/auth/password/reset/{token}", TitleKey: "password_reset.title", HandlerID: pageHandlerPasswordReset},
	{Path: "/server/auth/2fa", TitleKey: "admin_totp_login.title", HandlerID: pageHandlerTOTPLogin},
	{Path: "/server/auth/username/forgot", TitleKey: "username_forgot.title", HandlerID: pageHandlerUsernameForgot},
	{
		Path:                   "/server/security",
		TitleKey:               "security_public_page.title",
		HandlerID:              pageHandlerSecurity,
		SitemapChangeFrequency: "weekly",
		SitemapPriority:        "0.8",
	},
	{
		Path:                   "/server/security/policy",
		TitleKey:               "security_policy_public_page.title",
		HandlerID:              pageHandlerSecurityPolicy,
		SitemapChangeFrequency: "weekly",
		SitemapPriority:        "0.8",
	},
	{
		Path:                   "/server/security/thanks",
		TitleKey:               "security_thanks_page.title",
		HandlerID:              pageHandlerSecurityThanks,
		SitemapChangeFrequency: "weekly",
		SitemapPriority:        "0.8",
	},
	{
		Path:      "/server/security/report/{tracking_id}",
		TitleKey:  "security_report_status_page.title",
		HandlerID: pageHandlerSecurityReport,
	},
	{
		Path:                   "/server/about",
		PageTitle:              "About",
		TitleKey:               "about.title",
		HandlerID:              pageHandlerAbout,
		SitemapChangeFrequency: "weekly",
		SitemapPriority:        "0.8",
	},
	{
		Path:                   "/server/privacy",
		PageTitle:              "Privacy",
		TitleKey:               "privacy_page.title",
		HandlerID:              pageHandlerPrivacy,
		SitemapChangeFrequency: "weekly",
		SitemapPriority:        "0.8",
	},
	{
		Path:                   "/server/terms",
		PageTitle:              "Terms of Service",
		TitleKey:               "terms_page.title",
		HandlerID:              pageHandlerTerms,
		SitemapChangeFrequency: "weekly",
		SitemapPriority:        "0.8",
	},
	{
		Path:                   "/server/dpo",
		PageTitle:              "Data Protection Contact",
		TitleKey:               "dpo_page.title",
		HandlerID:              pageHandlerDPO,
		SitemapChangeFrequency: "weekly",
		SitemapPriority:        "0.8",
	},
	{
		Path:      "/server/contact",
		PageTitle: "Contact",
		TitleKey:  "contact_security_page.title_general",
		Enabled:   contactPageEnabled,
		HandlerID: pageHandlerContact,
	},
	{
		Path:                   "/server/help",
		TitleKey:               "footer_pages.help",
		FooterLabelKey:         "footer_pages.help",
		Hub:                    true,
		Enabled:                alwaysAvailablePage,
		HandlerID:              pageHandlerHelp,
		SitemapChangeFrequency: "weekly",
		SitemapPriority:        "0.8",
	},
	{
		Path:           "/server/preferences",
		TitleKey:       "footer_pages.preferences",
		FooterLabelKey: "footer_pages.preferences",
		Hub:            true,
		Enabled:        alwaysAvailablePage,
		HandlerID:      pageHandlerPreferences,
	},
	{
		Path:           "/server/preferences/sync",
		TitleKey:       "preferences_pages.sync_title",
		DescriptionKey: "preferences_pages.sync_desc",
		Order:          10,
		Enabled:        alwaysAvailablePage,
		HandlerID:      pageHandlerSync,
	},
	{
		Path:                   "/server/help/mcp",
		TitleKey:               "help_pages.mcp_title",
		DescriptionKey:         "help_pages.mcp_desc",
		Order:                  10,
		Enabled:                alwaysAvailablePage,
		HandlerID:              pageHandlerMCPHelp,
		SitemapChangeFrequency: "weekly",
		SitemapPriority:        "0.8",
	},
	{
		Path:      "/server/auth/passkey",
		TitleKey:  "login.passkey_sign_in",
		Enabled:   alwaysAvailablePage,
		HandlerID: pageHandlerPasskeyLogin,
	},
}

var pageActionRegistry = []pageActionEntry{
	{Path: "/server/auth/login", Method: http.MethodPost, HandlerID: pageHandlerLogin},
	{Path: "/server/auth/logout", Method: http.MethodPost, HandlerID: pageHandlerLogout},
	{Path: "/server/auth/password/change-required", Method: http.MethodPost, HandlerID: pageHandlerPasswordChange},
	{Path: "/server/auth/password/forgot", Method: http.MethodPost, HandlerID: pageHandlerPasswordForgot},
	{Path: "/server/auth/password/reset/{token}", Method: http.MethodPost, HandlerID: pageHandlerPasswordReset},
	{Path: "/server/auth/2fa", Method: http.MethodPost, HandlerID: pageHandlerTOTPLogin},
	{Path: "/server/auth/recovery/use", Method: http.MethodPost, HandlerID: pageHandlerTOTPRecovery},
	{Path: "/server/auth/username/forgot", Method: http.MethodPost, HandlerID: pageHandlerUsernameForgot},
	{Path: "/server/contact", Method: http.MethodPost, Enabled: contactPageEnabled, HandlerID: pageHandlerContact},
	{Path: "/server/preferences", Method: http.MethodPost, Enabled: alwaysAvailablePage, HandlerID: pageHandlerPreferences},
	{Path: "/server/preferences/sync", Method: http.MethodPost, Enabled: alwaysAvailablePage, HandlerID: pageHandlerSync},
	{Path: "/server/preferences/sync/import", Method: http.MethodGet, Enabled: alwaysAvailablePage, HandlerID: pageHandlerSync},
}

func userPagesEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Server.UsersEnabled
}

func openRegistrationPagesEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Server.UsersEnabled && cfg.Server.RegistrationMode == "open"
}

func contactPageEnabled(cfg *config.Config) bool {
	return cfg != nil && cfg.Server.ContactPage.Enabled
}

func alwaysAvailablePage(*config.Config) bool { return true }

func pageRegistryEnabled(entry pageRegistryEntry, cfg *config.Config) bool {
	return entry.Enabled == nil || entry.Enabled(cfg)
}

func registeredHubPages(prefix string, cfg *config.Config, lang string) []HubPage {
	pages := make([]HubPage, 0)
	for _, entry := range registeredPageCatalog(cfg) {
		if entry.Hub || !pageRegistryEnabled(entry, cfg) || !strings.HasPrefix(entry.Path, prefix+"/") {
			continue
		}
		if strings.Contains(strings.TrimPrefix(entry.Path, prefix+"/"), "/") {
			continue
		}
		pages = append(pages, HubPage{
			Path:        entry.Path,
			Title:       i18n.T(lang, entry.TitleKey),
			Description: i18n.T(lang, entry.DescriptionKey),
			Order:       entry.Order,
		})
	}
	sort.Slice(pages, func(i, j int) bool {
		if pages[i].Order == pages[j].Order {
			return pages[i].Path < pages[j].Path
		}
		return pages[i].Order < pages[j].Order
	})
	return pages
}

func registeredHub(prefix string, cfg *config.Config, lang string) (string, string) {
	for _, entry := range registeredPageCatalog(cfg) {
		if entry.Hub && entry.Path == prefix && pageRegistryEnabled(entry, cfg) {
			return entry.Path, i18n.T(lang, entry.FooterLabelKey)
		}
	}
	return "", ""
}

func registeredServerPage(path string, cfg *config.Config) (pageRegistryEntry, bool) {
	for _, entry := range registeredPageCatalog(cfg) {
		if pagePathMatches(entry.Path, path) && pageRegistryEnabled(entry, cfg) {
			return entry, true
		}
	}
	return pageRegistryEntry{}, false
}

func publicIndexableServerPage(path string, cfg *config.Config) bool {
	if cfg == nil {
		return false
	}
	allow := cleanRobotsRules(cfg.Server.Robots.Allow)
	if len(allow) == 0 {
		allow = []string{"/", "/api"}
	}
	deny := cleanRobotsRules(cfg.Server.Robots.Deny)
	if len(deny) == 0 {
		adminPath := cfg.Server.AdminPath
		if adminPath == "" {
			adminPath = "administration"
		}
		deny = []string{"/server/" + adminPath}
	}
	if !robotsPathAllowed(path, allow, deny) {
		return false
	}
	for _, entry := range registeredPageCatalog(cfg) {
		if entry.SitemapChangeFrequency == "" || !pageRegistryEnabled(entry, cfg) {
			continue
		}
		if pagePathMatches(entry.Path, path) {
			return true
		}
	}
	return false
}

func pagePathMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for i := range patternParts {
		if strings.HasPrefix(patternParts[i], "{") && strings.HasSuffix(patternParts[i], "}") {
			if pathParts[i] == "" {
				return false
			}
			continue
		}
		if patternParts[i] != pathParts[i] {
			return false
		}
	}
	return true
}

func registeredPagePaths(cfg *config.Config) map[string]pageRegistryEntry {
	pages := make(map[string]pageRegistryEntry)
	for _, entry := range registeredPageCatalog(cfg) {
		if pageRegistryEnabled(entry, cfg) {
			pages[entry.Path] = entry
		}
	}
	return pages
}

func registerServerPageRoutes(s *Server) {
	for _, entry := range registeredPageCatalog(s.config) {
		if !pageRegistryEnabled(entry, s.config) || entry.HandlerID == "" {
			continue
		}
		summary := entry.PageTitle
		if summary == "" {
			summary = i18n.T("en", entry.TitleKey)
		}
		s.addRegisteredRoute(Route{
			Method: http.MethodGet, Kind: string(RouteClassPage), Path: entry.Path,
			OperationID: routeOperationID(http.MethodGet, entry.Path), Summary: summary,
			Auth: "none", Handler: serverPageHandler(s, entry.HandlerID).ServeHTTP,
		})
	}
	for _, action := range registeredPageActions(s.config) {
		if action.Enabled != nil && !action.Enabled(s.config) {
			continue
		}
		if action.HandlerID == "" {
			continue
		}
		auth := action.Auth
		if auth == "" {
			auth = "none"
		}
		handler := serverPageHandler(s, action.HandlerID)
		if auth == "operator" {
			handler = s.requireServerAdmin(handler)
		}
		s.addRegisteredRoute(Route{
			Method: action.Method, Kind: string(RouteClassPage), Path: action.Path,
			OperationID: routeOperationID(action.Method, action.Path),
			Summary:     pageActionSummary(action), Auth: auth,
			Handler: handler.ServeHTTP,
		})
	}
}

func registeredPageActions(cfg *config.Config) []pageActionEntry {
	actions := append([]pageActionEntry(nil), pageActionRegistry...)
	if cfg == nil || strings.TrimSpace(cfg.Server.AdminPath) == "" {
		return actions
	}
	if cfg.Server.UsersEnabled {
		rolesPath := "/server/" + strings.Trim(cfg.Server.AdminPath, "/") + "/users/roles"
		for _, path := range []string{rolesPath, rolesPath + "/{id}", rolesPath + "/{id}/delete"} {
			actions = append(actions, pageActionEntry{
				Path: path, Method: http.MethodPost, Auth: "operator", Enabled: userPagesEnabled, HandlerID: pageHandlerAdminRoles,
			})
		}
	}
	for _, action := range []string{"generate", "publish", "rotate", "export", "import", "delete"} {
		actions = append(actions, pageActionEntry{
			Path:      "/server/" + cfg.Server.AdminPath + "/security/keypair/" + action,
			Method:    http.MethodPost,
			Auth:      "operator",
			HandlerID: pageHandlerAdminSection,
		})
	}
	actions = append(actions, pageActionEntry{
		Path:   "/server/" + cfg.Server.AdminPath + "/security/secrets/{name}/rotate",
		Method: http.MethodPost, Auth: "operator", HandlerID: pageHandlerAdminSection,
	})
	for _, action := range []string{"database", "database/test", "logs/settings", "logs/test-format"} {
		actions = append(actions, pageActionEntry{
			Path:      "/server/" + cfg.Server.AdminPath + "/" + action,
			Method:    http.MethodPost,
			Auth:      "operator",
			HandlerID: pageHandlerAdminSection,
		})
	}
	return actions
}

func pageActionSummary(action pageActionEntry) string {
	switch action.Method + " " + action.Path {
	case "POST /server/auth/login":
		return "Sign in"
	case "POST /server/auth/logout":
		return "Sign out"
	case "POST /server/auth/password/change-required":
		return "Change a required password"
	case "POST /server/auth/password/forgot":
		return "Request a password reset"
	case "POST /server/auth/password/reset/{token}":
		return "Reset a password"
	case "POST /server/auth/2fa":
		return "Verify a two-factor sign-in"
	case "POST /server/auth/recovery/use":
		return "Use a two-factor recovery key"
	case "POST /server/auth/username/forgot":
		return "Request a username reminder"
	case "POST /server/contact":
		return "Submit contact form"
	case "POST /server/preferences":
		return "Save site preferences"
	case "POST /server/preferences/sync":
		return "Create a preference sync link"
	case "GET /server/preferences/sync/import":
		return "Import preferences from a sync link"
	case "POST /server/{admin_path}/database":
		return "Save database connection settings"
	case "POST /server/{admin_path}/database/test":
		return "Test database connection settings"
	case "POST /server/{admin_path}/logs/settings":
		return "Save log settings"
	case "POST /server/{admin_path}/logs/test-format":
		return "Preview a log format"
	default:
		switch {
		case strings.HasSuffix(action.Path, "/database") && action.Method == http.MethodPost:
			return "Save database connection settings"
		case strings.HasSuffix(action.Path, "/database/test") && action.Method == http.MethodPost:
			return "Test database connection settings"
		case strings.HasSuffix(action.Path, "/logs/settings") && action.Method == http.MethodPost:
			return "Save log settings"
		case strings.HasSuffix(action.Path, "/logs/test-format") && action.Method == http.MethodPost:
			return "Preview a log format"
		}
		return action.Method + " " + action.Path
	}
}

func (s *Server) addRegisteredRoute(route Route) {
	if s.routeRegistry == nil {
		s.routeRegistry = NewRouteRegistry(s.router, s.routeConditionEnabled)
	}
	if err := s.routeRegistry.Add(route); err != nil {
		panic(err)
	}
}

func serverPageHandler(s *Server, id string) http.Handler {
	switch id {
	case pageHandlerHealth:
		return http.HandlerFunc(s.healthzHeadHandler(s.handleHealthzHTML))
	case pageHandlerLogin:
		return http.HandlerFunc(s.handleLoginPage)
	case pageHandlerLogout:
		return http.HandlerFunc(s.handleLogoutPage)
	case pageHandlerPasswordChange:
		return http.HandlerFunc(s.handlePasswordChangeRequiredPage)
	case pageHandlerPasswordForgot:
		return http.HandlerFunc(s.handleAuthPasswordForgotPage)
	case pageHandlerPasswordReset:
		return http.HandlerFunc(s.handleAuthPasswordResetPage)
	case pageHandlerUsernameForgot:
		return http.HandlerFunc(s.handleAuthUsernameForgotPage)
	case pageHandlerTOTPLogin:
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Method == http.MethodGet {
				s.handleAdminTOTPLoginPage(w, r)
				return
			}
			s.handleAdminTOTPVerifyAPI(w, r)
		})
	case pageHandlerTOTPRecovery:
		return http.HandlerFunc(s.handleAdminTOTPRecoveryAPI)
	case pageHandlerSecurity:
		return http.HandlerFunc(s.handleSecurityOverview)
	case pageHandlerSecurityPolicy:
		return http.HandlerFunc(s.handleSecurityPolicy)
	case pageHandlerSecurityThanks:
		return http.HandlerFunc(s.handleSecurityThanks)
	case pageHandlerSecurityReport:
		return http.HandlerFunc(s.handleSecurityReportStatus)
	case pageHandlerAdminSection:
		return http.HandlerFunc(s.handleAdminSection)
	case pageHandlerAdminRoles:
		return http.HandlerFunc(s.handleAdminRolesPage)
	case pageHandlerAbout:
		return http.HandlerFunc(s.handleServerAbout)
	case pageHandlerPrivacy:
		return http.HandlerFunc(s.handleServerPrivacy)
	case pageHandlerTerms:
		return http.HandlerFunc(s.handleServerTerms)
	case pageHandlerDPO:
		return http.HandlerFunc(s.handleServerDPO)
	case pageHandlerContact:
		return http.HandlerFunc(s.handleServerContact)
	case pageHandlerHelp:
		return http.HandlerFunc(s.handleServerHelp)
	case pageHandlerPreferences:
		return http.HandlerFunc(s.handlePreferences)
	case pageHandlerSync:
		return http.HandlerFunc(s.handlePreferenceSync)
	case pageHandlerMCPHelp:
		return http.HandlerFunc(s.handleServerMCPHelp)
	case pageHandlerPasskeyLogin:
		return http.HandlerFunc(s.handleLoginPage)
	default:
		return http.NotFoundHandler()
	}
}
