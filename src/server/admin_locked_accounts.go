package server

import (
	"net/http"
	"strconv"
	"strings"

	"github.com/webappsgo/tachyonci/src/admin"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	users "github.com/webappsgo/tachyonci/src/user"
)

type adminLockedAccountsPageData struct {
	PageData
	Accounts []users.LockedAccount
	Error    string
}

func (s *Server) handleAdminLockedAccountsPage(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodPost {
		w.Header().Set("Allow", "GET, POST")
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	account := admin.FromContext(r.Context())
	if account == nil {
		http.Redirect(w, r, "/server/auth/login", http.StatusSeeOther)
		return
	}
	base := "/server/" + s.config.Server.AdminPath + "/security/locked-accounts"
	if r.Method == http.MethodPost {
		parts := strings.Split(strings.Trim(strings.TrimPrefix(r.URL.Path, base+"/"), "/"), "/")
		if len(parts) != 3 || parts[2] != "unlock" || !s.validateSetupFormCSRF(r) {
			s.rejectCSRF(w, r)
			return
		}
		id, err := strconv.Atoi(parts[1])
		if err != nil || id < 1 {
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.account_id_invalid")
			return
		}
		switch parts[0] {
		case "user":
			err = s.userService.UnlockAccount(r.Context(), id)
		case "admin":
			err = s.adminService.UnlockAccount(r.Context(), id)
		default:
			localizedHTTPError(w, r, http.StatusBadRequest, "errors.account_kind_invalid")
			return
		}
		if err != nil {
			localizedHTTPError(w, r, http.StatusInternalServerError, "errors.account_unlock_failed")
			return
		}
		http.Redirect(w, r, base, http.StatusSeeOther)
		return
	}
	locked, err := s.userService.ListLockedAccounts(r.Context())
	if err == nil {
		var admins []admin.Account
		admins, err = s.adminService.ListLockedAccounts(r.Context())
		for _, lockedAdmin := range admins {
			locked = append(locked, users.LockedAccount{Kind: "admin", ID: lockedAdmin.ID, LockedUntil: lockedAdmin.LockedUntil})
		}
	}
	if err != nil {
		s.handleError(w, r, http.StatusInternalServerError, i18n.T(requestPageLanguage(r), "admin_locked_accounts.load_error"), err)
		return
	}
	if locked == nil {
		locked = []users.LockedAccount{}
	}
	page := adminLockedAccountsPageData{PageData: PageData{
		Title: i18n.T(requestPageLanguage(r), "admin_locked_accounts.title"), Active: "security", User: &UserContext{ID: int64(account.ID), Username: account.Username, Email: account.Email, IsAdmin: true},
	}, Accounts: locked}
	s.populatePageData(&page.PageData, r)
	page.NoIndex = true
	page.CSRFToken = s.GetCSRFToken(r)
	s.SetCSRFCookie(w, page.CSRFToken, r)
	w.Header().Set("Cache-Control", "no-store")
	if err := s.templateRenderer.Render(w, "layout/admin.tmpl", "admin/locked_accounts.tmpl", page); err != nil {
		s.handleError(w, r, http.StatusInternalServerError, "Locked accounts page could not be rendered", err)
	}
}
