package server

import (
	"net/http"
	"strconv"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	users "github.com/webappsgo/tachyonci/src/user"
)

func (s *Server) handleLockedAccountsAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	locked, err := s.userService.ListLockedAccounts(r.Context())
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.locked_accounts_list_failed")
		return
	}
	admins, err := s.adminService.ListLockedAccounts(r.Context())
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusInternalServerError, "errors.locked_accounts_list_failed")
		return
	}
	for _, account := range admins {
		locked = append(locked, users.LockedAccount{Kind: "admin", ID: account.ID, LockedUntil: account.LockedUntil})
	}
	if locked == nil {
		locked = []users.LockedAccount{}
	}
	apiresponse.Write(w, http.StatusOK, locked)
}

func (s *Server) handleUnlockAccountAPI(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodDelete {
		apiresponse.ErrorForStatusKey(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	kind, rawID := r.PathValue("kind"), r.PathValue("id")
	id, err := strconv.Atoi(rawID)
	if err != nil || id < 1 {
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "Invalid account ID")
		return
	}
	switch kind {
	case "user":
		err = s.userService.UnlockAccount(r.Context(), id)
	case "admin":
		err = s.adminService.UnlockAccount(r.Context(), id)
	default:
		apiresponse.ErrorForStatus(w, http.StatusBadRequest, "Invalid account kind")
		return
	}
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "Unable to unlock account")
		return
	}
	apiresponse.Write(w, http.StatusOK, map[string]string{"status": "unlocked"})
}
