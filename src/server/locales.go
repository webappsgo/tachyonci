package server

import (
	"net/http"
	"strings"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	"github.com/webappsgo/tachyonci/src/common/i18n"
)

func localizedHTTPError(w http.ResponseWriter, r *http.Request, status int, key string) {
	http.Error(w, i18n.T(requestPageLanguage(r), key), status)
}

func localizedAPIError(w http.ResponseWriter, r *http.Request, status int, key string) {
	apiresponse.ErrorForStatus(w, status, i18n.T(requestPageLanguage(r), key))
}

func (s *Server) handleLocale(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", http.MethodGet)
		localizedHTTPError(w, r, http.StatusMethodNotAllowed, "errors.method_not_allowed")
		return
	}
	name := strings.TrimPrefix(r.URL.Path, "/locales/")
	if strings.Contains(name, "/") || !strings.HasSuffix(name, ".json") {
		http.NotFound(w, r)
		return
	}
	locale, ok := i18n.LocaleFile(strings.TrimSuffix(name, ".json"))
	if !ok {
		http.NotFound(w, r)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Cache-Control", "public, max-age=3600")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(locale)
}
