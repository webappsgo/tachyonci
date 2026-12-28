package server

import (
	"crypto/sha256"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/webappsgo/tachyonci/src/admin"
)

func TestInFlightGuardSharesOnlyDuplicateBodiesInOneSession(t *testing.T) {
	server := &Server{inFlightStore: newInFlightStore()}
	var calls atomic.Int32
	handler := server.inFlightMiddleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		w.Header().Set("Location", "/saved")
		w.WriteHeader(http.StatusSeeOther)
		_, _ = fmt.Fprint(w, r.FormValue("value"))
	}))
	post := func(value string) *httptest.ResponseRecorder {
		t.Helper()
		request := httptest.NewRequest(http.MethodPost, "/server/settings", strings.NewReader("csrf_token=token&value="+value))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "session-1"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	first, duplicate := post("first"), post("first")
	if first.Code != http.StatusSeeOther || duplicate.Code != first.Code || duplicate.Header().Get("Location") != first.Header().Get("Location") || duplicate.Body.String() != first.Body.String() || calls.Load() != 1 {
		t.Fatalf("first=%d/%q duplicate=%d/%q calls=%d", first.Code, first.Body.String(), duplicate.Code, duplicate.Body.String(), calls.Load())
	}
	if changed := post("different"); changed.Body.String() != "different" || calls.Load() != 2 {
		t.Fatalf("different body was treated as duplicate: body=%q calls=%d", changed.Body.String(), calls.Load())
	}
}

func TestInFlightGuardConcurrentPostsWaitAndReplay(t *testing.T) {
	server := &Server{inFlightStore: newInFlightStore()}
	entered := make(chan struct{})
	release := make(chan struct{})
	var calls atomic.Int32
	handler := server.inFlightMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		close(entered)
		<-release
		w.Header().Set("Location", "/done")
		w.WriteHeader(http.StatusSeeOther)
	}))
	post := func(result chan<- *httptest.ResponseRecorder) {
		request := httptest.NewRequest(http.MethodPost, "/server/action", strings.NewReader("csrf_token=token&value=one"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: admin.AdminCookieName, Value: "session-1"})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		result <- response
	}
	firstResult, duplicateResult := make(chan *httptest.ResponseRecorder, 1), make(chan *httptest.ResponseRecorder, 1)
	go post(firstResult)
	<-entered
	go post(duplicateResult)
	close(release)
	first, duplicate := <-firstResult, <-duplicateResult
	if first.Code != http.StatusSeeOther || duplicate.Code != first.Code || duplicate.Header().Get("Location") != "/done" || calls.Load() != 1 {
		t.Fatalf("first=%d duplicate=%d location=%q calls=%d", first.Code, duplicate.Code, duplicate.Header().Get("Location"), calls.Load())
	}
}

func TestInFlightGuardExpiresCompletedKeysAfterFiveSeconds(t *testing.T) {
	store := newInFlightStore()
	key := inFlightKey{identity: sha256.Sum256([]byte("anonymous:192.0.2.1")), method: http.MethodPost, path: "/form"}
	result := &inFlightResult{ready: true, expires: time.Now().Add(inFlightRetention)}
	store.results[key] = result
	store.prune(result.expires.Add(time.Nanosecond))
	if len(store.results) != 0 {
		t.Fatalf("expired in-flight entries remain: %d", len(store.results))
	}
}

func TestInFlightGuardUsesOwnerCookieIdentity(t *testing.T) {
	server := &Server{inFlightStore: newInFlightStore()}
	var calls atomic.Int32
	handler := server.inFlightMiddleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		w.WriteHeader(http.StatusSeeOther)
	}))
	post := func(value string) *httptest.ResponseRecorder {
		request := httptest.NewRequest(http.MethodPost, "/projects", strings.NewReader("value=same"))
		request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
		request.AddCookie(&http.Cookie{Name: "owner_token_abcdefgh", Value: value})
		response := httptest.NewRecorder()
		handler.ServeHTTP(response, request)
		return response
	}
	first := post("owner-one")
	duplicate := post("owner-one")
	separateOwner := post("owner-two")
	if first.Code != http.StatusSeeOther || duplicate.Code != first.Code || separateOwner.Code != first.Code || calls.Load() != 2 {
		t.Fatalf("statuses=%d/%d/%d calls=%d", first.Code, duplicate.Code, separateOwner.Code, calls.Load())
	}
	for key := range server.inFlightStore.results {
		if strings.Contains(string(key.identity[:]), "owner-one") || strings.Contains(string(key.identity[:]), "owner-two") {
			t.Fatal("owner credential was retained in the in-flight identity key")
		}
	}
}

func TestInFlightBodyLimitErrorUsesRequestedLocale(t *testing.T) {
	server := &Server{inFlightStore: newInFlightStore()}
	handler := server.inFlightMiddleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {
		t.Fatal("oversized form was passed to the next handler")
	}))
	request := httptest.NewRequest(http.MethodPost, "/server/settings?lang=fr", strings.NewReader(strings.Repeat("a", inFlightBodyLimit+1)))
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response := httptest.NewRecorder()
	handler.ServeHTTP(response, request)
	if response.Code != http.StatusRequestEntityTooLarge {
		t.Fatalf("oversized form status = %d, want %d", response.Code, http.StatusRequestEntityTooLarge)
	}
	if !strings.Contains(response.Body.String(), "L’envoi du formulaire est trop volumineux ou illisible.") {
		t.Fatalf("body-limit error is not localized: %s", response.Body.String())
	}
}
