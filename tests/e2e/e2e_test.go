//go:build e2e

package e2e

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/chromedp/cdproto/dom"
	"github.com/chromedp/cdproto/emulation"
	"github.com/chromedp/cdproto/input"
	"github.com/chromedp/cdproto/network"
	cdppage "github.com/chromedp/cdproto/page"
	"github.com/chromedp/cdproto/runtime"
	"github.com/chromedp/cdproto/serviceworker"
	"github.com/chromedp/cdproto/storage"
	"github.com/chromedp/chromedp"
	"github.com/chromedp/chromedp/kb"
	"github.com/webappsgo/tachyonci/src/common/i18n"
	"gopkg.in/yaml.v3"
)

const (
	e2eUsername = "e2e-administrator"
	e2ePassword = "test-only-password-42"
)

func baseURL(t *testing.T) string {
	t.Helper()
	value := strings.TrimRight(os.Getenv("E2E_BASE_URL"), "/")
	if value == "" {
		t.Fatal("E2E_BASE_URL is required")
	}
	return value
}

func e2eHTTPClient(t *testing.T) *http.Client {
	t.Helper()
	caPath := os.Getenv("E2E_CA_CERT")
	if caPath == "" {
		t.Fatal("E2E_CA_CERT is required")
	}
	ca, err := os.ReadFile(caPath)
	if err != nil {
		t.Fatalf("read E2E CA certificate: %v", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(ca) {
		t.Fatal("E2E_CA_CERT contains no valid certificates")
	}
	return &http.Client{
		Timeout: 10 * time.Second,
		Transport: &http.Transport{TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
			RootCAs:    roots,
		}},
	}
}

func e2eHTMLGet(t *testing.T, client *http.Client, target string) (*http.Response, error) {
	t.Helper()
	request, err := http.NewRequest(http.MethodGet, target, nil)
	if err != nil {
		return nil, err
	}
	request.Header.Set("Accept", "text/html")
	return client.Do(request)
}

func e2eOperatorToken(t *testing.T) string {
	t.Helper()
	path := os.Getenv("E2E_SECRETS_FILE")
	if path == "" {
		t.Fatal("E2E_SECRETS_FILE is required")
	}
	contents, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read operator token file: %v", err)
	}
	var secrets struct {
		Server struct {
			Token string `yaml:"token"`
		} `yaml:"server"`
	}
	if err := yaml.Unmarshal(contents, &secrets); err != nil {
		t.Fatalf("parse operator token file: %v", err)
	}
	if secrets.Server.Token == "" {
		t.Fatal("server.token is missing from the E2E secrets file")
	}
	return secrets.Server.Token
}

func browserContext(t *testing.T) context.Context {
	return browserContextWithTimeout(t, 90*time.Second)
}

func browserContextWithTimeout(t *testing.T, timeout time.Duration) context.Context {
	t.Helper()
	endpoint := os.Getenv("E2E_BROWSER_URL")
	if endpoint == "" {
		t.Fatal("E2E_BROWSER_URL is required")
	}
	allocCtx, cancelAlloc := chromedp.NewRemoteAllocator(context.Background(), endpoint)
	ctx, cancelBrowser := chromedp.NewContext(allocCtx)
	t.Cleanup(func() {
		cancelBrowser()
		cancelAlloc()
	})
	ctx, cancelTimeout := context.WithTimeout(ctx, timeout)
	t.Cleanup(cancelTimeout)
	return ctx
}

func saveArtifactOnFailure(t *testing.T, name string, data []byte) {
	t.Helper()
	directory := os.Getenv("E2E_ARTIFACT_DIR")
	if directory == "" {
		return
	}
	name = regexp.MustCompile(`[^a-zA-Z0-9._-]+`).ReplaceAllString(name, "_")
	t.Cleanup(func() {
		if !t.Failed() || len(data) == 0 {
			return
		}
		path := filepath.Join(directory, name)
		if err := os.WriteFile(path, data, 0o600); err != nil {
			t.Logf("write failure artifact %s: %v", name, err)
		}
	})
}

func captureBrowserFailureArtifacts(t *testing.T, ctx context.Context) {
	t.Helper()
	if os.Getenv("E2E_ARTIFACT_DIR") == "" {
		return
	}
	t.Cleanup(func() {
		if !t.Failed() {
			return
		}
		captureCtx, cancelCapture := context.WithTimeout(ctx, 10*time.Second)
		defer cancelCapture()
		var screenshot []byte
		var pageHTML string
		if err := chromedp.Run(captureCtx, chromedp.CaptureScreenshot(&screenshot), chromedp.OuterHTML("html", &pageHTML)); err != nil {
			t.Logf("capture browser failure artifacts: %v", err)
			return
		}
		name := regexp.MustCompile(`[^a-zA-Z0-9._-]+`).ReplaceAllString(t.Name(), "_")
		for filename, data := range map[string][]byte{
			name + ".html": []byte(pageHTML),
			name + ".png":  screenshot,
		} {
			if err := os.WriteFile(filepath.Join(os.Getenv("E2E_ARTIFACT_DIR"), filename), data, 0o600); err != nil {
				t.Logf("write browser failure artifact %s: %v", filename, err)
			}
		}
	})
}

func mouseClick(selector string) chromedp.Action {
	return chromedp.ActionFunc(func(ctx context.Context) error {
		document, err := dom.GetDocument().WithDepth(-1).Do(ctx)
		if err != nil {
			return err
		}
		nodeID, err := dom.QuerySelector(document.NodeID, selector).Do(ctx)
		if err != nil {
			return err
		}
		if nodeID == 0 {
			return fmt.Errorf("selector %q did not match an element", selector)
		}
		box, err := dom.GetBoxModel().WithNodeID(nodeID).Do(ctx)
		if err != nil {
			return err
		}
		if len(box.Content) != 8 {
			return fmt.Errorf("selector %q has no clickable box", selector)
		}
		x := (box.Content[0] + box.Content[2] + box.Content[4] + box.Content[6]) / 4
		y := (box.Content[1] + box.Content[3] + box.Content[5] + box.Content[7]) / 4
		if err := input.DispatchMouseEvent(input.MouseMoved, x, y).Do(ctx); err != nil {
			return err
		}
		if err := input.DispatchMouseEvent(input.MousePressed, x, y).WithButton(input.Left).WithButtons(1).WithClickCount(1).Do(ctx); err != nil {
			return err
		}
		return input.DispatchMouseEvent(input.MouseReleased, x, y).WithButton(input.Left).WithButtons(0).WithClickCount(1).Do(ctx)
	})
}

func Test01SSRPagesRenderCompleteHTML(t *testing.T) {
	base := baseURL(t)
	client := e2eHTTPClient(t)
	for _, route := range []struct {
		path    string
		content string
	}{
		{path: "/", content: "TachyonCI"},
		{path: "/server/about", content: "TachyonCI"},
		{path: "/server/privacy", content: "Privacy"},
		{path: "/server/help", content: "help"},
		{path: "/server/preferences", content: "Preferences"},
		{path: "/server/auth/login", content: "Sign in"},
	} {
		t.Run(route.path, func(t *testing.T) {
			request, err := http.NewRequest(http.MethodGet, base+route.path, nil)
			if err != nil {
				t.Fatal(err)
			}
			request.Header.Set("Accept", "text/html")
			response, err := client.Do(request)
			if err != nil {
				t.Fatal(err)
			}
			defer func() {
				if err := response.Body.Close(); err != nil {
					t.Errorf("close response for %s: %v", route.path, err)
				}
			}()
			body, err := io.ReadAll(response.Body)
			if err != nil {
				t.Fatal(err)
			}
			if response.StatusCode != http.StatusOK {
				t.Fatalf("GET %s = %d: %s", route.path, response.StatusCode, body)
			}
			html := string(body)
			saveArtifactOnFailure(t, "page-"+strings.Trim(route.path, "/")+".html", body)
			for _, marker := range []string{"<!DOCTYPE html>", "<html lang=", "<meta charset=\"UTF-8\">", "name=\"viewport\"", "<title>", route.content} {
				if !strings.Contains(html, marker) {
					t.Errorf("GET %s HTML is missing %q", route.path, marker)
				}
			}
			if strings.Contains(html, `id="app"></div>`) {
				t.Fatalf("GET %s returned an empty client-rendered shell", route.path)
			}
		})
	}

	rootRequest, err := http.NewRequest(http.MethodGet, base+"/server/", nil)
	if err != nil {
		t.Fatal(err)
	}
	rootRequest.Header.Set("Accept", "text/html")
	response, err := client.Do(rootRequest)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Errorf("close server root response: %v", err)
	}
	if response.StatusCode != http.StatusOK || response.Request.URL.Path != "/server/about" {
		t.Fatalf("GET /server/ resolved to %s with status %d, want redirect to /server/about", response.Request.URL, response.StatusCode)
	}

	noFollow := e2eHTTPClient(t)
	noFollow.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err = noFollow.Get(base + "/server/administration/settings")
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Errorf("close unauthenticated admin response: %v", err)
	}
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated admin route = (%d, %q), want login redirect", response.StatusCode, response.Header.Get("Location"))
	}

	response, err = noFollow.Get(base + "/e2e-route-that-does-not-exist")
	if err != nil {
		t.Fatal(err)
	}
	body, readErr := io.ReadAll(response.Body)
	if readErr != nil {
		t.Fatal(readErr)
	}
	if err := response.Body.Close(); err != nil {
		t.Errorf("close unknown route response: %v", err)
	}
	if response.StatusCode != http.StatusNotFound || !strings.Contains(string(body), "Page Not Found") {
		t.Fatalf("unknown route = (%d, %q), want themed 404", response.StatusCode, body)
	}

	assetPattern := regexp.MustCompile(`(?:src|href)="(/static/[^\"]+)"`)
	response, err = client.Get(base + "/")
	if err != nil {
		t.Fatal(err)
	}
	body, err = io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	if err := response.Body.Close(); err != nil {
		t.Errorf("close root page response: %v", err)
	}
	for _, match := range assetPattern.FindAllStringSubmatch(string(body), -1) {
		assetResponse, err := client.Get(base + match[1])
		if err != nil {
			t.Errorf("GET asset %s: %v", match[1], err)
			continue
		}
		if _, err := io.Copy(io.Discard, assetResponse.Body); err != nil {
			t.Errorf("read asset %s: %v", match[1], err)
		}
		if err := assetResponse.Body.Close(); err != nil {
			t.Errorf("close asset %s response: %v", match[1], err)
		}
		if assetResponse.StatusCode != http.StatusOK {
			t.Errorf("GET asset %s = %d", match[1], assetResponse.StatusCode)
		}
	}
}

func Test02PublicPagesDoNotOverflowAcrossViewportThemesAndDirections(t *testing.T) {
	ctx := browserContext(t)
	captureBrowserFailureArtifacts(t, ctx)
	base := baseURL(t)
	viewports := []struct {
		width  int64
		height int64
	}{
		{320, 640}, {375, 812}, {390, 844}, {639, 800}, {640, 800},
		{767, 900}, {768, 1024}, {1023, 768}, {1024, 768}, {1279, 800},
		{1280, 800}, {1440, 900}, {1920, 1080},
	}
	pages := []string{"/", "/server/about", "/server/privacy", "/server/help", "/server/preferences", "/server/auth/login"}
	for _, page := range pages {
		if err := chromedp.Run(ctx, chromedp.Navigate(base+page), chromedp.WaitReady("body")); err != nil {
			t.Fatalf("load responsive test page %s: %v", page, err)
		}
		if err := waitForPublicHeaderStyles(ctx); err != nil {
			t.Fatalf("wait for responsive styles on %s: %v", page, err)
		}
		for _, theme := range []string{"theme-dark", "theme-light"} {
			for _, direction := range []string{"ltr", "rtl"} {
				for _, viewport := range viewports {
					name := fmt.Sprintf("%s/%s/%s/%dx%d", page, theme, direction, viewport.width, viewport.height)
					t.Run(name, func(t *testing.T) {
						var width, scrollWidth int64
						var headerHeight, headerContentHeight, headerCenterDelta, headerPaddingHeight float64
						var consentCenterDelta float64
						var consentLayoutMatchesViewport, navToggleVisible, navLinksVisible bool
						var consentDisplay, consentWrap, consentDirection, consentAlign, consentButtonsDisplay, consentButtonsWrap, consentChildRects, headerDebug string
						if err := chromedp.Run(ctx,
							emulation.SetDeviceMetricsOverride(viewport.width, viewport.height, 1, false),
							chromedp.Evaluate(`(() => {
								const root = document.documentElement;
								root.classList.remove('theme-dark', 'theme-light', 'theme-auto');
								root.classList.add('`+theme+`');
								root.dir = '`+direction+`';
								root.style.overflowX = 'visible';
								document.body.style.overflowX = 'visible';
								const header = document.querySelector('.site-header');
								const navToggle = document.querySelector('.site-header .nav-toggle');
								const navLinks = document.querySelector('.site-header .nav-links');
								const isVisible = (element) => {
									if (!element) return false;
									const rect = element.getBoundingClientRect();
									return getComputedStyle(element).display !== 'none' && rect.width > 0 && rect.height > 0;
								};
								const visibleChildren = [...header.children].filter((element) => {
									const rect = element.getBoundingClientRect();
									return getComputedStyle(element).display !== 'none' && rect.width > 0 && rect.height > 0;
								});
								const rects = visibleChildren.map((element) => element.getBoundingClientRect());
								const centers = rects.map((rect) => (rect.top + rect.bottom) / 2);
								const headerStyle = getComputedStyle(header);
								const consent = document.querySelector('.cookie-banner-content');
								const consentStyle = consent ? getComputedStyle(consent) : null;
								const consentButtons = consent ? consent.querySelector('.cookie-buttons') : null;
								const consentButtonsStyle = consentButtons ? getComputedStyle(consentButtons) : null;
								const consentChildren = consent ? [...consent.children].map((element) => element.getBoundingClientRect()) : [];
								const consentMobile = innerWidth < 640;
								return {
									width: innerWidth,
									scrollWidth: root.scrollWidth,
									headerHeight: header.getBoundingClientRect().height,
									headerContentHeight: Math.max(...rects.map((rect) => rect.height)),
									headerCenterDelta: Math.max(...centers) - Math.min(...centers),
									headerPaddingHeight: parseFloat(headerStyle.paddingTop) + parseFloat(headerStyle.paddingBottom),
									headerDebug: JSON.stringify({boxSizing: headerStyle.boxSizing, height: headerStyle.height, minHeight: headerStyle.minHeight, paddingTop: headerStyle.paddingTop, paddingBottom: headerStyle.paddingBottom, children: visibleChildren.map((element) => ({className: element.className, rect: [element.getBoundingClientRect().top, element.getBoundingClientRect().height]}))}),
									navToggleVisible: isVisible(navToggle),
									navLinksVisible: isVisible(navLinks),
									consentCenterDelta: consentChildren.length === 2
										? Math.abs((consentChildren[0].top + consentChildren[0].bottom - consentChildren[1].top - consentChildren[1].bottom) / 2)
										: 0,
									consentLayoutMatchesViewport: !consentStyle || (
										consentStyle.display === 'flex' &&
										consentStyle.flexDirection === (consentMobile ? 'column' : 'row') &&
										(!consentMobile || consentStyle.alignItems === 'center') &&
										(consentMobile || consentStyle.flexWrap === 'nowrap') &&
										consentButtonsStyle && consentButtonsStyle.display === 'flex' && consentButtonsStyle.flexWrap === 'nowrap' &&
										(!consentMobile || consentChildren.length !== 2 || consentChildren[1].top >= consentChildren[0].bottom)
									),
									consentDisplay: consentStyle ? consentStyle.display : 'missing',
									consentWrap: consentStyle ? consentStyle.flexWrap : 'missing',
									consentDirection: consentStyle ? consentStyle.flexDirection : 'missing',
									consentAlign: consentStyle ? consentStyle.alignItems : 'missing',
									consentButtonsDisplay: consentButtonsStyle ? consentButtonsStyle.display : 'missing',
									consentButtonsWrap: consentButtonsStyle ? consentButtonsStyle.flexWrap : 'missing',
									consentChildRects: consentChildren.map((rect) => [rect.top, rect.bottom].join(':')).join('|')
								};
							})()`, &struct {
								Width                        *int64   `json:"width"`
								ScrollWidth                  *int64   `json:"scrollWidth"`
								HeaderHeight                 *float64 `json:"headerHeight"`
								HeaderContentHeight          *float64 `json:"headerContentHeight"`
								HeaderCenterDelta            *float64 `json:"headerCenterDelta"`
								HeaderPaddingHeight          *float64 `json:"headerPaddingHeight"`
								HeaderDebug                  *string  `json:"headerDebug"`
								NavToggleVisible             *bool    `json:"navToggleVisible"`
								NavLinksVisible              *bool    `json:"navLinksVisible"`
								ConsentCenterDelta           *float64 `json:"consentCenterDelta"`
								ConsentLayoutMatchesViewport *bool    `json:"consentLayoutMatchesViewport"`
								ConsentDisplay               *string  `json:"consentDisplay"`
								ConsentWrap                  *string  `json:"consentWrap"`
								ConsentDirection             *string  `json:"consentDirection"`
								ConsentAlign                 *string  `json:"consentAlign"`
								ConsentButtonsDisplay        *string  `json:"consentButtonsDisplay"`
								ConsentButtonsWrap           *string  `json:"consentButtonsWrap"`
								ConsentChildRects            *string  `json:"consentChildRects"`
							}{Width: &width, ScrollWidth: &scrollWidth, HeaderHeight: &headerHeight, HeaderContentHeight: &headerContentHeight, HeaderCenterDelta: &headerCenterDelta, HeaderPaddingHeight: &headerPaddingHeight, HeaderDebug: &headerDebug, NavToggleVisible: &navToggleVisible, NavLinksVisible: &navLinksVisible, ConsentCenterDelta: &consentCenterDelta, ConsentLayoutMatchesViewport: &consentLayoutMatchesViewport, ConsentDisplay: &consentDisplay, ConsentWrap: &consentWrap, ConsentDirection: &consentDirection, ConsentAlign: &consentAlign, ConsentButtonsDisplay: &consentButtonsDisplay, ConsentButtonsWrap: &consentButtonsWrap, ConsentChildRects: &consentChildRects}),
						); err != nil {
							t.Fatalf("measure viewport: %v", err)
						}
						if width != viewport.width {
							t.Fatalf("innerWidth = %d, want %d", width, viewport.width)
						}
						if scrollWidth > width {
							t.Errorf("document scrollWidth = %d exceeds viewport width %d", scrollWidth, width)
						}
						if headerCenterDelta > 2 {
							t.Errorf("header children span %.1f px vertically; want one aligned row (%s)", headerCenterDelta, headerDebug)
						}
						if headerHeight > headerContentHeight+headerPaddingHeight+2 {
							t.Errorf("header height %.1f px exceeds one control row plus padding (%.1f px; %s)", headerHeight, headerContentHeight+headerPaddingHeight+2, headerDebug)
						}
						if viewport.width < 768 && (!navToggleVisible || navLinksVisible) {
							t.Errorf("mobile navigation visibility at %d px: toggle=%t links=%t; want toggle visible and links hidden", viewport.width, navToggleVisible, navLinksVisible)
						}
						if viewport.width >= 768 && (navToggleVisible || !navLinksVisible) {
							t.Errorf("tablet navigation visibility at %d px: toggle=%t links=%t; want toggle hidden and links visible", viewport.width, navToggleVisible, navLinksVisible)
						}
						if !consentLayoutMatchesViewport {
							t.Errorf("cookie consent layout does not match %d px contract: display=%q direction=%q wrap=%q align=%q buttons=(%q,%q) child rects=%q", viewport.width, consentDisplay, consentDirection, consentWrap, consentAlign, consentButtonsDisplay, consentButtonsWrap, consentChildRects)
						}
						if viewport.width >= 640 && consentCenterDelta > 2 {
							t.Errorf("cookie consent message and actions span %.1f px vertically; want one row", consentCenterDelta)
						}
					})
				}
			}
		}
	}
}

func waitForPublicHeaderStyles(ctx context.Context) error {
	return chromedp.Run(ctx, chromedp.Poll(`(() => {
		const header = document.querySelector('header.site-header');
		return header !== null && getComputedStyle(header).display === 'flex';
	})()`, nil, chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(10*time.Second)))
}

func assertPublicHeaderSessionCookieMatrix(t *testing.T, ctx context.Context, base, userSession string) {
	t.Helper()
	if userSession == "" {
		t.Fatal("authenticated header matrix requires a user session")
	}
	if err := chromedp.Run(ctx, chromedp.Navigate("about:blank"), chromedp.WaitReady("body")); err != nil {
		t.Fatalf("initialize remote browser target for header matrix: %v", err)
	}
	origin, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse header matrix origin: %v", err)
	}
	if err := chromedp.Run(ctx, storage.ClearDataForOrigin(origin.Scheme+"://"+origin.Host, "all")); err != nil {
		t.Fatalf("clear prior browser state for header matrix: %v", err)
	}
	pages := []string{
		"/", "/server/about", "/server/privacy", "/server/terms", "/server/dpo", "/server/contact", "/server/help",
		"/server/security", "/server/security/policy", "/server/security/thanks",
		"/server/auth/login", "/server/auth/password/forgot", "/server/auth/username/forgot",
		"/server/auth/register", "/server/preferences", "/server/docs/swagger", "/server/docs/graphql",
		"/e2e-header-matrix-not-found",
	}
	viewports := []int64{320, 768, 1280}
	preferencesConsent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)
	for _, page := range pages {
		for _, authenticated := range []bool{false, true} {
			state := "guest"
			if authenticated {
				state = "user-session"
			}
			t.Run(page+"/"+state, func(t *testing.T) {
				browserCtx, cancelPage := chromedp.NewContext(ctx)
				t.Cleanup(cancelPage)
				captureBrowserFailureArtifacts(t, browserCtx)
				pageCtx, cancelTimeout := context.WithTimeout(browserCtx, 2*time.Minute)
				defer cancelTimeout()
				var requestMu sync.Mutex
				requests := make(map[network.RequestID]string)
				var failedRequests []string
				chromedp.ListenTarget(browserCtx, func(event interface{}) {
					requestMu.Lock()
					defer requestMu.Unlock()
					switch event := event.(type) {
					case *network.EventRequestWillBeSent:
						requests[event.RequestID] = event.Request.URL
					case *network.EventLoadingFailed:
						failedRequests = append(failedRequests, fmt.Sprintf("%s: %s", requests[event.RequestID], event.ErrorText))
					}
				})
				cookies := []struct {
					name  string
					value string
					path  string
				}{
					{name: "theme", value: "light", path: "/"},
					{name: "lang", value: "fr", path: "/"},
					{name: "cookie_consent", value: preferencesConsent, path: "/"},
					{name: "ccpa_opt_out", value: "true", path: "/"},
					{name: "dismissed_announcements", value: "1", path: "/"},
					{name: "csrf_token", value: "e2e-csrf-token", path: "/"},
					{name: "admin_session", value: "invalid-admin-session", path: "/"},
					{name: "partial_session", value: "invalid-partial-session", path: "/server/auth/"},
					{name: "owner_token", value: "test-owner-token", path: "/"},
					{name: "owner_token_abcdefgh", value: "test-linked-token", path: "/"},
				}
				if authenticated {
					cookies = append(cookies, struct {
						name  string
						value string
						path  string
					}{name: "user_session", value: userSession, path: "/"})
				}
				if err := chromedp.Run(pageCtx,
					chromedp.Navigate("about:blank"),
					chromedp.WaitReady("body"),
				); err != nil {
					t.Fatalf("initialize browser target before cookie setup for %s: %v", page, err)
				}
				if err := chromedp.Run(pageCtx, network.Enable(), network.ClearBrowserCookies()); err != nil {
					t.Fatalf("initialize request tracking and clear cookies for %s: %v", page, err)
				}
				for _, cookie := range cookies {
					cookie := cookie
					action := chromedp.ActionFunc(func(ctx context.Context) error {
						return network.SetCookie(cookie.name, cookie.value).
							WithURL(base).WithPath(cookie.path).WithSecure(strings.HasPrefix(base, "https://")).Do(ctx)
					})
					if err := chromedp.Run(pageCtx, action); err != nil {
						t.Fatalf("set %s cookie for %s: %v", cookie.name, page, err)
					}
				}
				navigate := chromedp.ActionFunc(func(ctx context.Context) error {
					_, _, errorText, err := cdppage.Navigate(base + page).Do(ctx)
					if err != nil {
						return err
					}
					if errorText != "" {
						return fmt.Errorf("navigate to %s: %s", page, errorText)
					}
					return nil
				})
				if err := chromedp.Run(pageCtx, navigate); err != nil {
					t.Fatalf("navigate to %s with %s cookie state: %v", page, state, err)
				}
				if err := chromedp.Run(pageCtx, chromedp.WaitReady("header.site-header")); err != nil {
					var documentState string
					diagnosticCtx, cancelDiagnostic := context.WithTimeout(browserCtx, 5*time.Second)
					_ = chromedp.Run(diagnosticCtx, chromedp.Evaluate(`JSON.stringify({url: location.href, readyState: document.readyState, hasBody: Boolean(document.body)})`, &documentState))
					cancelDiagnostic()
					requestMu.Lock()
					failed := append([]string(nil), failedRequests...)
					observed := make([]string, 0, len(requests))
					for _, requestURL := range requests {
						observed = append(observed, requestURL)
					}
					requestMu.Unlock()
					t.Fatalf("wait for %s with %s cookie state: %v; document=%s; requests=%v; failed requests=%v", page, state, err, documentState, observed, failed)
				}
				if err := waitForPublicHeaderStyles(pageCtx); err != nil {
					var documentState string
					diagnosticCtx, cancelDiagnostic := context.WithTimeout(browserCtx, 5*time.Second)
					_ = chromedp.Run(diagnosticCtx, chromedp.Evaluate(`JSON.stringify({url: location.href, readyState: document.readyState, header: (() => { const header = document.querySelector('header.site-header'); return header ? {display: getComputedStyle(header).display, classes: header.className} : null })(), stylesheets: Array.from(document.querySelectorAll('link[rel="stylesheet"]')).map(link => ({href: link.href, loaded: Boolean(link.sheet)}))})`, &documentState))
					cancelDiagnostic()
					requestMu.Lock()
					failed := append([]string(nil), failedRequests...)
					observed := make([]string, 0, len(requests))
					for _, requestURL := range requests {
						observed = append(observed, requestURL)
					}
					requestMu.Unlock()
					t.Fatalf("wait for public header styles on %s with %s cookie state: %v; document=%s; requests=%v; failed requests=%v", page, state, err, documentState, observed, failed)
				}
				for _, viewport := range viewports {
					var path, childList, actionList, rectDetails string
					var childrenOverlap bool
					if err := chromedp.Run(pageCtx,
						emulation.SetDeviceMetricsOverride(viewport, 800, 1, false),
						chromedp.Evaluate(`(() => {
							const header = document.querySelector('header.site-header');
							const actions = header?.querySelector(':scope > .site-header-actions');
							const name = (element) => {
								if (element.matches('.site-brand')) return 'brand';
								if (element.matches('.nav-links')) return 'navigation';
								if (element.matches('.nav-toggle')) return 'menu-toggle';
								if (element.matches('.site-header-actions')) return 'actions';
								if (element.matches('.site-header-link')) return 'preferences-link';
								if (element.matches('form.theme-toggle-form')) return 'theme-toggle';
								if (element.matches('.notification-menu')) return 'notification-menu';
								if (element.matches('.profile-menu')) return 'profile-menu';
								return 'unexpected:' + element.tagName.toLowerCase() + '.' + [...element.classList].join('.');
							};
							if (!header || !actions) return {path: location.pathname, childList: 'missing header/actions', actionList: 'missing actions', childrenOverlap: false, rectDetails: 'missing header/actions'};
							const visibleRects = [...header.children].filter((element) => {
								const style = getComputedStyle(element);
								const rect = element.getBoundingClientRect();
								return style.display !== 'none' && style.visibility !== 'hidden' && rect.width > 0 && rect.height > 0;
							}).map((element) => ({name: name(element), rect: element.getBoundingClientRect()}));
							const latestTop = Math.max(...visibleRects.map(({rect}) => rect.top));
							const earliestBottom = Math.min(...visibleRects.map(({rect}) => rect.bottom));
							return {
								path: location.pathname,
								childList: [...header.children].map(name).join(','),
								actionList: [...actions.children].map(name).join(','),
								childrenOverlap: visibleRects.length > 0 && latestTop <= earliestBottom + 1,
								rectDetails: visibleRects.map(({name, rect}) => name + ':' + rect.top + ':' + rect.bottom).join('|')
							};
						})()`, &struct {
							Path            *string `json:"path"`
							ChildList       *string `json:"childList"`
							ActionList      *string `json:"actionList"`
							ChildrenOverlap *bool   `json:"childrenOverlap"`
							RectDetails     *string `json:"rectDetails"`
						}{Path: &path, ChildList: &childList, ActionList: &actionList, ChildrenOverlap: &childrenOverlap, RectDetails: &rectDetails}),
					); err != nil {
						t.Fatalf("measure header at %d px: %v", viewport, err)
					}
					if childList != "brand,navigation,menu-toggle,actions" {
						t.Errorf("header children at %d px = %q, want brand,navigation,menu-toggle,actions", viewport, childList)
					}
					wantActions := "preferences-link,theme-toggle"
					if authenticated {
						wantActions = "notification-menu,profile-menu,theme-toggle"
					}
					if path == "/server/preferences" {
						if authenticated {
							wantActions = "notification-menu,profile-menu"
						} else {
							wantActions = "preferences-link"
						}
					}
					if actionList != wantActions {
						t.Errorf("header actions on %s at %d px = %q, want %q", path, viewport, actionList, wantActions)
					}
					if !childrenOverlap {
						t.Errorf("visible header children do not share one row at %d px: %s", viewport, rectDetails)
					}
				}
			})
		}
	}
}

func Test02NoJavaScriptPreferenceFormWorks(t *testing.T) {
	ctx := browserContext(t)
	captureBrowserFailureArtifacts(t, ctx)
	var title, text string
	err := chromedp.Run(ctx,
		emulation.SetScriptExecutionDisabled(true),
		chromedp.Navigate(baseURL(t)+"/server/preferences"),
		chromedp.Title(&title),
		chromedp.TextContent("main", &text),
	)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(title, "Preferences") || !strings.Contains(text, "Choose how this browser displays") {
		t.Fatalf("no-JS preferences page = title %q, text %q", title, text)
	}
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client := e2eHTTPClient(t)
	client.Jar = jar
	pageRequest, err := http.NewRequest(http.MethodGet, baseURL(t)+"/server/preferences", nil)
	if err != nil {
		t.Fatal(err)
	}
	pageRequest.Header.Set("Accept", "text/html")
	pageResponse, err := client.Do(pageRequest)
	if err != nil {
		t.Fatal(err)
	}
	pageBody, err := io.ReadAll(pageResponse.Body)
	if err := pageResponse.Body.Close(); err != nil {
		t.Errorf("close preferences page response: %v", err)
	}
	if err != nil {
		t.Fatal(err)
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindSubmatch(pageBody)
	if pageResponse.StatusCode != http.StatusOK || len(csrf) != 2 {
		t.Fatalf("preferences form response = %d, csrf token present=%t", pageResponse.StatusCode, len(csrf) == 2)
	}
	form := url.Values{"csrf_token": {string(csrf[1])}, "consent_form": {"1"}, "consent_preferences": {"on"}, "theme": {"light"}, "lang": {"en"}}
	postRequest, err := http.NewRequest(http.MethodPost, baseURL(t)+"/server/preferences", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	postResponse, err := client.Do(postRequest)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := postResponse.Body.Close(); err != nil {
			t.Errorf("close preferences form response: %v", err)
		}
	}()
	postBody, err := io.ReadAll(postResponse.Body)
	if err != nil {
		t.Fatal(err)
	}
	if postResponse.StatusCode != http.StatusOK || postResponse.Request.URL.Query().Get("saved") != "1" || !strings.Contains(string(postBody), "Preferences saved") {
		t.Fatalf("native preferences form result = (%d, %s): %q", postResponse.StatusCode, postResponse.Request.URL, postBody)
	}
}

func createAdministrator(t *testing.T) {
	t.Helper()
	token := os.Getenv("TACHYONCI_E2E_SETUP_TOKEN")
	if token == "" {
		t.Fatal("TACHYONCI_E2E_SETUP_TOKEN is required")
	}
	storedHash, err := os.ReadFile("/e2e/config/tachyonci/setup_token.txt")
	if err != nil {
		t.Fatalf("read pending setup token hash: %v", err)
	}
	tokenHash := sha256.Sum256([]byte(token))
	if strings.TrimSpace(string(storedHash)) != hex.EncodeToString(tokenHash[:]) {
		t.Fatal("E2E setup token does not match the stored token hash")
	}
	client := e2eHTTPClient(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	pageRequest, err := http.NewRequest(http.MethodGet, baseURL(t)+"/server/administration", nil)
	if err != nil {
		t.Fatalf("load first-run setup page: %v", err)
	}
	pageRequest.Header.Set("Accept", "text/html")
	page, err := client.Do(pageRequest)
	if err != nil {
		t.Fatalf("load first-run setup page: %v", err)
	}
	pageBody, err := io.ReadAll(page.Body)
	_ = page.Body.Close()
	if err != nil || page.StatusCode != http.StatusOK || !strings.Contains(string(pageBody), `action="/server/administration/setup"`) {
		title := regexp.MustCompile(`(?s)<title>(.*?)</title>`).FindSubmatch(pageBody)
		formActions := regexp.MustCompile(`action="([^"]+)"`).FindAllSubmatch(pageBody, 8)
		diagnostic := regexp.MustCompile(`[[:xdigit:]]{32,}|adm_[[:alnum:]_-]+`).ReplaceAllString(string(pageBody), "[REDACTED]")
		diagnostic = strings.ReplaceAll(diagnostic, "\n", " ")
		if len(diagnostic) > 240 {
			diagnostic = diagnostic[:240]
		}
		t.Fatalf("first-run token form response = %d at %s, type=%q length=%q location=%q bytes=%d title=%q form actions=%q token-entry form present=%t body-start=%q", page.StatusCode, page.Request.URL.Path, page.Header.Get("Content-Type"), page.Header.Get("Content-Length"), page.Header.Get("Location"), len(pageBody), title, formActions, strings.Contains(string(pageBody), `action="/server/administration/setup"`), diagnostic)
	}
	stepBody := postSetupForm(t, client, "/server/administration/setup", url.Values{"setup_token": {token}})
	if !strings.Contains(string(stepBody), `action="/server/administration/setup/account"`) || !strings.Contains(string(stepBody), `name="setup_token" value="`+token+`"`) {
		t.Fatal("valid setup token did not open the account form with its hidden setup token")
	}
	csrf := setupCSRFToken(t, stepBody)
	stepBody = postSetupForm(t, client, "/server/administration/setup/account", url.Values{
		"csrf_token": {csrf}, "setup_token": {token}, "username": {e2eUsername},
		"email": {"e2e@example.test"}, "password": {e2ePassword}, "confirm_password": {e2ePassword},
	})
	if !strings.Contains(string(stepBody), "Step 2: Save the API token") || !strings.Contains(string(stepBody), "copy-btn") {
		t.Fatal("account creation did not render the one-time API token step")
	}
	csrf = setupCSRFToken(t, stepBody)
	stepBody = postSetupForm(t, client, "/server/administration/setup/token", url.Values{
		"csrf_token": {csrf}, "setup_token": {token},
	})
	if !strings.Contains(string(stepBody), "Step 2: Save the API token") || !strings.Contains(string(stepBody), "token_ack") {
		t.Fatal("API token generation did not render the one-time token acknowledgement form")
	}
	csrf = setupCSRFToken(t, stepBody)
	stepBody = postSetupForm(t, client, "/server/administration/setup/config", url.Values{
		"csrf_token": {csrf}, "setup_token": {token}, "token_ack": {"1"},
		"application_name": {"TachyonCI"}, "mode": {"production"}, "timezone": {"America/New_York"},
	})
	if !strings.Contains(string(stepBody), "Step 4: Security settings") {
		t.Fatal("server settings did not render the security settings step")
	}
	csrf = setupCSRFToken(t, stepBody)
	stepBody = postSetupForm(t, client, "/server/administration/setup/security", url.Values{
		"csrf_token": {csrf}, "setup_token": {token}, "two_factor": {"skip"},
	})
	if !strings.Contains(string(stepBody), "Step 5: Optional services") {
		t.Fatal("security settings did not render the optional services step")
	}
	csrf = setupCSRFToken(t, stepBody)
	stepBody = postSetupForm(t, client, "/server/administration/setup/services", url.Values{
		"csrf_token": {csrf}, "setup_token": {token}, "tls_configured": {"on"},
		"tls_cert_path": {"/config/tachyonci/server.crt"}, "tls_key_path": {"/config/tachyonci/server.key"},
	})
	if !strings.Contains(string(stepBody), "Step 6: Complete setup") {
		t.Fatal("optional services did not render the completion step")
	}
	csrf = setupCSRFToken(t, stepBody)
	completeBody := postSetupForm(t, client, "/server/administration/setup/complete", url.Values{
		"csrf_token": {csrf}, "setup_token": {token},
	})
	if !strings.Contains(string(completeBody), "Dashboard") && !strings.Contains(string(completeBody), "Server status") {
		t.Fatal("setup completion did not open the administrator dashboard")
	}
}

func postSetupForm(t *testing.T, client *http.Client, path string, values url.Values) []byte {
	t.Helper()
	request, err := http.NewRequest(http.MethodPost, baseURL(t)+path, strings.NewReader(values.Encode()))
	if err != nil {
		t.Fatalf("create setup form request: %v", err)
	}
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.Do(request)
	if err != nil {
		t.Fatalf("submit setup form %s: %v", path, err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close setup form response %s: %v", path, err)
		}
	}()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read setup form response %s: %v", path, err)
	}
	if response.StatusCode != http.StatusOK {
		diagnostic := regexp.MustCompile(`[[:xdigit:]]{32,}|adm_[[:alnum:]_-]+`).ReplaceAllString(string(body), "[REDACTED]")
		diagnostic = strings.ReplaceAll(diagnostic, "\n", " ")
		if len(diagnostic) > 240 {
			diagnostic = diagnostic[:240]
		}
		t.Fatalf("setup form %s returned HTTP %d: %s", path, response.StatusCode, diagnostic)
	}
	return body
}

func setupCSRFToken(t *testing.T, body []byte) string {
	t.Helper()
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindSubmatch(body)
	if len(csrf) != 2 {
		t.Fatal("setup form response omitted its CSRF token")
	}
	return string(csrf[1])
}

func verifyInvalidLogin(t *testing.T) {
	t.Helper()
	client := e2eHTTPClient(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatal(err)
	}
	client.Jar = jar
	pageRequest, err := http.NewRequest(http.MethodGet, baseURL(t)+"/server/auth/login", nil)
	if err != nil {
		t.Fatal(err)
	}
	pageRequest.Header.Set("Accept", "text/html")
	page, err := client.Do(pageRequest)
	if err != nil {
		t.Fatal(err)
	}
	pageBody, err := io.ReadAll(page.Body)
	_ = page.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindSubmatch(pageBody)
	if page.StatusCode != http.StatusOK || len(csrf) != 2 {
		t.Fatalf("login page response = %d, login form present=%t, csrf field present=%t, nonempty csrf token present=%t", page.StatusCode, bytes.Contains(pageBody, []byte(`id="login-form"`)), bytes.Contains(pageBody, []byte(`name="csrf_token"`)), len(csrf) == 2)
	}
	form := url.Values{
		"csrf_token": {string(csrf[1])},
		"identifier": {e2eUsername},
		"password":   {"wrong-password"},
	}
	postRequest, err := http.NewRequest(http.MethodPost, baseURL(t)+"/server/auth/login", strings.NewReader(form.Encode()))
	if err != nil {
		t.Fatal(err)
	}
	postRequest.Header.Set("Accept", "text/html")
	postRequest.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	response, err := client.Do(postRequest)
	if err != nil {
		t.Fatal(err)
	}
	responseBody, err := io.ReadAll(response.Body)
	_ = response.Body.Close()
	if err != nil {
		t.Fatal(err)
	}
	if response.StatusCode != http.StatusOK || !strings.Contains(string(responseBody), "Invalid username or password") {
		t.Fatalf("invalid login response = %d: %s", response.StatusCode, responseBody)
	}
}

func Test02BusySubmitPreservesNamedInputSubmitterValue(t *testing.T) {
	ctx := browserContext(t)
	captureBrowserFailureArtifacts(t, ctx)
	var result struct {
		SubmittedName  string  `json:"submittedName"`
		SubmittedValue string  `json:"submittedValue"`
		BusyValue      string  `json:"busyValue"`
		IdleValue      string  `json:"idleValue"`
		WidthBefore    float64 `json:"widthBefore"`
		WidthBusy      float64 `json:"widthBusy"`
		WidthAfter     float64 `json:"widthAfter"`
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL(t)+"/server/about"),
		chromedp.WaitReady("body"),
		chromedp.Evaluate(`(() => {
			const form = document.createElement('form');
			form.method = 'post';
			const input = document.createElement('input');
			input.type = 'submit';
			input.className = 'btn';
			input.name = 'action';
			input.value = 'original-action';
			input.dataset.loadingText = 'Saving...';
			form.append(input);
			document.body.append(form);
			const widthBefore = input.getBoundingClientRect().width;
			let submittedName = '';
			let submittedValue = '';
			form.addEventListener('submit', event => {
				event.preventDefault();
				const entry = [...new FormData(form, event.submitter).entries()].find(([name]) => name === 'action');
				if (entry) [submittedName, submittedValue] = entry;
			});
			form.requestSubmit(input);
			const busyValue = input.value;
			const widthBusy = input.getBoundingClientRect().width;
			setBusy(form, false);
			return { submittedName, submittedValue, busyValue, idleValue: input.value,
				widthBefore, widthBusy, widthAfter: input.getBoundingClientRect().width };
		})()`, &result),
	); err != nil {
		t.Fatalf("exercise named input submitter busy state: %v", err)
	}
	if result.SubmittedName != "action" || result.SubmittedValue != "original-action" {
		t.Fatalf("submitted input value = %q:%q, want action:original-action", result.SubmittedName, result.SubmittedValue)
	}
	if result.BusyValue != "Saving..." || result.IdleValue != "original-action" {
		t.Fatalf("input submitter busy/idle values = %q/%q", result.BusyValue, result.IdleValue)
	}
	if result.WidthBefore != result.WidthBusy || result.WidthBefore != result.WidthAfter {
		t.Fatalf("input submitter width changed: before=%v busy=%v after=%v", result.WidthBefore, result.WidthBusy, result.WidthAfter)
	}
}

func Test02AccessibleModalKeyboardBehavior(t *testing.T) {
	ctx := browserContext(t)
	captureBrowserFailureArtifacts(t, ctx)
	base := baseURL(t)
	if err := chromedp.Run(ctx,
		chromedp.Navigate(base+"/server/about"),
		chromedp.WaitReady("body"),
		chromedp.Evaluate(`(() => {
			const trigger = document.createElement('button');
			trigger.id = 'e2e-modal-trigger';
			trigger.textContent = 'Open test dialog';
			document.body.append(trigger);
			const modal = document.createElement('dialog');
			modal.className = 'modal';
			modal.id = 'e2e-accessible-modal';
			modal.setAttribute('aria-labelledby', 'e2e-accessible-modal-title');
			modal.innerHTML = '<header class="modal-header"><h2 class="modal-title" id="e2e-accessible-modal-title">Accessible test dialog</h2><button class="btn btn-secondary" id="e2e-modal-close" type="button">Close</button></header><div class="modal-body">Dialog content</div><footer class="modal-footer"><button class="btn btn-primary" id="e2e-modal-confirm" type="button">Confirm</button></footer>';
			document.body.append(modal);
			trigger.focus();
			modal.showModal();
			return modal.open && modal.matches(':modal') &&
				modal.getAttribute('aria-labelledby') === 'e2e-accessible-modal-title' &&
				document.activeElement.id === 'e2e-modal-close';
		})()`, nil),
	); err != nil {
		t.Fatalf("open accessible modal: %v", err)
	}
	var activeAfterTab string
	if err := chromedp.Run(ctx,
		chromedp.Evaluate(`(() => {
			const modal = document.getElementById('e2e-accessible-modal');
			document.getElementById('e2e-modal-confirm').focus();
		})()`, nil),
		chromedp.KeyEvent(kb.Tab),
		chromedp.KeyEvent(kb.Tab),
		chromedp.Evaluate(`document.activeElement.id`, &activeAfterTab),
	); err != nil {
		t.Fatalf("cycle modal focus: %v", err)
	}
	if activeAfterTab != "e2e-modal-close" {
		t.Fatalf("Tab did not wrap focus to the first modal control: active element is %q", activeAfterTab)
	}
	var restored bool
	if err := chromedp.Run(ctx,
		chromedp.KeyEvent(kb.Escape),
		chromedp.Evaluate(`!document.getElementById('e2e-accessible-modal').open &&
			document.activeElement.id === 'e2e-modal-trigger'`, &restored),
	); err != nil {
		t.Fatalf("close accessible modal: %v", err)
	}
	if !restored {
		t.Fatal("Escape did not close the modal and restore focus")
	}
}

func Test02ToastDismissUsesTheSharedRemovalState(t *testing.T) {
	ctx := browserContext(t)
	captureBrowserFailureArtifacts(t, ctx)
	base := baseURL(t)
	var toastID string
	var animating bool
	if err := chromedp.Run(ctx,
		chromedp.Navigate(base+"/server/about"),
		chromedp.WaitReady("body"),
		chromedp.Evaluate(`(() => {
			const id = showToast('Dismiss animation test', 'success');
			dismissToast(id);
			return { id, animating: document.getElementById(id).classList.contains('toast-removing') };
		})()`, &struct {
			ID        *string `json:"id"`
			Animating *bool   `json:"animating"`
		}{ID: &toastID, Animating: &animating}),
	); err != nil {
		t.Fatalf("start toast dismissal: %v", err)
	}
	if toastID == "" || !animating {
		t.Fatal("toast did not enter its shared removal state")
	}
	var removed bool
	if err := chromedp.Run(ctx,
		chromedp.Sleep(400*time.Millisecond),
		chromedp.Evaluate(`document.getElementById("`+toastID+`") === null`, &removed),
	); err != nil {
		t.Fatalf("wait for toast dismissal: %v", err)
	}
	if !removed {
		t.Fatal("toast remained after its removal animation")
	}
}

func Test03BrowserLoginLogoutAndFrontendErrors(t *testing.T) {
	createAdministrator(t)
	verifyInvalidLogin(t)
	ctx := browserContext(t)
	captureBrowserFailureArtifacts(t, ctx)
	var consoleErrors, failedAssets []string
	requestURLs := make(map[string]string)
	var eventsMu sync.Mutex
	chromedp.ListenTarget(ctx, func(event any) {
		eventsMu.Lock()
		defer eventsMu.Unlock()
		switch value := event.(type) {
		case *network.EventRequestWillBeSent:
			requestURLs[string(value.RequestID)] = value.Request.URL
			if value.RedirectResponse != nil {
				parsedURL, err := url.Parse(value.Request.URL)
				if err == nil && (parsedURL.Path == "/server/administration/settings" || parsedURL.Path == "/server/auth/login") {
					t.Logf("browser redirect response for %s: %d", parsedURL.Path, value.RedirectResponse.Status)
				}
			}
		case *network.EventResponseReceived:
			parsedURL, err := url.Parse(value.Response.URL)
			if err == nil && (parsedURL.Path == "/server/administration/settings" || parsedURL.Path == "/server/auth/login") {
				t.Logf("browser response for %s: %d retry-after=%v from-service-worker=%t", parsedURL.Path, value.Response.Status, value.Response.Headers["Retry-After"], value.Response.FromServiceWorker)
			}
		case *runtime.EventExceptionThrown:
			consoleErrors = append(consoleErrors, value.ExceptionDetails.Text)
		case *network.EventLoadingFailed:
			if strings.Contains(requestURLs[string(value.RequestID)], "/static/") {
				failedAssets = append(failedAssets, requestURLs[string(value.RequestID)]+": "+value.ErrorText)
			}
		}
	})

	var text string
	if err := chromedp.Run(ctx, network.Enable(), chromedp.Navigate(baseURL(t)+"/server/auth/login"), chromedp.WaitVisible("#login-form")); err != nil {
		t.Fatalf("load browser login page: %v", err)
	}

	if err := chromedp.Run(ctx, chromedp.Navigate(baseURL(t)+"/server/auth/login"), chromedp.WaitVisible("#login-form")); err != nil {
		t.Fatalf("valid admin login form failed to load: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.SendKeys(`#login-username`, e2eUsername), chromedp.SendKeys(`#login-password`, e2ePassword), mouseClick(`#login-form button[type="submit"]`), chromedp.WaitVisible("main h1"), chromedp.TextContent("main", &text)); err != nil {
		t.Fatalf("valid admin login failed: %v", err)
	}
	if !strings.Contains(text, "Dashboard") {
		t.Fatalf("admin dashboard content missing after login: %q", text)
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL(t)+"/server/administration/logs/audit"),
		chromedp.WaitVisible("main h1"),
		chromedp.WaitVisible(`form[method="get"][action="/server/administration/logs/audit"]`),
		chromedp.TextContent("main", &text),
	); err != nil {
		t.Fatalf("authenticated admin audit page failed: %v", err)
	}
	for _, expected := range []string{"Audit log", "Filters", "Events", "Export current page", "Export all matching events", "Export full log"} {
		if !strings.Contains(text, expected) {
			t.Errorf("audit page omitted %q: %q", expected, text)
		}
	}

	if err := chromedp.Run(ctx, chromedp.Navigate(baseURL(t)+"/server/administration/settings")); err != nil {
		t.Fatalf("navigate to authenticated admin settings page: %v", err)
	}
	if err := chromedp.Run(ctx, chromedp.TextContent("body", &text)); err != nil {
		t.Fatalf("read authenticated admin settings page: %v", err)
	}
	if !strings.Contains(text, "Server FQDN") {
		if len(text) > 512 {
			text = text[:512]
		}
		t.Fatalf("settings page content missing: %q", text)
	}

	if err := chromedp.Run(ctx,
		chromedp.Click(".admin-profile-button"),
		mouseClick(`.admin-header form[action="/server/auth/logout"] button[type="submit"]`),
		chromedp.WaitVisible(".site-header"),
	); err != nil {
		t.Fatalf("logout form submission failed: %v", err)
	}
	var adminCookieRetained bool
	if err := chromedp.Run(ctx, chromedp.ActionFunc(func(ctx context.Context) error {
		cookies, err := network.GetCookies().WithURLs([]string{baseURL(t)}).Do(ctx)
		if err != nil {
			return err
		}
		for _, cookie := range cookies {
			if cookie.Name == "admin_session" {
				adminCookieRetained = true
			}
		}
		return nil
	})); err != nil {
		t.Fatalf("inspect browser session cookies after logout: %v", err)
	}
	if adminCookieRetained {
		t.Fatal("admin session cookie remained after logout")
	}
	probeClient := e2eHTTPClient(t)
	probeClient.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	response, err := probeClient.Get(baseURL(t) + "/server/administration/settings")
	if err != nil {
		t.Fatalf("request admin route without a session: %v", err)
	}
	probeBody, readErr := io.ReadAll(io.LimitReader(response.Body, 512))
	_ = response.Body.Close()
	if readErr != nil {
		t.Fatalf("read unauthenticated admin response: %v", readErr)
	}
	if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/server/auth/login" {
		t.Fatalf("unauthenticated admin route = %d location=%q body=%q", response.StatusCode, response.Header.Get("Location"), strings.TrimSpace(string(probeBody)))
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(baseURL(t)+"/server/administration/settings"),
		chromedp.WaitVisible("#login-form"),
	); err != nil {
		t.Fatalf("admin route remained available after logout: %v", err)
	}
	var location string
	if err := chromedp.Run(ctx, chromedp.Location(&location)); err != nil {
		t.Fatal(err)
	}
	parsed, err := url.Parse(location)
	if err != nil || parsed.Path != "/server/auth/login" {
		t.Fatalf("admin route after logout = %q, want login page", location)
	}

	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(consoleErrors) != 0 {
		t.Errorf("browser console errors: %v", consoleErrors)
	}
	if len(failedAssets) != 0 {
		t.Errorf("failed static requests: %v", failedAssets)
	}
}

func Test04OfflineVariantPersistsAcrossWorkerRestart(t *testing.T) {
	base := baseURL(t)
	consent := url.PathEscape(`{"essential":true,"preferences":true,"analytics":false,"timestamp":1}`)
	request, err := http.NewRequest(http.MethodGet, base+"/server/about?lang=fr", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Sec-Fetch-Mode", "navigate")
	request.Header.Set("Sec-Fetch-Dest", "document")
	request.AddCookie(&http.Cookie{Name: "theme", Value: "light"})
	request.AddCookie(&http.Cookie{Name: "cookie_consent", Value: consent})
	response, err := e2eHTTPClient(t).Do(request)
	if err != nil {
		t.Fatalf("request the public page with navigation metadata: %v", err)
	}
	_, _ = io.Copy(io.Discard, response.Body)
	_ = response.Body.Close()
	if response.StatusCode != http.StatusOK || response.Header.Get("X-Offline-Cache") != "public" || response.Header.Get("X-Offline-Variant") != "light.fr.e1p1a0" {
		t.Fatalf("public navigation response = status %d, offline cache %q, variant %q", response.StatusCode, response.Header.Get("X-Offline-Cache"), response.Header.Get("X-Offline-Variant"))
	}
	ctx := browserContextWithTimeout(t, 3*time.Minute)
	captureBrowserFailureArtifacts(t, ctx)
	var pageHeaders map[string]any
	var pageStatus int64
	var requestCookieNames []string
	var navigationRequest string
	var headersMu sync.Mutex
	chromedp.ListenTarget(ctx, func(event any) {
		headersMu.Lock()
		defer headersMu.Unlock()
		switch value := event.(type) {
		case *network.EventResponseReceived:
			if strings.Contains(value.Response.URL, "/server/about?lang=fr") {
				pageHeaders = value.Response.Headers
				pageStatus = value.Response.Status
			}
		case *network.EventRequestWillBeSent:
			if strings.Contains(value.Request.URL, "/server/about?lang=fr") {
				navigationRequest = fmt.Sprintf("url=%s method=%s mode=%v destination=%v", value.Request.URL, value.Request.Method, value.Request.Headers["Sec-Fetch-Mode"], value.Request.Headers["Sec-Fetch-Dest"])
				if cookie, ok := value.Request.Headers["Cookie"].(string); ok {
					for _, field := range strings.Split(cookie, ";") {
						name, _, _ := strings.Cut(strings.TrimSpace(field), "=")
						if name != "" {
							requestCookieNames = append(requestCookieNames, name)
						}
					}
				}
			}
		}
	})
	if err := chromedp.Run(ctx,
		network.ClearBrowserCookies(),
		network.Enable(),
		serviceworker.Enable(),
		chromedp.Navigate(base+"/server/about"),
		chromedp.WaitVisible("main h1"),
		chromedp.Poll("navigator.serviceWorker.controller !== null", nil, chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(20*time.Second)),
	); err != nil {
		var diagnostics string
		_ = chromedp.Run(ctx, chromedp.PollFunction(`async () => JSON.stringify({
			secure: isSecureContext,
			supported: 'serviceWorker' in navigator,
			registrations: 'serviceWorker' in navigator
				? await Promise.all((await navigator.serviceWorker.getRegistrations()).map(registration => ({
					scope: registration.scope,
					active: registration.active?.state || '',
					installing: registration.installing?.state || '',
					waiting: registration.waiting?.state || ''
				})))
				: []
		})`, &diagnostics, chromedp.WithPollingTimeout(2*time.Second)))
		t.Fatalf("wait for the public page service worker: %v; browser state %s", err, diagnostics)
	}
	if err := chromedp.Run(ctx,
		network.SetCookie("theme", "light").WithURL(base).WithPath("/").WithSecure(true),
		network.SetCookie("cookie_consent", consent).WithURL(base).WithPath("/").WithSecure(true),
		chromedp.Navigate(base+"/server/about?lang=fr"),
		chromedp.WaitVisible("main h1"),
	); err != nil {
		t.Fatalf("load the light French consent variant: %v", err)
	}
	var variant string
	var cached bool
	if err := chromedp.Run(ctx,
		chromedp.Evaluate(`document.querySelector('meta[name="offline-variant"]')?.content || ''`, &variant),
		chromedp.PollFunction(`async () => {
			const names = await caches.keys();
			const name = names.find(value => value.startsWith('tachyonci-cache-'));
			if (!name) return false;
			const cache = await caches.open(name);
			const saved = await cache.match('/__offline/current-variant');
			if (!saved || await saved.text() !== 'light.fr.e1p1a0') return false;
			return Boolean(await cache.match('/__offline/light.fr.e1p1a0/server/about?lang=fr'));
		}`, &cached, chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(20*time.Second)),
	); err != nil {
		var cacheState string
		_ = chromedp.Run(ctx, chromedp.PollFunction(`async () => {
			const names = await caches.keys();
			return JSON.stringify({ variant: document.querySelector('meta[name="offline-variant"]')?.content || '', caches: await Promise.all(names.map(async name => ({ name, keys: (await (await caches.open(name)).keys()).map(request => request.url) }))) });
		}`, &cacheState, chromedp.WithPollingTimeout(2*time.Second)))
		headersMu.Lock()
		observedHeaders := make(map[string]any)
		for _, name := range []string{"X-Offline-Cache", "X-Offline-Variant", "Cache-Control", "Content-Type"} {
			if value, ok := pageHeaders[name]; ok {
				observedHeaders[name] = value
			}
		}
		observedStatus := pageStatus
		observedCookieNames := fmt.Sprint(requestCookieNames)
		observedRequest := navigationRequest
		headersMu.Unlock()
		browserCookies, _ := network.GetCookies().WithURLs([]string{base}).Do(ctx)
		var browserCookieNames []string
		for _, cookie := range browserCookies {
			browserCookieNames = append(browserCookieNames, cookie.Name)
		}
		t.Fatalf("wait for persisted variant and cached page: %v; cache state %s; navigation %s; status %d; headers %s; request cookie names %s; browser cookie names %v", err, cacheState, observedRequest, observedStatus, observedHeaders, observedCookieNames, browserCookieNames)
	}
	if variant != "light.fr.e1p1a0" || !cached {
		t.Fatalf("offline cache state = variant %q, cached page %t", variant, cached)
	}
	for _, locale := range i18n.SupportedLocales() {
		for _, theme := range []string{"dark", "light", "auto"} {
			for consentMask := 0; consentMask < 4; consentMask++ {
				preferencesConsent := consentMask&1 != 0
				analyticsConsent := consentMask&2 != 0
				if !preferencesConsent && theme != "dark" {
					continue
				}
				consentValue, marshalErr := json.Marshal(map[string]any{
					"essential":   true,
					"preferences": preferencesConsent,
					"analytics":   analyticsConsent,
					"timestamp":   1,
				})
				if marshalErr != nil {
					t.Fatalf("marshal consent variant %03b: %v", consentMask, marshalErr)
				}
				consentCookie := url.PathEscape(string(consentValue))
				variantCtx, cancelVariant := context.WithTimeout(ctx, 30*time.Second)
				err := chromedp.Run(variantCtx,
					network.SetCookie("theme", theme).WithURL(base).WithPath("/").WithSecure(true),
					network.SetCookie("cookie_consent", consentCookie).WithURL(base).WithPath("/").WithSecure(true),
					chromedp.Navigate(base+"/server/about?lang="+url.QueryEscape(locale.Language)),
					chromedp.WaitVisible("main h1"),
				)
				cancelVariant()
				if err != nil {
					var browserState string
					diagnosticCtx, cancelDiagnostic := context.WithTimeout(ctx, 3*time.Second)
					_ = chromedp.Run(diagnosticCtx, chromedp.Evaluate(`JSON.stringify({
						url: location.href,
						readyState: document.readyState,
						title: document.title,
						heading: document.querySelector('main h1')?.textContent || '',
						controller: navigator.serviceWorker?.controller?.state || ''
					})`, &browserState))
					cancelDiagnostic()
					t.Fatalf("load offline variant %s/%s/%03b: %v; browser state %s", locale.Language, theme, consentMask, err, browserState)
				}
				wantTheme := "dark"
				if preferencesConsent {
					wantTheme = theme
				}
				preferencesDigit, analyticsDigit := 0, 0
				if preferencesConsent {
					preferencesDigit = 1
				}
				if analyticsConsent {
					analyticsDigit = 1
				}
				want := fmt.Sprintf("%s.%s.e1p%da%d", wantTheme, locale.Language, preferencesDigit, analyticsDigit)
				var renderedVariant string
				if err := chromedp.Run(ctx, chromedp.Evaluate(`document.querySelector('meta[name="offline-variant"]')?.content || ''`, &renderedVariant)); err != nil {
					t.Fatalf("read offline variant %s/%s/%03b: %v", locale.Language, theme, consentMask, err)
				}
				if renderedVariant != want {
					t.Fatalf("rendered offline variant %s/%s/%03b = %q, want %q", locale.Language, theme, consentMask, renderedVariant, want)
				}
				wantJSON, marshalErr := json.Marshal(want)
				if marshalErr != nil {
					t.Fatalf("marshal expected offline variant: %v", marshalErr)
				}
				pageURLJSON, marshalErr := json.Marshal("/server/about?lang=" + url.QueryEscape(locale.Language))
				if marshalErr != nil {
					t.Fatalf("marshal offline page URL: %v", marshalErr)
				}
				var persisted bool
				check := `async () => {
					const expected = ` + string(wantJSON) + `;
					const pageURL = ` + string(pageURLJSON) + `;
					if ((document.querySelector('meta[name="offline-variant"]')?.content || '') !== expected) return false;
					const names = await caches.keys();
					const name = names.find(value => value.startsWith('tachyonci-cache-'));
					if (!name) return false;
					const cache = await caches.open(name);
					const saved = await cache.match('/__offline/current-variant');
					if (!saved || await saved.text() !== expected) return false;
					return Boolean(await cache.match('/__offline/' + expected + pageURL));
				}`
				if err := chromedp.Run(ctx, chromedp.PollFunction(check, &persisted, chromedp.WithPollingInterval(100*time.Millisecond), chromedp.WithPollingTimeout(10*time.Second))); err != nil {
					t.Fatalf("persist offline variant %s/%s/%03b (%s): %v", locale.Language, theme, consentMask, want, err)
				}
				if !persisted {
					t.Fatalf("offline variant %s/%s/%03b was not persisted under its own cache key", locale.Language, theme, consentMask)
				}
			}
		}
	}
	if err := chromedp.Run(ctx, serviceworker.StopAllWorkers()); err != nil {
		t.Fatalf("stop service workers before offline reload: %v", err)
	}
	if err := chromedp.Run(ctx, network.EmulateNetworkConditions(true, 0, -1, -1)); err != nil {
		t.Fatalf("enable offline network emulation: %v", err)
	}
	t.Cleanup(func() {
		_ = chromedp.Run(ctx, network.EmulateNetworkConditions(false, 0, -1, -1))
	})
	var title, heading string
	if err := chromedp.Run(ctx,
		chromedp.Navigate(base+"/server/about?lang=fr"),
		chromedp.Title(&title),
		chromedp.TextContent("main h1", &heading),
	); err != nil {
		t.Fatalf("load the cached page after restarting its worker offline: %v", err)
	}
	if title == "Offline" || heading == "You are offline" || heading == "" {
		t.Fatalf("worker restart did not serve the matching cached variant: title %q, heading %q", title, heading)
	}
}

func Test05ThemedInternalServerErrorPage(t *testing.T) {
	request, err := http.NewRequest(http.MethodGet, baseURL(t)+"/debug/error500", nil)
	if err != nil {
		t.Fatal(err)
	}
	request.Header.Set("Accept", "text/html")
	request.Header.Set("Authorization", "Bearer "+e2eOperatorToken(t))
	response, err := e2eHTTPClient(t).Do(request)
	if err != nil {
		t.Fatalf("request deterministic debug error page: %v", err)
	}
	defer func() {
		if err := response.Body.Close(); err != nil {
			t.Errorf("close deterministic debug error response: %v", err)
		}
	}()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatalf("read deterministic debug error page: %v", err)
	}
	if response.StatusCode != http.StatusInternalServerError {
		t.Fatalf("debug error route status = %d, want 500", response.StatusCode)
	}
	if !strings.HasPrefix(response.Header.Get("Content-Type"), "text/html") {
		t.Fatalf("debug error content type = %q, want HTML", response.Header.Get("Content-Type"))
	}
	page := string(body)
	for _, marker := range []string{"<!DOCTYPE html>", "<html lang=", "<title>", "<main id=\"main-content\"", "This is the deterministic debug error page."} {
		if !strings.Contains(page, marker) {
			t.Errorf("themed error page is missing %q", marker)
		}
	}
	for _, forbidden := range []string{"goroutine ", "runtime/debug.Stack", "panic:"} {
		if strings.Contains(page, forbidden) {
			t.Errorf("themed error page exposed %q", forbidden)
		}
	}
}

func Test05AcceptedWorkerUpdateReloadsWhenReadinessStalls(t *testing.T) {
	base := baseURL(t)
	pageURL := base + "/server/about"
	ctx := browserContext(t)
	captureBrowserFailureArtifacts(t, ctx)
	navigations := make(chan struct{}, 4)
	chromedp.ListenTarget(ctx, func(event any) {
		request, ok := event.(*network.EventRequestWillBeSent)
		if !ok || request.Request.URL != pageURL || request.Request.Method != http.MethodGet {
			return
		}
		select {
		case navigations <- struct{}{}:
		default:
		}
	})
	if err := chromedp.Run(ctx,
		network.Enable(),
		chromedp.Navigate(pageURL),
		chromedp.WaitVisible("main h1"),
	); err != nil {
		t.Fatalf("load public page before update recovery: %v", err)
	}
	for {
		select {
		case <-navigations:
		default:
			goto initialNavigationDrained
		}
	}

initialNavigationDrained:
	var started bool
	if err := chromedp.Run(ctx, chromedp.Evaluate(`(() => {
		const stalledWorker = { ready: new Promise(() => {}), addEventListener() {} };
		Object.defineProperty(navigator, 'serviceWorker', { configurable: true, value: stalledWorker });
		updateApp();
		return true;
	})()`, &started)); err != nil || !started {
		t.Fatalf("start accepted update with stalled worker readiness: started=%t error=%v", started, err)
	}
	select {
	case <-navigations:
	case <-time.After(7 * time.Second):
		t.Fatal("accepted update did not reload after worker readiness stalled")
	}
}

func Test03ZUserRegistrationLoginLogoutAndProtectedPages(t *testing.T) {
	base := baseURL(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create user session cookie jar: %v", err)
	}
	client := e2eHTTPClient(t)
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	registration, err := e2eHTMLGet(t, client, base+"/server/auth/register")
	if err != nil {
		t.Fatalf("load public registration page: %v", err)
	}
	registrationBody, err := io.ReadAll(registration.Body)
	_ = registration.Body.Close()
	if err != nil {
		t.Fatalf("read public registration page: %v", err)
	}
	registrationHTML := string(registrationBody)
	if registration.StatusCode != http.StatusOK || !strings.Contains(registrationHTML, `name="confirm_password"`) {
		title := regexp.MustCompile(`(?s)<title>(.*?)</title>`).FindStringSubmatch(registrationHTML)
		headline := regexp.MustCompile(`(?s)<h1[^>]*>(.*?)</h1>`).FindStringSubmatch(registrationHTML)
		diagnostic := regexp.MustCompile(`[[:xdigit:]]{32,}|(?:adm|usr)_[[:alnum:]_-]+`).ReplaceAllString(registrationHTML, "[REDACTED]")
		diagnostic = strings.ReplaceAll(diagnostic, "\n", " ")
		if len(diagnostic) > 240 {
			diagnostic = diagnostic[:240]
		}
		t.Fatalf("open registration page = %d content-type=%q location=%q bytes=%d form=%t username=%t password=%t confirmation=%t title=%q heading=%q body=%q", registration.StatusCode, registration.Header.Get("Content-Type"), registration.Header.Get("Location"), len(registrationBody), strings.Contains(registrationHTML, "<form"), strings.Contains(registrationHTML, `name="username"`), strings.Contains(registrationHTML, `name="password"`), strings.Contains(registrationHTML, `name="confirm_password"`), title, headline, diagnostic)
	}
	csrfMatch := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(string(registrationBody))
	if len(csrfMatch) != 2 {
		t.Fatal("registration form did not include its CSRF token")
	}
	registrationForm := url.Values{
		"csrf_token":       {csrfMatch[1]},
		"username":         {"e2e-regular-user"},
		"email":            {"e2e-regular-user@example.test"},
		"password":         {"test-only-user-password-42"},
		"confirm_password": {"test-only-user-password-42"},
	}
	registered, err := client.PostForm(base+"/server/auth/register", registrationForm)
	if err != nil {
		t.Fatalf("submit public registration form: %v", err)
	}
	_ = registered.Body.Close()
	if registered.StatusCode != http.StatusSeeOther || registered.Header.Get("Location") != "/" {
		t.Fatalf("public registration = %d location=%q", registered.StatusCode, registered.Header.Get("Location"))
	}

	for _, path := range []string{"/users", "/users/settings"} {
		response, err := e2eHTMLGet(t, client, base+path)
		if err != nil {
			t.Fatalf("open authenticated user page %s: %v", path, err)
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK || !strings.Contains(string(body), "e2e-regular-user") {
			t.Fatalf("authenticated user page %s = %d; read error=%v", path, response.StatusCode, readErr)
		}
	}

	unauthenticated := e2eHTTPClient(t)
	unauthenticated.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	for _, path := range []string{"/users", "/users/settings"} {
		response, err := unauthenticated.Get(base + path)
		if err != nil {
			t.Fatalf("request protected user page %s: %v", path, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/server/auth/login" {
			t.Fatalf("unauthenticated user page %s = %d location=%q", path, response.StatusCode, response.Header.Get("Location"))
		}
	}

	profile, err := e2eHTMLGet(t, client, base+"/users")
	if err != nil {
		t.Fatalf("reload user profile before logout: %v", err)
	}
	profileBody, err := io.ReadAll(profile.Body)
	_ = profile.Body.Close()
	if err != nil {
		t.Fatalf("read user profile before logout: %v", err)
	}
	csrfMatch = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(string(profileBody))
	if len(csrfMatch) != 2 || !strings.Contains(string(profileBody), `action="/server/auth/logout"`) {
		t.Fatal("authenticated user page did not render its CSRF-protected logout form")
	}
	logout, err := client.PostForm(base+"/server/auth/logout", url.Values{"csrf_token": {csrfMatch[1]}})
	if err != nil {
		t.Fatalf("submit user logout form: %v", err)
	}
	_ = logout.Body.Close()
	if logout.StatusCode != http.StatusSeeOther {
		t.Fatalf("user logout = %d, want redirect", logout.StatusCode)
	}
	for _, path := range []string{"/users", "/users/settings"} {
		response, err := client.Get(base + path)
		if err != nil {
			t.Fatalf("open protected user page after logout %s: %v", path, err)
		}
		_ = response.Body.Close()
		if response.StatusCode != http.StatusSeeOther || response.Header.Get("Location") != "/server/auth/login" {
			t.Fatalf("user page after logout %s = %d location=%q", path, response.StatusCode, response.Header.Get("Location"))
		}
	}

	login, err := e2eHTMLGet(t, client, base+"/server/auth/login")
	if err != nil {
		t.Fatalf("load user login page: %v", err)
	}
	loginBody, err := io.ReadAll(login.Body)
	_ = login.Body.Close()
	if err != nil {
		t.Fatalf("read user login page: %v", err)
	}
	csrfMatch = regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindStringSubmatch(string(loginBody))
	if login.StatusCode != http.StatusOK || len(csrfMatch) != 2 {
		t.Fatalf("user login page = %d, missing CSRF form", login.StatusCode)
	}
	loggedIn, err := client.PostForm(base+"/server/auth/login", url.Values{
		"csrf_token": {csrfMatch[1]},
		"username":   {"e2e-regular-user"},
		"password":   {"test-only-user-password-42"},
	})
	if err != nil {
		t.Fatalf("submit user login form: %v", err)
	}
	_ = loggedIn.Body.Close()
	if loggedIn.StatusCode != http.StatusSeeOther {
		t.Fatalf("user login = %d, want redirect", loggedIn.StatusCode)
	}
	profile, err = client.Get(base + "/users")
	if err != nil {
		t.Fatalf("open user profile after login: %v", err)
	}
	profileBody, err = io.ReadAll(profile.Body)
	_ = profile.Body.Close()
	if err != nil || profile.StatusCode != http.StatusOK || !strings.Contains(string(profileBody), "e2e-regular-user") {
		t.Fatalf("user profile after login = %d; read error=%v", profile.StatusCode, err)
	}
	baseURL, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse E2E base URL: %v", err)
	}
	var userSession string
	for _, cookie := range jar.Cookies(baseURL) {
		if cookie.Name == "user_session" {
			userSession = cookie.Value
			break
		}
	}
	if userSession == "" {
		t.Fatal("user login did not store a user session cookie")
	}
	for _, path := range []string{"/", "/server/about", "/server/privacy", "/server/terms", "/server/help", "/server/security"} {
		response, err := e2eHTMLGet(t, client, base+path)
		if err != nil {
			t.Fatalf("load %s with authenticated HTTP client: %v", path, err)
		}
		body, readErr := io.ReadAll(response.Body)
		_ = response.Body.Close()
		if readErr != nil || response.StatusCode != http.StatusOK || !strings.Contains(response.Header.Get("Content-Type"), "text/html") || !strings.Contains(string(body), "<body") {
			t.Fatalf("authenticated SSR %s = status %d, content type %q, body bytes %d, read error %v", path, response.StatusCode, response.Header.Get("Content-Type"), len(body), readErr)
		}
	}
	headerCtx := browserContextWithTimeout(t, 30*time.Minute)
	assertPublicHeaderSessionCookieMatrix(t, headerCtx, base, userSession)
}

func registerProjectE2EUser(t *testing.T, username string) (*http.Client, *url.URL, string) {
	t.Helper()
	base := baseURL(t)
	jar, err := cookiejar.New(nil)
	if err != nil {
		t.Fatalf("create project user session cookie jar: %v", err)
	}
	client := e2eHTTPClient(t)
	client.Jar = jar
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }

	registration, err := e2eHTMLGet(t, client, base+"/server/auth/register")
	if err != nil {
		t.Fatalf("load project user registration page: %v", err)
	}
	registrationBody, err := io.ReadAll(registration.Body)
	if closeErr := registration.Body.Close(); closeErr != nil {
		t.Errorf("close project user registration response: %v", closeErr)
	}
	if err != nil || registration.StatusCode != http.StatusOK {
		t.Fatalf("project user registration page = %d; read error=%v", registration.StatusCode, err)
	}
	csrf := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindSubmatch(registrationBody)
	if len(csrf) != 2 {
		t.Fatal("project user registration form omitted CSRF token")
	}
	response, err := client.PostForm(base+"/server/auth/register", url.Values{
		"csrf_token":       {string(csrf[1])},
		"username":         {username},
		"email":            {username + "@example.test"},
		"password":         {"test-only-user-password-42"},
		"confirm_password": {"test-only-user-password-42"},
	})
	if err != nil {
		t.Fatalf("register project test user: %v", err)
	}
	if closeErr := response.Body.Close(); closeErr != nil {
		t.Errorf("close project user registration result: %v", closeErr)
	}
	if response.StatusCode != http.StatusSeeOther {
		t.Fatalf("project user registration = %d, want redirect", response.StatusCode)
	}

	origin, err := url.Parse(base)
	if err != nil {
		t.Fatalf("parse project test origin: %v", err)
	}
	var session string
	for _, cookie := range jar.Cookies(origin) {
		if cookie.Name == "user_session" {
			session = cookie.Value
			break
		}
	}
	if session == "" {
		t.Fatal("project user registration did not create a user session")
	}
	adminClient := e2eHTTPClient(t)
	usersRequest, err := http.NewRequest(http.MethodGet, base+"/api/v1/server/administration/moderation/users", nil)
	if err != nil {
		t.Fatalf("create project user lookup request: %v", err)
	}
	usersRequest.Header.Set("Authorization", "Bearer "+e2eOperatorToken(t))
	usersResponse, err := adminClient.Do(usersRequest)
	if err != nil {
		t.Fatalf("look up project test user: %v", err)
	}
	var usersEnvelope struct {
		OK   bool `json:"ok"`
		Data []struct {
			ID       int    `json:"id"`
			Username string `json:"username"`
		} `json:"data"`
	}
	decodeErr := json.NewDecoder(usersResponse.Body).Decode(&usersEnvelope)
	closeErr := usersResponse.Body.Close()
	if decodeErr != nil || closeErr != nil || usersResponse.StatusCode != http.StatusOK || !usersEnvelope.OK {
		t.Fatalf("list project test users = %d; decode error=%v; close error=%v", usersResponse.StatusCode, decodeErr, closeErr)
	}
	var projectUserID int
	for _, listedUser := range usersEnvelope.Data {
		if listedUser.Username == username {
			projectUserID = listedUser.ID
			break
		}
	}
	if projectUserID < 1 {
		t.Fatalf("moderation user list omitted project test user %q", username)
	}
	roleRequest, err := http.NewRequest(http.MethodPut, fmt.Sprintf("%s/api/v1/server/administration/moderation/users/%d/role", base, projectUserID), strings.NewReader(`{"role":"moderator"}`))
	if err != nil {
		t.Fatalf("create project user role request: %v", err)
	}
	roleRequest.Header.Set("Authorization", "Bearer "+e2eOperatorToken(t))
	roleRequest.Header.Set("Content-Type", "application/json")
	roleResponse, err := adminClient.Do(roleRequest)
	if err != nil {
		t.Fatalf("assign project write role: %v", err)
	}
	if closeErr := roleResponse.Body.Close(); closeErr != nil {
		t.Errorf("close project user role response: %v", closeErr)
	}
	if roleResponse.StatusCode != http.StatusOK {
		t.Fatalf("assign project write role = %d", roleResponse.StatusCode)
	}
	return client, origin, session
}

func setProjectBrowserUserSession(t *testing.T, ctx context.Context, origin *url.URL, session string) {
	t.Helper()
	if err := chromedp.Run(ctx,
		chromedp.Navigate("about:blank"),
		chromedp.WaitReady("body"),
		network.Enable(),
		network.ClearBrowserCookies(),
		chromedp.ActionFunc(func(ctx context.Context) error {
			return network.SetCookie("user_session", session).
				WithURL(origin.String()).WithPath("/").WithSecure(origin.Scheme == "https").Do(ctx)
		}),
		chromedp.ActionFunc(func(ctx context.Context) error {
			return network.SetCookie("lang", "en").
				WithURL(origin.String()).WithPath("/").WithSecure(origin.Scheme == "https").Do(ctx)
		}),
	); err != nil {
		t.Fatalf("install project user session in browser: %v", err)
	}
}

func projectPageCSRF(t *testing.T, body []byte) string {
	t.Helper()
	match := regexp.MustCompile(`name="csrf_token" value="([^"]+)"`).FindSubmatch(body)
	if len(match) != 2 {
		t.Fatal("project page form omitted its CSRF token")
	}
	return string(match[1])
}

func Test03ZZProjectPagesSSRCreateUpdateAndRejectUnsafeRepository(t *testing.T) {
	client, origin, _ := registerProjectE2EUser(t, "e2e-project-ssr")
	projectsURL := origin.String() + "/projects"
	page, err := e2eHTMLGet(t, client, projectsURL)
	if err != nil {
		t.Fatalf("load SSR projects page: %v", err)
	}
	pageBody, err := io.ReadAll(page.Body)
	if closeErr := page.Body.Close(); closeErr != nil {
		t.Errorf("close SSR projects page: %v", closeErr)
	}
	if err != nil || page.StatusCode != http.StatusOK {
		t.Fatalf("SSR projects page = %d; read error=%v", page.StatusCode, err)
	}
	for _, marker := range []string{"<title>Projects", "e2e-project-ssr", "Add a project", "You have not added any projects yet."} {
		if !strings.Contains(string(pageBody), marker) {
			t.Errorf("SSR projects page omitted %q", marker)
		}
	}

	created, err := client.PostForm(projectsURL, url.Values{
		"csrf_token":     {projectPageCSRF(t, pageBody)},
		"name":           {"e2e-ssr-project"},
		"repository_url": {"https://example.test/e2e/ssr"},
		"branch":         {"main"},
	})
	if err != nil {
		t.Fatalf("create SSR project: %v", err)
	}
	if closeErr := created.Body.Close(); closeErr != nil {
		t.Errorf("close SSR project create response: %v", closeErr)
	}
	projectPath := created.Header.Get("Location")
	if created.StatusCode != http.StatusSeeOther || !strings.HasPrefix(projectPath, "/projects/") {
		t.Fatalf("SSR project creation = %d location=%q", created.StatusCode, projectPath)
	}

	detail, err := e2eHTMLGet(t, client, origin.String()+projectPath)
	if err != nil {
		t.Fatalf("load SSR project detail: %v", err)
	}
	detailBody, err := io.ReadAll(detail.Body)
	if closeErr := detail.Body.Close(); closeErr != nil {
		t.Errorf("close SSR project detail: %v", closeErr)
	}
	if err != nil || detail.StatusCode != http.StatusOK {
		t.Fatalf("SSR project detail = %d; read error=%v", detail.StatusCode, err)
	}
	for _, marker := range []string{"e2e-ssr-project", "https://example.test/e2e/ssr", "Project details", "Project settings"} {
		if !strings.Contains(string(detailBody), marker) {
			t.Errorf("SSR project detail omitted %q", marker)
		}
	}

	updated, err := client.PostForm(origin.String()+projectPath, url.Values{
		"csrf_token":            {projectPageCSRF(t, detailBody)},
		"action":                {"update"},
		"name":                  {"e2e-ssr-project-updated"},
		"repository_url":        {"https://example.test/e2e/ssr"},
		"branch":                {"release"},
		"pipeline_config":       {""},
		"storage_connection_id": {""},
		"auto_detect":           {"on"},
	})
	if err != nil {
		t.Fatalf("update SSR project: %v", err)
	}
	if closeErr := updated.Body.Close(); closeErr != nil {
		t.Errorf("close SSR project update response: %v", closeErr)
	}
	if updated.StatusCode != http.StatusSeeOther || updated.Header.Get("Location") != projectPath+"?saved=1" {
		t.Fatalf("SSR project update = %d location=%q", updated.StatusCode, updated.Header.Get("Location"))
	}
	updatedPage, err := e2eHTMLGet(t, client, origin.String()+projectPath+"?saved=1")
	if err != nil {
		t.Fatalf("reload updated SSR project: %v", err)
	}
	updatedBody, err := io.ReadAll(updatedPage.Body)
	if closeErr := updatedPage.Body.Close(); closeErr != nil {
		t.Errorf("close updated SSR project: %v", closeErr)
	}
	if err != nil || updatedPage.StatusCode != http.StatusOK || !strings.Contains(string(updatedBody), "e2e-ssr-project-updated") || !strings.Contains(string(updatedBody), "release") || !strings.Contains(string(updatedBody), "Project settings saved.") {
		t.Fatalf("updated SSR project page = %d; read error=%v", updatedPage.StatusCode, err)
	}

	invalidPage, err := e2eHTMLGet(t, client, projectsURL)
	if err != nil {
		t.Fatalf("reload projects page before validation scenario: %v", err)
	}
	invalidForm, err := io.ReadAll(invalidPage.Body)
	if closeErr := invalidPage.Body.Close(); closeErr != nil {
		t.Errorf("close project validation form: %v", closeErr)
	}
	if err != nil || invalidPage.StatusCode != http.StatusOK {
		t.Fatalf("projects page before invalid repository = %d; read error=%v", invalidPage.StatusCode, err)
	}
	invalid, err := client.PostForm(projectsURL, url.Values{
		"csrf_token":     {projectPageCSRF(t, invalidForm)},
		"name":           {"e2e-ssr-unsafe"},
		"repository_url": {"http://127.0.0.1/private"},
		"branch":         {"main"},
	})
	if err != nil {
		t.Fatalf("submit unsafe SSR repository: %v", err)
	}
	invalidBody, err := io.ReadAll(invalid.Body)
	if closeErr := invalid.Body.Close(); closeErr != nil {
		t.Errorf("close unsafe SSR project response: %v", closeErr)
	}
	if err != nil || invalid.StatusCode != http.StatusUnprocessableEntity || !strings.Contains(string(invalidBody), "Enter a valid repository URL.") {
		t.Fatalf("unsafe SSR repository response = %d; read error=%v; body=%q", invalid.StatusCode, err, invalidBody)
	}
}

func Test03ZZProjectPagesNoJavaScriptCreateAndRejectUnsafeRepository(t *testing.T) {
	_, origin, session := registerProjectE2EUser(t, "e2e-project-nojs")
	ctx := browserContext(t)
	captureBrowserFailureArtifacts(t, ctx)
	setProjectBrowserUserSession(t, ctx, origin, session)
	var text string
	if err := chromedp.Run(ctx,
		emulation.SetScriptExecutionDisabled(true),
		chromedp.Navigate(origin.String()+"/projects"),
		chromedp.WaitVisible("#project-name"),
		chromedp.TextContent("main", &text),
	); err != nil {
		t.Fatalf("load no-JS projects page: %v", err)
	}
	if !strings.Contains(text, "Your projects") || !strings.Contains(text, "Add a project") {
		t.Fatalf("no-JS projects page omitted its list or create form: %q", text)
	}
	if err := chromedp.Run(ctx,
		chromedp.SendKeys("#project-name", "e2e-nojs-project"),
		chromedp.SendKeys("#project-repository", "https://example.test/e2e/nojs"),
		chromedp.SendKeys("#project-branch", "main"),
		chromedp.Click(".section-card[aria-labelledby=project-create-heading] button[type=submit]"),
		chromedp.WaitVisible("#project-details-heading"),
		chromedp.TextContent("main", &text),
	); err != nil {
		t.Fatalf("create project without JavaScript: %v", err)
	}
	if !strings.Contains(text, "e2e-nojs-project") || !strings.Contains(text, "https://example.test/e2e/nojs") {
		t.Fatalf("no-JS project detail omitted created project data: %q", text)
	}
	if err := chromedp.Run(ctx,
		chromedp.Navigate(origin.String()+"/projects"),
		chromedp.WaitVisible("#project-name"),
		chromedp.SendKeys("#project-name", "e2e-nojs-unsafe"),
		chromedp.SendKeys("#project-repository", "http://127.0.0.1/private"),
		chromedp.Click(".section-card[aria-labelledby=project-create-heading] button[type=submit]"),
		chromedp.WaitVisible("main [role=alert]"),
		chromedp.TextContent("main", &text),
	); err != nil {
		t.Fatalf("render no-JS project validation error: %v", err)
	}
	if !strings.Contains(text, "Enter a valid repository URL.") {
		t.Fatalf("no-JS project validation error was not rendered: %q", text)
	}
}

func Test03ZZProjectPagesFullBrowserCreateAndUpdate(t *testing.T) {
	_, origin, session := registerProjectE2EUser(t, "e2e-project-js")
	ctx := browserContext(t)
	captureBrowserFailureArtifacts(t, ctx)
	var consoleErrors, failedAssets []string
	requestURLs := make(map[network.RequestID]string)
	var eventsMu sync.Mutex
	chromedp.ListenTarget(ctx, func(event any) {
		eventsMu.Lock()
		defer eventsMu.Unlock()
		switch value := event.(type) {
		case *network.EventRequestWillBeSent:
			requestURLs[value.RequestID] = value.Request.URL
		case *runtime.EventExceptionThrown:
			consoleErrors = append(consoleErrors, value.ExceptionDetails.Text)
		case *network.EventLoadingFailed:
			if strings.Contains(requestURLs[value.RequestID], "/static/") {
				failedAssets = append(failedAssets, requestURLs[value.RequestID]+": "+value.ErrorText)
			}
		}
	})
	setProjectBrowserUserSession(t, ctx, origin, session)
	var text string
	if err := chromedp.Run(ctx,
		runtime.Enable(),
		chromedp.Navigate(origin.String()+"/projects"),
		chromedp.WaitVisible("#project-name"),
		chromedp.TextContent("main", &text),
	); err != nil {
		t.Fatalf("load full-JS projects page: %v", err)
	}
	if !strings.Contains(text, "Add a project") {
		t.Fatalf("full-JS projects page omitted create form: %q", text)
	}
	if err := chromedp.Run(ctx,
		chromedp.SendKeys("#project-name", "e2e-js-project"),
		chromedp.SendKeys("#project-repository", "https://example.test/e2e/js"),
		chromedp.SendKeys("#project-branch", "main"),
		chromedp.Click(".section-card[aria-labelledby=project-create-heading] button[type=submit]"),
		chromedp.WaitVisible("#project-details-heading"),
		chromedp.TextContent("main", &text),
	); err != nil {
		t.Fatalf("create full-JS project: %v", err)
	}
	if !strings.Contains(text, "e2e-js-project") || !strings.Contains(text, "https://example.test/e2e/js") {
		t.Fatalf("full-JS project detail omitted created data: %q", text)
	}
	if err := chromedp.Run(ctx,
		chromedp.Focus("#project-name"),
		chromedp.SendKeys("#project-name", kb.Control+"a"),
		chromedp.SendKeys("#project-name", "e2e-js-project-updated"),
		chromedp.Focus("#project-branch"),
		chromedp.SendKeys("#project-branch", kb.Control+"a"),
		chromedp.SendKeys("#project-branch", "release"),
		chromedp.Click(".section-card[aria-labelledby=project-update-heading] button[type=submit]"),
	); err != nil {
		t.Fatalf("submit full-JS project update: %v", err)
	}
	if err := chromedp.Run(ctx,
		chromedp.WaitVisible("main [role=status]"),
		chromedp.TextContent("main", &text),
	); err != nil {
		t.Fatalf("update full-JS project: %v", err)
	}
	var updateURL string
	var hasUpdateStatus bool
	if err := chromedp.Run(ctx,
		chromedp.Location(&updateURL),
		chromedp.Evaluate(`document.querySelector('main [role=status]') !== null`, &hasUpdateStatus),
	); err != nil {
		t.Fatalf("inspect full-JS project update result: %v", err)
	}
	if !hasUpdateStatus || !strings.Contains(text, "e2e-js-project-updated") || !strings.Contains(text, "release") {
		t.Fatalf("full-JS update URL %q has status=%t and page content %q", updateURL, hasUpdateStatus, text)
	}
	eventsMu.Lock()
	defer eventsMu.Unlock()
	if len(consoleErrors) != 0 || len(failedAssets) != 0 {
		t.Fatalf("full-JS project flow had console errors %v or failed static assets %v", consoleErrors, failedAssets)
	}
}
