package captcha

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/url"
	"strings"
	"testing"
)

func TestVerifyProviderRejectsMissingTokenAndUnknownProvider(t *testing.T) {
	accepted, err := VerifyProvider(context.Background(), "recaptcha", "secret", "", "")
	if err != nil || accepted {
		t.Fatalf("empty token result = accepted %t, error %v", accepted, err)
	}
	accepted, err = VerifyProvider(context.Background(), "unknown", "secret", "token", "")
	if err == nil || accepted {
		t.Fatalf("unknown provider result = accepted %t, error %v", accepted, err)
	}
}

type providerRoundTripper func(*http.Request) (*http.Response, error)

func (f providerRoundTripper) RoundTrip(request *http.Request) (*http.Response, error) {
	return f(request)
}

func TestVerifyProviderPostsOnlyRequiredFieldsAndAcceptsSuccess(t *testing.T) {
	for _, test := range []struct {
		provider string
		endpoint string
		remoteIP bool
	}{
		{provider: "recaptcha", endpoint: "https://www.google.com/recaptcha/api/siteverify", remoteIP: true},
		{provider: "hcaptcha", endpoint: "https://api.hcaptcha.com/siteverify"},
	} {
		t.Run(test.provider, func(t *testing.T) {
			client := &http.Client{Transport: providerRoundTripper(func(request *http.Request) (*http.Response, error) {
				if request.Method != http.MethodPost || request.URL.String() != test.endpoint {
					t.Errorf("request = %s %s", request.Method, request.URL)
				}
				if request.Header.Get("Content-Type") != "application/x-www-form-urlencoded" {
					t.Errorf("Content-Type = %q", request.Header.Get("Content-Type"))
				}
				body, err := io.ReadAll(request.Body)
				if err != nil {
					t.Fatal(err)
				}
				form, err := url.ParseQuery(string(body))
				if err != nil {
					t.Fatal(err)
				}
				if form.Get("secret") != "private" || form.Get("response") != "proof" {
					t.Errorf("provider form omitted required values: %v", form)
				}
				if test.remoteIP && form.Get("remoteip") != "192.0.2.1" {
					t.Errorf("reCAPTCHA remoteip = %q", form.Get("remoteip"))
				}
				if !test.remoteIP && form.Has("remoteip") {
					t.Errorf("hCaptcha unexpectedly received remoteip")
				}
				return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(strings.NewReader(`{"success":true}`)), Header: make(http.Header)}, nil
			})}
			accepted, err := verifyProviderWithClient(context.Background(), test.provider, "private", "proof", "192.0.2.1", client)
			if err != nil || !accepted {
				t.Fatalf("verifyProviderWithClient() = (%t, %v), want (true, nil)", accepted, err)
			}
		})
	}
}

func TestVerifyProviderFailsClosedOnProviderErrors(t *testing.T) {
	for _, test := range []struct {
		name       string
		statusCode int
		body       string
		wantError  bool
	}{
		{name: "rejected", statusCode: http.StatusOK, body: `{"success":false}`},
		{name: "server error", statusCode: http.StatusBadGateway, body: `{"success":true}`, wantError: true},
		{name: "invalid response", statusCode: http.StatusOK, body: `not json`, wantError: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			client := &http.Client{Transport: providerRoundTripper(func(*http.Request) (*http.Response, error) {
				return &http.Response{StatusCode: test.statusCode, Body: io.NopCloser(strings.NewReader(test.body)), Header: make(http.Header)}, nil
			})}
			accepted, err := verifyProviderWithClient(context.Background(), "hcaptcha", "private", "proof", "", client)
			if accepted || (err != nil) != test.wantError {
				t.Fatalf("verifyProviderWithClient() = (%t, %v), want (false, error=%t)", accepted, err, test.wantError)
			}
		})
	}
}

func TestVerifyProviderRejectsOversizedBodyAndHonorsContext(t *testing.T) {
	tooLarge := bytes.Repeat([]byte("x"), (64<<10)+1)
	client := &http.Client{Transport: providerRoundTripper(func(*http.Request) (*http.Response, error) {
		return &http.Response{StatusCode: http.StatusOK, Body: io.NopCloser(bytes.NewReader(tooLarge)), Header: make(http.Header)}, nil
	})}
	if accepted, err := verifyProviderWithClient(context.Background(), "hcaptcha", "private", "proof", "", client); err == nil || accepted {
		t.Fatalf("oversized response = (%t, %v), want rejection and error", accepted, err)
	}
	canceled, cancel := context.WithCancel(context.Background())
	cancel()
	client = &http.Client{Transport: providerRoundTripper(func(request *http.Request) (*http.Response, error) {
		return nil, request.Context().Err()
	})}
	if accepted, err := verifyProviderWithClient(canceled, "hcaptcha", "private", "proof", "", client); err == nil || accepted {
		t.Fatalf("canceled request = (%t, %v), want rejection and error", accepted, err)
	}
}
