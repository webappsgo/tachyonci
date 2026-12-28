package main

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/client/tui"
	"github.com/webappsgo/tachyonci/src/common/display"
	"golang.org/x/term"
)

type clientSetupResult struct {
	ServerURL    string
	Token        string
	Save         bool
	SetAsDefault bool
}

func shouldOfferClientSetup(err error, environment display.DisplayEnv) bool {
	if !hasNoResolvedClientServer(err) {
		return false
	}
	switch environment.Mode {
	case display.DisplayModeGUI, display.DisplayModeTUI:
		return true
	case display.DisplayModeCLI:
		return term.IsTerminal(int(os.Stdin.Fd())) && term.IsTerminal(int(os.Stdout.Fd()))
	default:
		return false
	}
}

func hasNoResolvedClientServer(err error) bool {
	if err == nil {
		return false
	}
	message := err.Error()
	return strings.HasPrefix(message, "server URL is required") || strings.Contains(message, "no TachyonCI server URL passed /api/autodiscover")
}

func runClientSetup(mode display.DisplayMode, configPath, apiVersion, themeMode string) (clientSetupResult, bool, error) {
	test := func(serverURL, token string) error {
		return verifySetupConnection(serverURL, token, apiVersion)
	}
	if mode == display.DisplayModeGUI {
		return runNativeClientSetup(test)
	}
	if mode == display.DisplayModeCLI || narrowTerminal() {
		return runInlineClientSetup(test)
	}
	result, complete, err := tui.RunSetup(themeMode, test)
	return clientSetupResult{
		ServerURL: result.ServerURL, Token: result.Token, Save: result.Save, SetAsDefault: result.SetAsDefault,
	}, complete, err
}

func narrowTerminal() bool {
	width, _, err := term.GetSize(int(os.Stdout.Fd()))
	return err == nil && width < 40
}

func verifySetupConnection(serverURL, token, apiVersion string) error {
	baseURL, err := normalizeConnectionURL(serverURL)
	if err != nil {
		return err
	}
	if err := verifyProjectServer(baseURL); err != nil {
		return fmt.Errorf("server check failed: %w", err)
	}
	if token == "" {
		return nil
	}
	request, err := http.NewRequest(http.MethodGet, baseURL+"/api/"+apiVersion+"/server/auth/check", nil)
	if err != nil {
		return fmt.Errorf("create token check request: %w", err)
	}
	request.Header.Set("Authorization", "Bearer "+token)
	ctx, cancel := context.WithTimeout(request.Context(), 10*time.Second)
	defer cancel()
	response, err := (&http.Client{Timeout: 10 * time.Second}).Do(request.WithContext(ctx))
	if err != nil {
		return fmt.Errorf("check API token: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	switch response.StatusCode {
	case http.StatusOK:
		return nil
	case http.StatusUnauthorized:
		return errors.New("server rejected the API token")
	default:
		return fmt.Errorf("API token check returned HTTP %d", response.StatusCode)
	}
}

func runInlineClientSetup(test func(string, string) error) (clientSetupResult, bool, error) {
	reader := bufio.NewReader(os.Stdin)
	for {
		serverURL, err := readSetupLine(reader, "Server URL: ")
		if err != nil {
			return clientSetupResult{}, false, err
		}
		if _, err := fmt.Fprint(os.Stdout, "API token (optional, hidden; press Enter to skip): "); err != nil {
			return clientSetupResult{}, false, fmt.Errorf("write setup prompt: %w", err)
		}
		tokenBytes, err := term.ReadPassword(int(os.Stdin.Fd()))
		if _, writeErr := fmt.Fprintln(os.Stdout); writeErr != nil {
			return clientSetupResult{}, false, fmt.Errorf("write setup prompt: %w", writeErr)
		}
		if err != nil {
			return clientSetupResult{}, false, fmt.Errorf("read API token: %w", err)
		}
		token := strings.TrimSpace(string(tokenBytes))
		save, err := readSetupChoice(reader, "Save to configuration [Y/n]: ", true)
		if err != nil {
			return clientSetupResult{}, false, err
		}
		setAsDefault, err := readSetupChoice(reader, "Set as default server [y/N]: ", false)
		if err != nil {
			return clientSetupResult{}, false, err
		}
		if err := test(serverURL, token); err != nil {
			fmt.Fprintf(os.Stderr, "Connection failed: %v\n", err)
			retry, retryErr := readSetupChoice(reader, "Try again [Y/n]: ", true)
			if retryErr != nil {
				return clientSetupResult{}, false, retryErr
			}
			if retry {
				continue
			}
			return clientSetupResult{}, false, err
		}
		return clientSetupResult{ServerURL: serverURL, Token: token, Save: save, SetAsDefault: setAsDefault}, true, nil
	}
}

func readSetupLine(reader *bufio.Reader, prompt string) (string, error) {
	if _, err := fmt.Fprint(os.Stdout, prompt); err != nil {
		return "", fmt.Errorf("write setup prompt: %w", err)
	}
	value, err := reader.ReadString('\n')
	if err != nil && !errors.Is(err, io.EOF) {
		return "", fmt.Errorf("read setup input: %w", err)
	}
	if errors.Is(err, io.EOF) && value == "" {
		return "", errors.New("setup cancelled: no input available")
	}
	return strings.TrimSpace(value), nil
}

func readSetupChoice(reader *bufio.Reader, prompt string, defaultValue bool) (bool, error) {
	value, err := readSetupLine(reader, prompt)
	if err != nil {
		return false, err
	}
	switch strings.ToLower(value) {
	case "", "y", "yes":
		return defaultValue || value != "", nil
	case "n", "no":
		return false, nil
	default:
		return false, errors.New("answer setup choices with y or n")
	}
}
