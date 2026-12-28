package cli

import (
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"time"
)

// ShowStatus queries the local health endpoint and prints a summary.
// It returns an error when the server is unreachable or unhealthy so the
// caller can exit non-zero, which is what container health checks rely on.
func ShowStatus(address string, port int, tlsEnabled ...bool) error {
	scheme := "http"
	if len(tlsEnabled) > 0 && tlsEnabled[0] {
		scheme = "https"
	}
	url := statusURL(address, port, scheme)

	client := &http.Client{Timeout: 5 * time.Second}
	return showStatus(client, address, port, scheme, url)
}

func statusURL(address string, port int, scheme string) string {
	return fmt.Sprintf("%s://%s/server/healthz", scheme, net.JoinHostPort(getConnectAddress(address), fmt.Sprint(port)))
}

func showStatus(client *http.Client, address string, port int, scheme, url string) error {
	request, err := http.NewRequest(http.MethodGet, url, nil)
	if err != nil {
		return fmt.Errorf("create health check request: %w", err)
	}
	request.Header.Set("User-Agent", "tachyonci-status")
	resp, err := client.Do(request)
	if err != nil {
		return fmt.Errorf("health check failed: %w", err)
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("health check returned status %d", resp.StatusCode)
	}

	var status map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&status); err != nil {
		fmt.Printf("%s Server is running\n", icon("✅", "[OK]"))
		return nil
	}

	fmt.Printf("%s Server is running and healthy\n", icon("✅", "[OK]"))
	fmt.Printf("   Version:  %v\n", status["version"])
	fmt.Printf("   Mode:     %v\n", status["mode"])
	fmt.Printf("   Uptime:   %v\n", status["uptime"])
	fmt.Printf("   Address:  %s://%s\n", scheme, net.JoinHostPort(getDisplayAddress(address), fmt.Sprint(port)))

	return nil
}

// getConnectAddress returns the address the health check should dial.
// A wildcard bind address is not connectable, so it becomes the loopback
// interface rather than a name that may not resolve inside a container.
func getConnectAddress(address string) string {
	switch address {
	case "", "0.0.0.0", "[::]", "::":
		return "127.0.0.1"
	}
	return address
}

// getDisplayAddress turns a wildcard bind address into something reachable and
// printable, preferring the host name when one is configured.
func getDisplayAddress(address string) string {
	if address == "0.0.0.0" || address == "127.0.0.1" || address == "localhost" || address == "[::]" || address == "" {
		hostname, err := os.Hostname()
		if err == nil && hostname != "" && hostname != "localhost" {
			return hostname
		}
		return "localhost"
	}
	return address
}
