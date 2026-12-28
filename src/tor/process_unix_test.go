//go:build linux

package tor

import (
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

func TestManagedTorCommandRequiresDedicatedTorrc(t *testing.T) {
	torrc := filepath.Join(t.TempDir(), "torrc")
	if !managedTorCommand("tor -f "+torrc, torrc) {
		t.Fatal("managed Tor process was not recognized")
	}
	if managedTorCommand("tor -f /etc/tor/torrc", torrc) {
		t.Fatal("system Tor process was considered app-owned")
	}
	if managedTorCommand("/usr/bin/other -f "+torrc, torrc) {
		t.Fatal("non-Tor process was considered app-owned")
	}
}

func TestTorControlPortTimeoutStopsChild(t *testing.T) {
	dir := t.TempDir()
	binary := filepath.Join(dir, "fake-tor")
	pidPath := filepath.Join(dir, "child.pid")
	script := "#!/bin/sh\necho $$ > " + pidPath + "\nexec sleep 60\n"
	if err := os.WriteFile(binary, []byte(script), 0700); err != nil {
		t.Fatal(err)
	}
	backend, err := ListenBackend()
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = backend.Listener.Close() }()
	cfg := DefaultConfig()
	cfg.StartupTimeout = 1
	_, err = startTorChildOnce(context.Background(), cfg, binary, filepath.Join(dir, "torrc"), filepath.Join(dir, "control_port"), filepath.Join(dir, "site"), backend)
	if err == nil || !strings.Contains(err.Error(), "control_port timeout") {
		t.Fatalf("startup error = %v", err)
	}
	data, e := os.ReadFile(pidPath)
	if e != nil {
		t.Fatal(e)
	}
	pid, e := strconv.Atoi(strings.TrimSpace(string(data)))
	if e != nil {
		t.Fatal(e)
	}
	if e = syscall.Kill(pid, 0); !errors.Is(e, syscall.ESRCH) {
		t.Fatalf("Tor child %d survived startup timeout: %v", pid, e)
	}
}

func TestWaitControlPortAcceptsLateCompletionAfterPartialFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "control_port")
	script := fmt.Sprintf("printf 'PORT=127.0.0.1:' > %q; sleep 5; printf '65001\\n' >> %q; sleep 1", file, file)
	cmd := exec.Command("sh", "-c", script)
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	addr, err := waitChildControl(context.Background(), cmd, exited, file, 7*time.Second)
	if err != nil {
		_ = cmd.Process.Kill()
		<-exited
		t.Fatal(err)
	}
	if addr != "127.0.0.1:65001" {
		t.Fatalf("control address = %q", addr)
	}
	_ = cmd.Process.Kill()
	<-exited
}

func TestWaitChildControlFailsFastWhenChildExits(t *testing.T) {
	cmd := exec.Command("sh", "-c", "exit 7")
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	exited := make(chan struct{})
	go func() { _ = cmd.Wait(); close(exited) }()
	start := time.Now()
	_, err := waitChildControl(context.Background(), cmd, exited, filepath.Join(t.TempDir(), "missing"), 10*time.Second)
	if err == nil {
		t.Fatal("waitChildControl accepted an exited child")
	}
	if time.Since(start) > 2*time.Second {
		t.Fatal("waitChildControl did not fail fast")
	}
}

func TestReapStaleTorOnlyStopsAppOwnedDataDirectoryProcess(t *testing.T) {
	torrc := filepath.Join(t.TempDir(), "torrc")
	cmd := exec.Command("bash", "-c", fmt.Sprintf("exec -a 'tor -f %s' bash -c 'while :; do read -t 1 _ || true; done'", torrc))
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	waited := make(chan error, 1)
	go func() { waited <- cmd.Wait() }()
	pidPath := filepath.Join(t.TempDir(), "tor.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(cmd.Process.Pid)), 0600); err != nil {
		_ = cmd.Process.Kill()
		if waitErr := <-waited; waitErr != nil {
			t.Logf("collect killed Tor child: %v", waitErr)
		}
		t.Fatal(err)
	}
	var processArgs []byte
	deadline := time.Now().Add(time.Second)
	for time.Now().Before(deadline) {
		processArgs, _ = exec.Command("ps", "-p", strconv.Itoa(cmd.Process.Pid), "-o", "args=").Output()
		if managedTorCommand(string(processArgs), torrc) {
			break
		}
		select {
		case waitErr := <-waited:
			t.Fatalf("fake Tor process exited before it could be reaped: %v", waitErr)
		default:
		}
		time.Sleep(10 * time.Millisecond)
	}
	if !managedTorCommand(string(processArgs), torrc) {
		t.Fatalf("process command was not recognized: args=%q", strings.TrimSpace(string(processArgs)))
	}
	reaped, err := reapStaleTor(pidPath, torrc)
	if err != nil {
		t.Fatal(err)
	}
	if !reaped {
		_ = cmd.Process.Kill()
		if waitErr := <-waited; waitErr != nil {
			t.Logf("collect killed Tor child: %v", waitErr)
		}
		t.Fatalf("app-owned stale Tor process was not reaped: args=%q", strings.TrimSpace(string(processArgs)))
	}
	select {
	case waitErr := <-waited:
		if waitErr == nil {
			t.Fatal("reaped Tor child exited without a termination status")
		}
	case <-time.After(5 * time.Second):
		t.Fatal("reaped Tor child was not collected")
	}
}

func TestReapStaleTorLeavesUnrelatedPidAlone(t *testing.T) {
	torrc := filepath.Join(t.TempDir(), "torrc")
	pidPath := filepath.Join(t.TempDir(), "tor.pid")
	if err := os.WriteFile(pidPath, []byte(strconv.Itoa(os.Getpid())), 0600); err != nil {
		t.Fatal(err)
	}
	reaped, err := reapStaleTor(pidPath, torrc)
	if err != nil {
		t.Fatal(err)
	}
	if reaped {
		t.Fatal("reaper claimed an unrelated process")
	}
	if err = syscall.Kill(os.Getpid(), 0); err != nil {
		t.Fatalf("test process was affected: %v", err)
	}
}
