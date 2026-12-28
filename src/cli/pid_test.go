package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"github.com/webappsgo/tachyonci/src/paths"
)

func pidTestFile(t *testing.T) string {
	t.Helper()
	base := filepath.Join(os.TempDir(), paths.ProjectOrg)
	if err := os.MkdirAll(base, 0o700); err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp(base, paths.InternalName+"-")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	return filepath.Join(dir, "server.pid")
}

func TestCheckPIDFileDetectsCurrentBinary(t *testing.T) {
	path := pidTestFile(t)
	if err := os.WriteFile(path, []byte(strconv.Itoa(os.Getpid())+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	running, pid, err := CheckPIDFile(path)
	if err != nil || !running || pid != os.Getpid() {
		t.Fatalf("CheckPIDFile() = (%v, %d, %v), want current process", running, pid, err)
	}
}

func TestCheckPIDFileRemovesCorruptAndStaleFiles(t *testing.T) {
	for _, content := range []string{"not-a-pid", "-1", "2147483647"} {
		t.Run(content, func(t *testing.T) {
			path := pidTestFile(t)
			if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
				t.Fatal(err)
			}
			running, pid, err := CheckPIDFile(path)
			if err != nil || running || pid != 0 {
				t.Fatalf("CheckPIDFile() = (%v, %d, %v), want no running instance", running, pid, err)
			}
			if _, err := os.Stat(path); !os.IsNotExist(err) {
				t.Fatalf("stale PID file remains: stat error = %v", err)
			}
		})
	}
}

func TestRemovePIDFileOnlyRemovesCurrentProcessRecord(t *testing.T) {
	path := pidTestFile(t)
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", os.Getpid()+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := RemovePIDFile(path); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("PID file for another process was removed: %v", err)
	}
}

func TestPIDFileWritesAndRemovesHostState(t *testing.T) {
	path := pidTestFile(t)
	if err := writePIDFile(path, true); err != nil {
		t.Fatalf("container PID write should be ignored: %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("container PID write created a file: %v", err)
	}
	if err := writePIDFile(path, false); err != nil {
		t.Fatalf("writePIDFile() error = %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != fmt.Sprintf("%d\n", os.Getpid()) {
		t.Fatalf("PID file content = %q", data)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	wantMode := os.FileMode(0o600)
	if runtime.GOOS != "windows" && isElevated() {
		wantMode = 0o644
	}
	if got := info.Mode().Perm(); got != wantMode {
		t.Fatalf("PID file mode = %04o, want %04o", got, wantMode)
	}
	if err := writePIDFile(path, false); err == nil || !strings.Contains(err.Error(), "already running") {
		t.Fatalf("duplicate write error = %v", err)
	}
	if err := removePIDFile(path, false); err != nil {
		t.Fatalf("removePIDFile() error = %v", err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("PID file remains after removal: %v", err)
	}
	if err := removePIDFile(path, false); err != nil {
		t.Fatalf("removing a missing PID file: %v", err)
	}
}

func TestRemovePIDFilePreservesOtherProcessAndContainerState(t *testing.T) {
	path := pidTestFile(t)
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", os.Getpid()+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removePIDFile(path, false); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("PID file for another process was removed: %v", err)
	}
	if err := os.WriteFile(path, []byte(fmt.Sprintf("%d\n", os.Getpid())), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := removePIDFile(path, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path); err != nil {
		t.Fatalf("container PID cleanup removed host state: %v", err)
	}
}
