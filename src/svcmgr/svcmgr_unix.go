//go:build !windows

package svcmgr

import (
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"syscall"

	"github.com/webappsgo/tachyonci/src/paths"
)

func isElevated() bool { return os.Geteuid() == 0 }

func IsElevated() bool { return isElevated() }

func isServiceIdentity() bool {
	current, err := user.Current()
	if err != nil {
		return false
	}
	service, err := user.Lookup(strings.ToLower(paths.InternalName))
	if err == nil && current.Uid == service.Uid {
		return true
	}
	return strings.EqualFold(current.Username, strings.ToLower(paths.InternalName))
}

func IsServiceIdentity() bool { return isServiceIdentity() }

func canEscalate() bool {
	if isElevated() {
		return true
	}
	if exec.Command("sudo", "-n", "true").Run() == nil {
		return true
	}
	current, err := user.Current()
	if err != nil {
		return false
	}
	groups, err := current.GroupIds()
	if err != nil {
		return false
	}
	for _, gid := range groups {
		group, err := user.LookupGroupId(gid)
		if err == nil && (group.Name == "sudo" || group.Name == "wheel" || group.Name == "admin") {
			return true
		}
	}
	for _, tool := range []string{"pkexec", "doas", "su"} {
		if _, err := exec.LookPath(tool); err == nil {
			return true
		}
	}
	return false
}

func reexecElevated(command string) error {
	binary, err := binaryPath()
	if err != nil {
		return err
	}
	fmt.Print("Service management requires administrator privileges. Continue? [Y/n] ")
	var response string
	if _, err := fmt.Fscan(os.Stdin, &response); err != nil && err != io.EOF {
		return fmt.Errorf("read escalation response: %w", err)
	}
	if strings.EqualFold(response, "n") || strings.EqualFold(response, "no") {
		return fmt.Errorf("service escalation declined")
	}
	args := append([]string{binary}, os.Args[1:]...)
	if commandExists("sudo") {
		return runServiceCommand("sudo", args...)
	}
	if commandExists("pkexec") {
		return runServiceCommand("pkexec", args...)
	}
	if commandExists("doas") {
		return runServiceCommand("doas", args...)
	}
	if runtime.GOOS == "darwin" && commandExists("osascript") {
		script := "do shell script " + strconv.Quote(shellQuote(binary)+" "+shellQuoteArgs(os.Args[1:])) + " with administrator privileges"
		return runServiceCommand("osascript", "-e", script)
	}
	if commandExists("su") {
		return runServiceCommand("su", "-c", shellQuote(binary)+" "+shellQuoteArgs(os.Args[1:]))
	}
	return fmt.Errorf("service management requires elevation; rerun with sudo or as root")
}

func shellQuoteArgs(args []string) string {
	quoted := make([]string, len(args))
	for index, arg := range args {
		quoted[index] = shellQuote(arg)
	}
	return strings.Join(quoted, " ")
}

// PrepareServiceAccountAndDirectories creates the fixed account and gives it
// the application paths before an init manager starts the server.
func prepareServiceAccountAndDirectories() error {
	account := strings.ToLower(paths.InternalName)
	if _, err := user.Lookup(account); err != nil {
		if err := createServiceAccount(account); err != nil {
			return err
		}
		marker := filepath.Join(filepath.Dir(paths.ConfigDir()), paths.InternalName+".service-account-created")
		if err := os.MkdirAll(filepath.Dir(marker), 0755); err != nil {
			return err
		}
		if err := os.WriteFile(marker, []byte(account+"\n"), 0600); err != nil {
			return err
		}
	}
	return ensureServiceDirectories(account)
}

func createServiceAccount(account string) error {
	if runtime.GOOS == "darwin" {
		uid := freeUID(200, 399)
		gid := freeGID(200, 399)
		values := [][2]string{{"UniqueID", strconv.Itoa(uid)}, {"PrimaryGroupID", strconv.Itoa(gid)}, {"NFSHomeDirectory", paths.DataDir()}, {"UserShell", "/usr/bin/false"}}
		if err := runServiceCommand("dscl", ".", "-create", "/Groups/"+account); err != nil {
			return err
		}
		if err := runServiceCommand("dscl", ".", "-create", "/Groups/"+account, "PrimaryGroupID", strconv.Itoa(gid)); err != nil {
			return err
		}
		if err := runServiceCommand("dscl", ".", "-create", "/Users/"+account); err != nil {
			return err
		}
		for _, pair := range values {
			if err := runServiceCommand("dscl", ".", "-create", "/Users/"+account, pair[0], pair[1]); err != nil {
				return err
			}
		}
		return nil
	}
	if runtime.GOOS == "freebsd" {
		if err := runServiceCommand("pw", "groupadd", account, "-g", strconv.Itoa(freeGID(200, 899))); err != nil {
			return err
		}
		return runServiceCommand("pw", "useradd", account, "-g", account, "-d", paths.DataDir(), "-s", "/usr/sbin/nologin")
	}
	if commandExists("groupadd") && commandExists("useradd") {
		uid := freeUID(200, 899)
		gid := freeGID(200, 899)
		if err := runServiceCommand("groupadd", "--system", "--gid", strconv.Itoa(gid), account); err != nil && !groupExists(account) {
			return err
		}
		return runServiceCommand("useradd", "--system", "--no-create-home", "--uid", strconv.Itoa(uid), "--gid", account, "--home-dir", paths.DataDir(), "--shell", "/usr/sbin/nologin", account)
	}
	if commandExists("addgroup") && commandExists("adduser") {
		gid := freeGID(200, 899)
		uid := freeUID(200, 899)
		if err := runServiceCommand("addgroup", "-S", "-g", strconv.Itoa(gid), account); err != nil && !groupExists(account) {
			return err
		}
		return runServiceCommand("adduser", "-S", "-D", "-H", "-u", strconv.Itoa(uid), "-G", account, "-h", paths.DataDir(), "-s", "/sbin/nologin", account)
	}
	return fmt.Errorf("cannot create service account: no supported account management tools found")
}

func groupExists(name string) bool { _, err := user.LookupGroup(name); return err == nil }
func freeGID(min, max int) int {
	reserved := map[int]bool{101: true, 102: true, 103: true, 104: true, 105: true, 106: true, 107: true, 108: true, 109: true, 110: true, 170: true, 171: true, 172: true, 173: true, 174: true, 175: true, 176: true, 177: true, 178: true, 179: true, 980: true, 981: true, 982: true, 983: true, 984: true, 985: true, 986: true, 987: true, 988: true, 989: true, 990: true, 991: true, 992: true, 993: true, 994: true, 995: true, 996: true, 997: true, 998: true, 999: true, 65534: true}
	for id := min; id <= max; id++ {
		if !reserved[id] {
			if _, err := user.LookupGroupId(strconv.Itoa(id)); err != nil {
				return id
			}
		}
	}
	return min
}
func freeUID(min, max int) int {
	reserved := map[int]bool{101: true, 102: true, 103: true, 104: true, 105: true, 106: true, 107: true, 108: true, 109: true, 110: true, 170: true, 171: true, 172: true, 173: true, 174: true, 175: true, 176: true, 177: true, 178: true, 179: true, 980: true, 981: true, 982: true, 983: true, 984: true, 985: true, 986: true, 987: true, 988: true, 989: true, 990: true, 991: true, 992: true, 993: true, 994: true, 995: true, 996: true, 997: true, 998: true, 999: true, 65534: true}
	for id := min; id <= max; id++ {
		if !reserved[id] {
			if _, err := user.LookupId(strconv.Itoa(id)); err != nil {
				return id
			}
		}
	}
	return min
}

func ensureServiceDirectories(account string) error {
	pathsToOwn := []string{paths.ConfigDir(), paths.DataDir(), paths.CacheDir(), paths.LogDir(), paths.DatabaseDir(), paths.BackupDir(), filepath.Join("/var/run", paths.InternalOrg, paths.InternalName)}
	for _, dir := range pathsToOwn {
		if err := os.MkdirAll(dir, 0755); err != nil {
			return fmt.Errorf("create %s: %w", dir, err)
		}
	}
	for _, dir := range pathsToOwn {
		if dir == paths.BackupDir() {
			if err := exec.Command("chown", account+":"+account, dir).Run(); err != nil {
				fmt.Fprintf(os.Stderr, "warning: cannot change backup directory ownership for %s: %v\n", dir, err)
			}
			continue
		}
		if err := exec.Command("chown", "-R", account+":"+account, dir).Run(); err != nil {
			return fmt.Errorf("set ownership on %s: %w", dir, err)
		}
	}
	return nil
}

// PrepareServerRuntime performs privileged setup while paths still resolve in
// the root context. The caller binds its listener before dropping privileges.
func PrepareServerRuntime() error {
	if !isElevated() {
		return nil
	}
	return prepareServiceAccountAndDirectories()
}

func FreezeServerPaths() {
	for key, value := range map[string]string{"CONFIG_DIR": paths.ConfigDir(), "DATA_DIR": paths.DataDir(), "CACHE_DIR": paths.CacheDir(), "LOG_DIR": paths.LogDir(), "BACKUP_DIR": paths.BackupDir(), "DATABASE_DIR": paths.DatabaseDir()} {
		_ = os.Setenv(key, value)
	}
}

func DropServerPrivileges() error {
	if !isElevated() {
		return nil
	}
	account, err := user.Lookup(strings.ToLower(paths.InternalName))
	if err != nil {
		return fmt.Errorf("service account lookup: %w", err)
	}
	gid, err := strconv.Atoi(account.Gid)
	if err != nil {
		return fmt.Errorf("invalid service group ID: %w", err)
	}
	uid, err := strconv.Atoi(account.Uid)
	if err != nil {
		return fmt.Errorf("invalid service user ID: %w", err)
	}
	if err := syscall.Setgroups([]int{gid}); err != nil {
		return fmt.Errorf("set service supplementary groups: %w", err)
	}
	if err := syscall.Setgid(gid); err != nil {
		return fmt.Errorf("drop service group privileges: %w", err)
	}
	if err := syscall.Setuid(uid); err != nil {
		return fmt.Errorf("drop service user privileges: %w", err)
	}
	if os.Getuid() == 0 {
		return fmt.Errorf("privilege drop failed: process remains root")
	}
	return nil
}

func removeServiceData() error {
	account := strings.ToLower(paths.InternalName)
	marker := filepath.Join(filepath.Dir(paths.ConfigDir()), paths.InternalName+".service-account-created")
	markerData, markerErr := os.ReadFile(marker)
	createdByApp := markerErr == nil && strings.TrimSpace(string(markerData)) == account
	for _, path := range []string{paths.ConfigDir(), paths.DataDir(), paths.CacheDir(), paths.LogDir(), paths.BackupDir(), paths.PIDFile()} {
		if err := os.RemoveAll(path); err != nil {
			return fmt.Errorf("remove %s: %w", path, err)
		}
	}
	_ = os.Remove(marker)
	if createdByApp {
		switch runtime.GOOS {
		case "darwin":
			if err := runServiceCommand("dscl", ".", "-delete", "/Users/"+account); err != nil {
				return err
			}
			_ = runServiceCommand("dscl", ".", "-delete", "/Groups/"+account)
		case "freebsd":
			if err := runServiceCommand("pw", "userdel", account); err != nil {
				return err
			}
			_ = runServiceCommand("pw", "groupdel", account)
		default:
			if commandExists("userdel") {
				if err := runServiceCommand("userdel", account); err != nil {
					return err
				}
				_ = runServiceCommand("groupdel", account)
			} else {
				if err := runServiceCommand("deluser", account); err != nil {
					return err
				}
				_ = runServiceCommand("delgroup", account)
			}
		}
	}
	return nil
}

// VerifyBackupWritable reports backup ownership or permission failures without
// preventing the web server from starting.
func VerifyBackupWritable() error {
	path := paths.BackupDir()
	probe, err := os.CreateTemp(path, ".tachyonci-write-check-")
	if err == nil {
		name := probe.Name()
		_ = probe.Close()
		_ = os.Remove(name)
		return nil
	}
	info, statErr := os.Stat(path)
	owner := "unknown"
	mode := "unknown"
	if statErr == nil {
		mode = info.Mode().String()
		if stat, ok := info.Sys().(*syscall.Stat_t); ok {
			owner = strconv.FormatUint(uint64(stat.Uid), 10)
		}
	}
	account, _ := user.Current()
	return fmt.Errorf("backup path %s is not writable (owner=%s mode=%s service_user=%s): %w", path, owner, mode, account.Username, err)
}
