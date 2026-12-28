package backup

import (
	"fmt"
	"strings"

	"golang.org/x/mod/semver"
)

func VersionWarnings(backupVersion, runningVersion string) ([]string, error) {
	backupSemver, backupOK := canonicalSemver(backupVersion)
	runningSemver, runningOK := canonicalSemver(runningVersion)
	if !backupOK || !runningOK {
		return []string{fmt.Sprintf("backup version %s cannot be compared with running version %s", versionOrUnknown(backupVersion), versionOrUnknown(runningVersion))}, nil
	}
	comparison := semver.Compare(backupSemver, runningSemver)
	if comparison > 0 {
		return nil, fmt.Errorf("backup is from a newer version (%s) than the running server (%s); update the server first", backupVersion, runningVersion)
	}
	if comparison < 0 {
		return []string{fmt.Sprintf("backup version %s is older than running version %s; its schema will be updated during startup", backupVersion, runningVersion)}, nil
	}
	return nil, nil
}

func canonicalSemver(value string) (string, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return "", false
	}
	if value[0] == 'V' {
		value = "v" + value[1:]
	} else if value[0] != 'v' {
		value = "v" + value
	}
	canonical := semver.Canonical(value)
	return canonical, canonical != ""
}

func versionOrUnknown(value string) string {
	if strings.TrimSpace(value) == "" {
		return "unknown"
	}
	return value
}
