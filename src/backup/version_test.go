package backup

import (
	"strings"
	"testing"
)

func TestVersionWarnings(t *testing.T) {
	tests := []struct {
		name           string
		backupVersion  string
		runningVersion string
		warning        string
		wantError      string
	}{
		{name: "equal versions", backupVersion: "V1.2.3", runningVersion: "v1.2.3"},
		{name: "older backup", backupVersion: "1.2.2", runningVersion: "1.2.3", warning: "schema will be updated"},
		{name: "beta sorts before release", backupVersion: "1.2.3-beta", runningVersion: "1.2.3", warning: "schema will be updated"},
		{name: "newer backup", backupVersion: "1.2.4", runningVersion: "1.2.3", wantError: "newer version"},
		{name: "incomparable commit", backupVersion: "87eb912", runningVersion: "1.2.3", warning: "87eb912"},
		{name: "missing manifest version", runningVersion: "devel", warning: "unknown"},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			warnings, err := VersionWarnings(test.backupVersion, test.runningVersion)
			if test.wantError != "" {
				if err == nil || !strings.Contains(err.Error(), test.wantError) {
					t.Fatalf("VersionWarnings() error = %v, want %q", err, test.wantError)
				}
				return
			}
			if err != nil {
				t.Fatalf("VersionWarnings() error = %v", err)
			}
			if test.warning == "" && len(warnings) != 0 {
				t.Fatalf("VersionWarnings() = %v, want no warnings", warnings)
			}
			if test.warning != "" && (len(warnings) != 1 || !strings.Contains(warnings[0], test.warning)) {
				t.Fatalf("VersionWarnings() = %v, want warning containing %q", warnings, test.warning)
			}
		})
	}
}
