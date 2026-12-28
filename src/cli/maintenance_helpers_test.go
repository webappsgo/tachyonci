package cli

import (
	"os"
	"path/filepath"
	"testing"
)

func TestParseMaintenanceFlags(t *testing.T) {
	oldArgs := os.Args
	t.Cleanup(func() { os.Args = oldArgs })
	for _, tc := range []struct {
		name     string
		args     []string
		wantSSL  bool
		wantData bool
		wantPass string
		wantErr  bool
	}{
		{name: "empty flags", args: []string{"tachyonci"}},
		{name: "all options", args: []string{"tachyonci", "--include-ssl", "--include-data", "--password", "secret"}, wantSSL: true, wantData: true, wantPass: "secret"},
		{name: "equals password", args: []string{"tachyonci", "--password=safe-value"}, wantPass: "safe-value"},
		{name: "last password wins", args: []string{"tachyonci", "--password", "first", "--password=second"}, wantPass: "second"},
		{name: "missing password", args: []string{"tachyonci", "--password"}, wantErr: true},
		{name: "option is not a password", args: []string{"tachyonci", "--password", "--include-ssl"}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			os.Args = tc.args
			got, err := parseMaintenanceFlags()
			if (err != nil) != tc.wantErr {
				t.Fatalf("parseMaintenanceFlags() error = %v, wantErr %t", err, tc.wantErr)
			}
			if err != nil {
				return
			}
			if got.includeSSL != tc.wantSSL || got.includeData != tc.wantData || got.password != tc.wantPass {
				t.Fatalf("parseMaintenanceFlags() = %+v, want includeSSL=%t includeData=%t password=%q", got, tc.wantSSL, tc.wantData, tc.wantPass)
			}
		})
	}
}

func TestBackupConfigurationDetection(t *testing.T) {
	dir := updateTestTempDir(t)
	for _, tc := range []struct {
		name           string
		contents       string
		wantCompliance bool
		wantEncryption bool
	}{
		{name: "enabled values", contents: "server:\n  compliance:\n    enabled: true\n  backup:\n    encryption:\n      enabled: true\n", wantCompliance: true, wantEncryption: true},
		{name: "disabled values", contents: "server:\n  compliance:\n    enabled: false\n  backup:\n    encryption:\n      enabled: false\n"},
		{name: "wrong types", contents: "server:\n  compliance: enabled\n  backup:\n    encryption: true\n"},
		{name: "malformed yaml", contents: "server: [\n"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			filename := filepath.Join(dir, tc.name+".yml")
			if err := os.WriteFile(filename, []byte(tc.contents), 0o600); err != nil {
				t.Fatal(err)
			}
			if got := complianceModeEnabled(filename); got != tc.wantCompliance {
				t.Errorf("complianceModeEnabled() = %t, want %t", got, tc.wantCompliance)
			}
			if got := backupEncryptionEnabled(filename); got != tc.wantEncryption {
				t.Errorf("backupEncryptionEnabled() = %t, want %t", got, tc.wantEncryption)
			}
		})
	}
	if complianceModeEnabled(filepath.Join(dir, "missing.yml")) || backupEncryptionEnabled(filepath.Join(dir, "missing.yml")) {
		t.Fatal("missing configuration enabled compliance or backup encryption")
	}
}
