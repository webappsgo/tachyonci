//go:build windows

package i2p

import (
	"path/filepath"
	"testing"
)

func TestManagedI2PDCommandRequiresOwnedConfig(t *testing.T) {
	conf := filepath.Join(t.TempDir(), "i2p.conf")
	if !managedI2PDCommand(`C:\Program Files\i2pd\i2pd.exe --conf `+conf, conf) {
		t.Fatal("managed i2pd command not recognized")
	}
	if managedI2PDCommand(`C:\Program Files\i2pd\i2pd.exe --conf C:\system\i2pd.conf`, conf) {
		t.Fatal("system i2pd command considered app-owned")
	}
	if managedI2PDCommand(`C:\Program Files\other.exe --conf `+conf, conf) {
		t.Fatal("non-i2pd command considered app-owned")
	}
}
