//go:build !windows

package cli

import (
	"reflect"
	"testing"
)

func TestFilterDaemonFlag(t *testing.T) {
	got := filterDaemonFlag([]string{"--config", "/etc/tachyonci", "--daemon", "--daemon=true", "-daemon", "--mode", "production"})
	want := []string{"--config", "/etc/tachyonci", "--mode", "production"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("filtered daemon arguments = %#v, want %#v", got, want)
	}
}

func TestDaemonChildEnvironmentReplacesExistingMarker(t *testing.T) {
	got := daemonChildEnvironment([]string{"PATH=/usr/bin", "_DAEMON_CHILD=old", "LANG=C"})
	want := []string{"PATH=/usr/bin", "LANG=C", "_DAEMON_CHILD=1"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("daemon child environment = %#v, want marker replaced", got)
	}
}

func TestDaemonizeIfRequestedSkipsNonDaemonAndContainerRuns(t *testing.T) {
	if started, err := DaemonizeIfRequested(false); err != nil || started {
		t.Fatalf("DaemonizeIfRequested(false) = (%t, %v), want (false, nil)", started, err)
	}
	t.Setenv("container", "test")
	if started, err := DaemonizeIfRequested(true); err != nil || started {
		t.Fatalf("DaemonizeIfRequested(true) in a container = (%t, %v), want (false, nil)", started, err)
	}
}
