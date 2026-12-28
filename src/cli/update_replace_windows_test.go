//go:build windows

package cli

import "testing"

func TestWindowsUpdateAttemptMarkerRejectsUnsafeVersions(t *testing.T) {
	for _, version := range []string{"", "..", `..\escape`, `nested/version`} {
		if _, err := updateAttemptMarker(version, ".attempt"); err == nil {
			t.Errorf("updateAttemptMarker(%q) accepted an unsafe version", version)
		}
	}
	if _, err := updateAttemptMarker("v1.2.3", ".attempt"); err != nil {
		t.Fatalf("updateAttemptMarker rejected valid version: %v", err)
	}
}
