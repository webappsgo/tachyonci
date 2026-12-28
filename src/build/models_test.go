package build

import (
	"testing"
	"time"
)

func TestBuildStatusAndDuration(t *testing.T) {
	for _, status := range []BuildStatus{StatusQueued, StatusRunning} {
		build := &Build{Status: status}
		if !build.IsRunning() || build.IsCompleted() {
			t.Errorf("status %q running/completed = %v/%v", status, build.IsRunning(), build.IsCompleted())
		}
	}
	for _, status := range []BuildStatus{StatusSuccess, StatusFailed, StatusCanceled} {
		build := &Build{Status: status}
		if build.IsRunning() || !build.IsCompleted() {
			t.Errorf("status %q running/completed = %v/%v", status, build.IsRunning(), build.IsCompleted())
		}
	}
	start := time.Unix(100, 0)
	finish := start.Add(9*time.Second + 500*time.Millisecond)
	build := &Build{StartedAt: &start, FinishedAt: &finish}
	build.CalculateDuration()
	if build.Duration != 9 {
		t.Fatalf("duration = %d, want 9 whole seconds", build.Duration)
	}
	unstarted := &Build{Duration: 3}
	unstarted.CalculateDuration()
	if unstarted.Duration != 3 {
		t.Fatalf("duration without both timestamps changed to %d", unstarted.Duration)
	}
}

func TestTriggerBuildRequestDefaultsToManual(t *testing.T) {
	request := &TriggerBuildRequest{}
	if err := request.Validate(); err != nil {
		t.Fatalf("Validate() error = %v", err)
	}
	if request.Trigger != TriggerManual {
		t.Fatalf("default trigger = %q, want %q", request.Trigger, TriggerManual)
	}
	request.Trigger = TriggerAPI
	if err := request.Validate(); err != nil || request.Trigger != TriggerAPI {
		t.Fatalf("Validate() changed explicit trigger: trigger=%q error=%v", request.Trigger, err)
	}
}
