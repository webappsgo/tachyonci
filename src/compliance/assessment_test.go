package compliance

import "testing"

func TestStandardStateAndAssessmentScoring(t *testing.T) {
	service := NewService(nil)
	states := service.StandardStates()
	if len(states) != len(standardCatalog) {
		t.Fatalf("got %d states, want %d", len(states), len(standardCatalog))
	}
	for _, state := range states {
		if state.Enabled {
			t.Fatalf("%s enabled by default", state.Standard)
		}
	}
	changed, err := service.SetStandardEnabled(StandardGDPR, true)
	if err != nil || !changed {
		t.Fatalf("enable GDPR: changed=%t err=%v", changed, err)
	}
	changed, err = service.SetStandardEnabled(StandardGDPR, true)
	if err != nil || changed {
		t.Fatalf("idempotent enable: changed=%t err=%v", changed, err)
	}
	if _, err := service.SetStandardEnabled("unknown", true); err == nil {
		t.Fatal("unknown standard accepted")
	}

	assessments := service.Assessments()
	var gdpr *StandardAssessment
	for i := range assessments {
		if assessments[i].Standard == StandardGDPR {
			gdpr = &assessments[i]
		}
	}
	if gdpr == nil || !gdpr.Enabled || gdpr.Score != nil {
		t.Fatalf("GDPR assessment = %+v", gdpr)
	}
	statuses := map[string]bool{"not_assessed": false, "operator": false}
	for _, control := range gdpr.Controls {
		if _, ok := statuses[control.Status]; ok {
			statuses[control.Status] = true
		}
	}
	for status, found := range statuses {
		if !found {
			t.Errorf("GDPR inventory missing %s state", status)
		}
	}
	for _, assessment := range assessments {
		if assessment.Standard != StandardGDPR && (assessment.Enabled || assessment.Score != nil || len(assessment.Controls) != 0) {
			t.Errorf("disabled standard returned scored data: %+v", assessment)
		}
	}
}
