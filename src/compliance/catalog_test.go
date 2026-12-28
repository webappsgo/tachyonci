package compliance

import "testing"

func TestCatalogCoversStandardsAndStableIDs(t *testing.T) {
	want := []Standard{StandardGDPR, StandardCCPA, StandardHIPAA, StandardSOC2, StandardPCIDSS, StandardISO27001, StandardFedRAMP, StandardLGPD, StandardPIPEDA, StandardAPPI, StandardPDPA}
	standards := Standards()
	if len(standards) != len(want) {
		t.Fatalf("Standards() returned %d standards, want %d", len(standards), len(want))
	}
	for i, standard := range standards {
		if standard.ID != want[i] {
			t.Errorf("standard %d ID = %q, want %q", i, standard.ID, want[i])
		}
	}
	controls := Controls()
	seen := make(map[string]bool, len(controls))
	counts := make(map[Standard]int)
	for _, control := range controls {
		wantID := ControlID(control.Standard, control.Requirement)
		if control.ID != wantID {
			t.Errorf("control ID = %q, want %q", control.ID, wantID)
		}
		if seen[control.ID] {
			t.Errorf("duplicate control ID %q", control.ID)
		}
		seen[control.ID] = true
		counts[control.Standard]++
		if control.Kind != ControlServer && control.Kind != ControlOperator && control.Kind != ControlNotApplicable {
			t.Errorf("%s has invalid kind %q", control.ID, control.Kind)
		}
		if control.Detail == "" {
			t.Errorf("%s has empty source detail", control.ID)
		}
	}
	for _, standard := range want {
		if counts[standard] == 0 {
			t.Errorf("no controls for %q", standard)
		}
	}
	if got := ControlID(StandardGDPR, "Cookie consent"); got != "gdpr/cookie_consent" {
		t.Errorf("ControlID() = %q", got)
	}
}

func TestCatalogReturnsDefensiveCopies(t *testing.T) {
	first := Controls()
	if len(first) == 0 {
		t.Fatal("Controls() returned no controls")
	}
	first[0].ID = "changed"
	first[0].Applicability = append(first[0].Applicability, MatrixApplicability{Standard: "changed", Value: "changed"})
	second := Controls()
	if second[0].ID == "changed" {
		t.Fatal("Controls() exposed mutable catalog state")
	}
	if len(second[0].Applicability) != len(first[0].Applicability)-1 {
		t.Fatal("Controls() exposed nested applicability state")
	}

	filtered := ControlsForStandard(StandardGDPR)
	if len(filtered) == 0 {
		t.Fatal("ControlsForStandard() returned no GDPR controls")
	}
	index := -1
	for i := range filtered {
		if len(filtered[i].Applicability) > 0 {
			index = i
			break
		}
	}
	if index < 0 {
		t.Fatal("ControlsForStandard() returned no matrix-linked control")
	}
	filtered[index].Applicability[0].Value = "changed"
	filteredAgain := ControlsForStandard(StandardGDPR)
	if filteredAgain[index].Applicability[0].Value == "changed" {
		t.Fatal("ControlsForStandard() exposed nested catalog state")
	}

	matrix := RequirementsMatrix()
	matrix[0].Applicability[0].Value = "changed"
	if RequirementsMatrix()[0].Applicability[0].Value == "changed" {
		t.Fatal("RequirementsMatrix() exposed catalog state")
	}

	standardCopy := Standards()
	standardCopy[0].Description = "changed"
	if Standards()[0].Description == "changed" {
		t.Fatal("Standards() exposed catalog state")
	}
}

func TestControlKindsFollowInventory(t *testing.T) {
	cases := []struct {
		standard    Standard
		requirement string
		kind        ControlKind
	}{
		{StandardGDPR, "Data residency", ControlOperator},
		{StandardHIPAA, "PHI encryption", ControlServer},
		{StandardSOC2, "Change management", ControlOperator},
		{StandardISO27001, "Physical security", ControlNotApplicable},
		{StandardPDPA, "Breach notification", ControlOperator},
	}
	for _, tc := range cases {
		controls := ControlsForStandard(tc.standard)
		found := false
		for _, control := range controls {
			if control.Requirement == tc.requirement {
				found = true
				if control.Kind != tc.kind {
					t.Errorf("%s kind = %q, want %q", control.ID, control.Kind, tc.kind)
				}
			}
		}
		if !found {
			t.Errorf("missing %s/%s", tc.standard, tc.requirement)
		}
	}
}
