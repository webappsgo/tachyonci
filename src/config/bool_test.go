package config

import "testing"

func TestParseBool(t *testing.T) {
	tests := []struct {
		name         string
		input        string
		defaultValue bool
		want         bool
		wantErr      bool
	}{
		{name: "empty default true", input: "  ", defaultValue: true, want: true},
		{name: "empty default false", input: "", want: false},
		{name: "trimmed mixed case true", input: " YeS ", want: true},
		{name: "false spelling", input: "DISABLED", want: false},
		{name: "invalid", input: "sometimes", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := ParseBool(tt.input, tt.defaultValue)
			if (err != nil) != tt.wantErr {
				t.Fatalf("ParseBool() error = %v, wantErr %v", err, tt.wantErr)
			}
			if got != tt.want {
				t.Fatalf("ParseBool() = %v, want %v", got, tt.want)
			}
		})
	}
}

func TestMustParseBoolPanicsOnInvalidInput(t *testing.T) {
	defer func() {
		if recover() == nil {
			t.Fatal("MustParseBool() did not panic for invalid input")
		}
	}()
	MustParseBool("maybe", false)
}

func TestNormalizeColorAcceptsBooleanSpellings(t *testing.T) {
	for _, test := range []struct{ input, want string }{
		{"auto", "auto"}, {"", "auto"}, {"on", "on"}, {"yes", "on"},
		{"1", "on"}, {"enabled", "on"}, {"off", "off"}, {"no", "off"}, {"0", "off"},
	} {
		got, err := NormalizeColor(test.input)
		if err != nil || got != test.want {
			t.Errorf("NormalizeColor(%q) = %q, %v; want %q", test.input, got, err, test.want)
		}
	}
	if _, err := NormalizeColor("sometimes"); err == nil {
		t.Fatal("NormalizeColor accepted an invalid value")
	}
	if got := NormalizeColorOrDefault("test.output.color", "sometimes"); got != "auto" {
		t.Fatalf("invalid configured color = %q, want auto", got)
	}
}

func TestTruthyAndFalsy(t *testing.T) {
	for _, input := range []string{" YES ", "on", "1"} {
		if !IsTruthy(input) {
			t.Errorf("IsTruthy(%q) = false, want true", input)
		}
	}
	for _, input := range []string{" NO ", "off", "0"} {
		if !IsFalsy(input) {
			t.Errorf("IsFalsy(%q) = false, want true", input)
		}
	}
	for _, input := range []string{"", "maybe", "true"} {
		if IsFalsy(input) {
			t.Errorf("IsFalsy(%q) = true, want false", input)
		}
	}
}
