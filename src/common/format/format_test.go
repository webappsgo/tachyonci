package format

import (
	"testing"
	"time"
)

func TestDurationUsesLocalePluralMessages(t *testing.T) {
	for _, test := range []struct {
		name     string
		duration time.Duration
		lang     string
		want     string
	}{
		{name: "seconds", duration: 20 * time.Second, lang: "en", want: "20 seconds"},
		{name: "minutes and seconds", duration: 90 * time.Second, lang: "en", want: "1 minute 30 seconds"},
		{name: "hours", duration: 2 * time.Hour, lang: "fr", want: "2 heures"},
		{name: "days", duration: 48 * time.Hour, lang: "de", want: "2 Tage"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := Duration(test.duration, test.lang); got != test.want {
				t.Fatalf("Duration(%s, %q) = %q, want %q", test.duration, test.lang, got, test.want)
			}
		})
	}
}

func TestSizeUsesLocalizedNumbersAndUnitNames(t *testing.T) {
	for _, test := range []struct {
		name  string
		value uint64
		lang  string
		want  string
	}{
		{name: "one byte", value: 1, lang: "en", want: "1 byte"},
		{name: "fractional kilobytes", value: 1536, lang: "en", want: "1.5 kilobytes"},
		{name: "localized decimal", value: 1536, lang: "fr", want: "1,5 kilooctets"},
		{name: "arabic unit", value: 1024, lang: "ar", want: "١ كيلوبايت"},
	} {
		t.Run(test.name, func(t *testing.T) {
			if got := Size(test.value, test.lang); got != test.want {
				t.Fatalf("Size(%d, %q) = %q, want %q", test.value, test.lang, got, test.want)
			}
		})
	}
}

func TestCountPercentAndNumberUseLocaleRules(t *testing.T) {
	if got := Count(12847, "en"); got != "12,847" {
		t.Fatalf("Count() = %q, want 12,847", got)
	}
	if got := Number(2.45, "fr"); got != "2,45" {
		t.Fatalf("Number() = %q, want 2,45", got)
	}
	if got := Percent(42, "fr"); got != "42,0%" {
		t.Fatalf("Percent() = %q, want 42,0%%", got)
	}
}
