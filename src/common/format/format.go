package format

import (
	"math"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/common/i18n"
	"golang.org/x/text/language"
	"golang.org/x/text/message"
)

var sizeUnits = []string{"byte", "kilobyte", "megabyte", "gigabyte", "terabyte"}

// Count renders an integer using the locale's grouping and digit rules.
func Count(value int64, lang string) string {
	return printer(lang).Sprintf("%d", value)
}

// Number renders a decimal with locale-aware separators and digits.
func Number(value float64, lang string) string {
	return printer(lang).Sprintf("%.2f", value)
}

// Percent renders a percentage with one fractional digit and locale-aware separators.
func Percent(value float64, lang string) string {
	return printer(lang).Sprintf("%.1f%%", value)
}

// Size renders bytes with 1024-based units and at most one fractional digit.
func Size(value uint64, lang string) string {
	amount := float64(value)
	unit := 0
	for amount >= 1024 && unit < len(sizeUnits)-1 {
		amount /= 1024
		unit++
	}
	number := printer(lang).Sprintf("%.1f", amount)
	if math.Trunc(amount) == amount {
		number = printer(lang).Sprintf("%.0f", amount)
	}
	unitKey := sizeUnits[unit]
	if amount != 1 {
		unitKey += "s"
	}
	return number + " " + i18n.T(lang, "format.size."+unitKey)
}

// Duration renders a duration with its largest unit and one smaller remainder.
func Duration(value time.Duration, lang string) string {
	seconds := int64(value / time.Second)
	if seconds < 0 {
		seconds = -seconds
	}
	units := []struct {
		name  string
		value int64
	}{
		{name: "days", value: 24 * 60 * 60},
		{name: "hours", value: 60 * 60},
		{name: "minutes", value: 60},
		{name: "seconds", value: 1},
	}
	parts := make([]string, 0, 2)
	for index, unit := range units {
		count := seconds / unit.value
		seconds %= unit.value
		if count == 0 && len(parts) == 0 && index != len(units)-1 {
			continue
		}
		if count > 0 || len(parts) == 0 {
			parts = append(parts, i18n.TranslatePlural(lang, "plurals.duration."+unit.name, int(count)))
		}
		if len(parts) == 2 {
			break
		}
	}
	return strings.Join(parts, " ")
}

func printer(lang string) *message.Printer {
	tag, err := language.Parse(i18n.Normalize(lang))
	if err != nil {
		tag = language.English
	}
	return message.NewPrinter(tag)
}
