package scheduler

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata"
)

// nextOccurrence returns the first time strictly after the supplied instant.
func nextOccurrence(expression string, after time.Time, location *time.Location) (time.Time, error) {
	expression = strings.TrimSpace(expression)
	if expression == "" {
		return time.Time{}, fmt.Errorf("schedule is empty")
	}
	if strings.HasPrefix(expression, "@every ") {
		duration, err := time.ParseDuration(strings.TrimSpace(strings.TrimPrefix(expression, "@every ")))
		if err != nil || duration < time.Second {
			return time.Time{}, fmt.Errorf("@every duration must be at least one second")
		}
		unix := after.UnixNano()
		step := duration.Nanoseconds()
		next := ((unix / step) + 1) * step
		return time.Unix(0, next).In(location), nil
	}
	switch expression {
	case "@hourly":
		expression = "0 * * * *"
	case "@daily", "@midnight":
		expression = "0 0 * * *"
	case "@weekly":
		expression = "0 0 * * 0"
	case "@monthly":
		expression = "0 0 1 * *"
	}
	fields := strings.Fields(expression)
	if len(fields) != 5 {
		return time.Time{}, fmt.Errorf("expected five cron fields")
	}
	minute, err := parseCronField(fields[0], 0, 59, nil)
	if err != nil {
		return time.Time{}, fmt.Errorf("minute: %w", err)
	}
	hour, err := parseCronField(fields[1], 0, 23, nil)
	if err != nil {
		return time.Time{}, fmt.Errorf("hour: %w", err)
	}
	dom, err := parseCronField(fields[2], 1, 31, nil)
	if err != nil {
		return time.Time{}, fmt.Errorf("day of month: %w", err)
	}
	monthNames := map[string]int{"jan": 1, "feb": 2, "mar": 3, "apr": 4, "may": 5, "jun": 6, "jul": 7, "aug": 8, "sep": 9, "oct": 10, "nov": 11, "dec": 12}
	month, err := parseCronField(fields[3], 1, 12, monthNames)
	if err != nil {
		return time.Time{}, fmt.Errorf("month: %w", err)
	}
	weekNames := map[string]int{"sun": 0, "mon": 1, "tue": 2, "wed": 3, "thu": 4, "fri": 5, "sat": 6}
	week, err := parseCronField(fields[4], 0, 7, weekNames)
	if err != nil {
		return time.Time{}, fmt.Errorf("day of week: %w", err)
	}
	if week.values[7] {
		week.values[0] = true
	}
	start := after.In(location).Truncate(time.Minute).Add(time.Minute)
	limit := start.AddDate(8, 0, 0)
	for candidate := start; candidate.Before(limit); candidate = candidate.Add(time.Minute) {
		if !minute.values[candidate.Minute()] || !hour.values[candidate.Hour()] || !month.values[int(candidate.Month())] {
			continue
		}
		domMatch := dom.values[candidate.Day()]
		weekMatch := week.values[int(candidate.Weekday())]
		dayMatch := domMatch && weekMatch
		if !dom.wildcard && week.wildcard {
			dayMatch = domMatch
		} else if dom.wildcard && !week.wildcard {
			dayMatch = weekMatch
		} else if !dom.wildcard && !week.wildcard {
			dayMatch = domMatch || weekMatch
		}
		if dayMatch {
			return candidate, nil
		}
	}
	return time.Time{}, fmt.Errorf("schedule has no occurrence within eight years")
}

type cronField struct {
	values   map[int]bool
	wildcard bool
}

func parseCronField(expression string, minimum, maximum int, names map[string]int) (cronField, error) {
	field := cronField{values: make(map[int]bool), wildcard: expression == "*"}
	for _, part := range strings.Split(strings.ToLower(expression), ",") {
		if part == "" {
			return cronField{}, fmt.Errorf("empty list item")
		}
		base := part
		step := 1
		if pieces := strings.Split(part, "/"); len(pieces) > 1 {
			if len(pieces) != 2 {
				return cronField{}, fmt.Errorf("invalid step %q", part)
			}
			parsed, err := strconv.Atoi(pieces[1])
			if err != nil || parsed <= 0 {
				return cronField{}, fmt.Errorf("invalid step %q", part)
			}
			step = parsed
			base = pieces[0]
		}
		low, high := minimum, maximum
		switch {
		case base == "*":
		case strings.Contains(base, "-"):
			rangeValues := strings.Split(base, "-")
			if len(rangeValues) != 2 {
				return cronField{}, fmt.Errorf("invalid range %q", part)
			}
			var err error
			low, err = parseCronNumber(rangeValues[0], names)
			if err != nil {
				return cronField{}, err
			}
			high, err = parseCronNumber(rangeValues[1], names)
			if err != nil {
				return cronField{}, err
			}
		default:
			value, err := parseCronNumber(base, names)
			if err != nil {
				return cronField{}, err
			}
			low = value
			if strings.Contains(part, "/") {
				high = maximum
			} else {
				high = value
			}
		}
		if low < minimum || high > maximum || high < low {
			return cronField{}, fmt.Errorf("value out of range in %q", part)
		}
		for value := low; value <= high; value += step {
			field.values[value] = true
		}
	}
	if len(field.values) == 0 {
		return cronField{}, fmt.Errorf("field selects no values")
	}
	return field, nil
}

func parseCronNumber(value string, names map[string]int) (int, error) {
	if number, ok := names[value]; ok {
		return number, nil
	}
	number, err := strconv.Atoi(value)
	if err != nil {
		return 0, fmt.Errorf("invalid value %q", value)
	}
	return number, nil
}
