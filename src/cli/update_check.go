package cli

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"
)

func checkForUpdate(ctx context.Context, currentVersion, buildEpoch, branch, firstURL string, deferDays int, scheduled bool) (*Release, error) {
	canonical, err := normalizeUpdateBranch(branch)
	if err != nil {
		return nil, err
	}
	client := &http.Client{Timeout: 20 * time.Second, CheckRedirect: func(request *http.Request, previous []*http.Request) error {
		if request.URL.Scheme != "https" || request.URL.Hostname() != "api.github.com" {
			return errors.New("GitHub API redirected to an unexpected host")
		}
		if len(previous) >= 5 {
			return errors.New("too many GitHub API redirects")
		}
		return nil
	}}
	var releases []Release
	for page := 1; page <= 10; page++ {
		pageURL, err := withPage(firstURL, page)
		if err != nil {
			return nil, err
		}
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, pageURL, nil)
		if err != nil {
			return nil, fmt.Errorf("create GitHub release request: %w", err)
		}
		req.Header.Set("Accept", "application/vnd.github+json")
		req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
		req.Header.Set("User-Agent", "tachyonci-update")
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("check GitHub releases: %w", err)
		}
		if resp.StatusCode == http.StatusNotFound {
			_ = resp.Body.Close()
			if page == 1 {
				return nil, nil
			}
			break
		}
		if resp.StatusCode != http.StatusOK {
			status := resp.Status
			_ = resp.Body.Close()
			return nil, fmt.Errorf("GitHub release API returned %s", status)
		}
		var batch []Release
		decodeErr := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&batch)
		_ = resp.Body.Close()
		if decodeErr != nil {
			return nil, fmt.Errorf("decode GitHub releases: %w", decodeErr)
		}
		if len(batch) == 0 {
			break
		}
		releases = append(releases, batch...)
		if len(batch) < 100 {
			break
		}
	}

	var currentPublished time.Time
	var newest *Release
	for i := range releases {
		release := &releases[i]
		if sameVersion(release.TagName, currentVersion) {
			currentPublished = release.PublishedAt
		}
		if !releaseMatchesChannel(*release, canonical) {
			continue
		}
		if scheduled && canonical != "devel" && deferDays > 0 && time.Since(release.PublishedAt) < time.Duration(deferDays)*24*time.Hour {
			continue
		}
		if newest == nil || releaseNewer(*release, *newest) {
			newest = release
		}
	}
	if newest == nil {
		return nil, nil
	}
	if canonical == "devel" && newest.TagName == "devel" {
		builtAt, parseErr := parseBuildEpoch(buildEpoch)
		if parseErr != nil {
			return nil, fmt.Errorf("invalid embedded build epoch: %w", parseErr)
		}
		if !newest.PublishedAt.After(builtAt) {
			return nil, nil
		}
		return newest, nil
	}
	if sameVersion(newest.TagName, currentVersion) {
		return nil, nil
	}
	if comparison, comparable := compareReleaseTags(newest.TagName, currentVersion); comparable && comparison <= 0 {
		return nil, nil
	}
	if !currentPublished.IsZero() && !newest.PublishedAt.After(currentPublished) {
		return nil, nil
	}
	return newest, nil
}

func withPage(raw string, page int) (string, error) {
	parsed, err := url.Parse(raw)
	if err != nil {
		return "", err
	}
	query := parsed.Query()
	query.Set("page", fmt.Sprint(page))
	query.Set("per_page", "100")
	parsed.RawQuery = query.Encode()
	return parsed.String(), nil
}

func parseBuildEpoch(raw string) (time.Time, error) {
	if strings.TrimSpace(raw) == "" || strings.TrimSpace(raw) == "0" {
		return time.Time{}, nil
	}
	epoch, err := strconv.ParseInt(strings.TrimSpace(raw), 10, 64)
	if err != nil {
		return time.Time{}, err
	}
	return time.Unix(epoch, 0).UTC(), nil
}

func sameVersion(tag, current string) bool {
	normalize := func(value string) string {
		return strings.TrimPrefix(strings.TrimSpace(value), "v")
	}
	return normalize(tag) == normalize(current)
}

func releaseMatchesChannel(release Release, branch string) bool {
	tag := strings.ToLower(strings.TrimSpace(release.TagName))
	isDevel := tag == "devel"
	isBeta := strings.HasSuffix(tag, "-beta")
	isStable := !release.Prerelease && !isDevel && !isBeta && isStableTag(tag)
	switch branch {
	case "beta":
		return isStable || isBeta
	case "devel":
		return isStable || isBeta || isDevel
	default:
		return isStable
	}
}

func isStableTag(tag string) bool {
	tag = strings.TrimPrefix(tag, "v")
	parts := strings.Split(tag, ".")
	if len(parts) != 3 {
		return false
	}
	for _, part := range parts {
		if part == "" {
			return false
		}
		for _, char := range part {
			if char < '0' || char > '9' {
				return false
			}
		}
	}
	return true
}

func releaseNewer(candidate, current Release) bool {
	if comparison, comparable := compareReleaseTags(candidate.TagName, current.TagName); comparable && comparison != 0 {
		return comparison > 0
	}
	return candidate.PublishedAt.After(current.PublishedAt)
}

func compareReleaseTags(left, right string) (int, bool) {
	parse := func(tag string) ([3]int64, bool, bool) {
		var parts [3]int64
		tag = strings.TrimPrefix(strings.TrimSpace(tag), "v")
		prerelease := strings.HasSuffix(strings.ToLower(tag), "-beta")
		tag = strings.TrimSuffix(strings.ToLower(tag), "-beta")
		fields := strings.Split(tag, ".")
		if len(fields) != 3 {
			return parts, false, false
		}
		for index, field := range fields {
			value, err := strconv.ParseInt(field, 10, 64)
			if err != nil || value < 0 {
				return parts, false, false
			}
			parts[index] = value
		}
		return parts, true, prerelease
	}
	a, aOK, aPre := parse(left)
	b, bOK, bPre := parse(right)
	if !aOK || !bOK {
		return 0, false
	}
	for index := range a {
		if a[index] > b[index] {
			return 1, true
		}
		if a[index] < b[index] {
			return -1, true
		}
	}
	if aPre != bPre {
		if aPre {
			return -1, true
		}
		return 1, true
	}
	return 0, true
}
