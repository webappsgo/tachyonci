package main

import (
	"strconv"
	"time"
)

// Build metadata is injected at link time; BuildDate is derived from BuildEpoch.
var (
	Version          = "devel"
	CommitID         = "N/A"
	BuildDate        = "N/A"
	BuildEpoch       = "0"
	OfficialSite     = ""
	DocumentationURL = "https://github.com/webappsgo/tachyonci/tree/main/docs"
)

func init() {
	BuildDate = buildDateFromEpoch(BuildEpoch)
}

func buildDateFromEpoch(epoch string) string {
	seconds, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil || seconds <= 0 {
		return "N/A"
	}
	return time.Unix(seconds, 0).UTC().Format(time.RFC3339)
}
