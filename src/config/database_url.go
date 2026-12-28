package config

import (
	"log"
	"net/url"
)

func normalizeLibSQLDatabaseURL(database *fileDatabase) bool {
	if database == nil || (database.Driver != "libsql" && database.Driver != "turso" && databaseDriverFromURL(database.URL) != "libsql") {
		return false
	}
	parsed, err := url.Parse(database.URL)
	if err != nil {
		return false
	}
	query := parsed.Query()
	changed := false
	var queryToken, queryKey string
	for _, key := range []string{"authToken", "auth_token", "jwt"} {
		if values, found := query[key]; found {
			if queryToken == "" && len(values) > 0 {
				queryToken = values[0]
				queryKey = key
			}
			query.Del(key)
			changed = true
		}
	}
	if queryToken != "" {
		if database.Token == "" {
			database.Token = queryToken
			changed = true
		} else if database.Token != queryToken {
			log.Printf("WARN: server.database.url contained %s but server.database.token is already set; the URL value was discarded", queryKey)
		}
	}
	if changed {
		parsed.RawQuery = query.Encode()
		parsed.ForceQuery = false
		database.URL = parsed.String()
	}
	return changed
}
