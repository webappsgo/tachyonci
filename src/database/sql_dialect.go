package database

import (
	"fmt"
	"strconv"
	"strings"
)

type sqlToken struct {
	start int
	end   int
	text  string
	word  bool
}

func databaseForSQLQuery(query string) (string, bool) {
	tokens := scanSQLTokens(query)
	createIndex := sqlCreatesIndex(tokens)
	owner := ""
	expectTable := false
	fromList := false
	for index, token := range tokens {
		if !token.word {
			if token.text == "," && fromList {
				expectTable = true
			}
			if token.text == ";" {
				expectTable = false
				fromList = false
			}
			continue
		}
		keyword := strings.ToUpper(token.text)
		if expectTable {
			if keyword == "IF" || keyword == "NOT" || keyword == "EXISTS" {
				continue
			}
			if index+2 < len(tokens) && strings.EqualFold(token.text, "users") && tokens[index+1].text == "." && strings.EqualFold(tokens[index+2].text, "sqlite_master") {
				return "", false
			}
			table := token.text
			if strings.HasPrefix(table, "usr_") {
				table = strings.TrimPrefix(table, "usr_")
			} else if strings.HasPrefix(table, "srv_") {
				table = strings.TrimPrefix(table, "srv_")
			}
			if registration, ok := ownershipRegistrations[table]; ok && !registration.Legacy {
				if owner != "" && owner != registration.Database {
					return "", false
				}
				owner = registration.Database
			} else if _, ok := canonicalUserTables[table]; ok {
				if owner != "" && owner != UsersDatabase {
					return "", false
				}
				owner = UsersDatabase
			} else if _, ok := serverTables[table]; ok {
				if owner != "" && owner != ServerDatabase {
					return "", false
				}
				owner = ServerDatabase
			}
			expectTable = false
		}
		switch keyword {
		case "FROM":
			expectTable = true
			fromList = true
		case "JOIN", "INTO", "MERGE", "UPDATE", "TABLE", "REFERENCES", "TRUNCATE":
			expectTable = true
		case "ON":
			fromList = false
			if createIndex {
				expectTable = true
			}
		case "WHERE", "SET", "VALUES", "RETURNING", "GROUP", "ORDER", "HAVING", "LIMIT", "OFFSET", "UNION", "EXCEPT", "INTERSECT", "WHEN", "USING":
			fromList = false
		}
	}
	return owner, owner != ""
}

// ResolveSQLTableNames rewrites registered logical table references for the
// selected database mode while preserving literals, comments, and formatting.
func ResolveSQLTableNames(databaseType, query string) (string, error) {
	tokens := scanSQLTokens(query)
	createIndex := sqlCreatesIndex(tokens)
	replacements := make(map[int]string)
	expectTable := false
	fromList := false
	for index, token := range tokens {
		if !token.word {
			if token.text == "," && fromList {
				expectTable = true
			}
			if token.text == ";" {
				expectTable = false
				fromList = false
			}
			continue
		}
		keyword := strings.ToUpper(token.text)
		if expectTable {
			if keyword == "IF" || keyword == "NOT" || keyword == "EXISTS" {
				continue
			}
			if strings.EqualFold(token.text, "dbo") && index+1 < len(tokens) && tokens[index+1].text == "." {
				continue
			}
			if isCanonicalPhysicalTable(token.text) {
				expectTable = false
				continue
			}
			if _, exists := ownershipRegistrations[token.text]; exists || isCanonicalTable(token.text) {
				resolved, err := ResolveTableName(databaseType, token.text)
				if err != nil {
					return "", fmt.Errorf("resolve SQL table %q: %w", token.text, err)
				}
				if index >= 2 && tokens[index-1].text == "." && strings.EqualFold(tokens[index-2].text, "dbo") {
					resolved = strings.TrimPrefix(resolved, "dbo.")
				}
				replacements[token.start] = resolved
			}
			expectTable = false
		}
		switch keyword {
		case "FROM":
			expectTable = true
			fromList = true
		case "JOIN", "INTO", "MERGE", "UPDATE", "TABLE", "REFERENCES", "TRUNCATE":
			expectTable = true
		case "ON":
			fromList = false
			if createIndex {
				expectTable = true
			}
		case "WHERE", "SET", "VALUES", "RETURNING", "GROUP", "ORDER", "HAVING", "LIMIT", "OFFSET", "UNION", "EXCEPT", "INTERSECT", "WHEN", "USING":
			fromList = false
		}
	}
	if len(replacements) == 0 {
		return query, nil
	}
	var result strings.Builder
	result.Grow(len(query) + len(replacements)*8)
	position := 0
	for _, token := range tokens {
		replacement, ok := replacements[token.start]
		if !ok {
			continue
		}
		result.WriteString(query[position:token.start])
		result.WriteString(replacement)
		position = token.end
	}
	result.WriteString(query[position:])
	return result.String(), nil
}

func sqlCreatesIndex(tokens []sqlToken) bool {
	if len(tokens) < 2 || !strings.EqualFold(tokens[0].text, "CREATE") {
		return false
	}
	index := 1
	if strings.EqualFold(tokens[index].text, "UNIQUE") {
		index++
	}
	return index < len(tokens) && strings.EqualFold(tokens[index].text, "INDEX")
}

func isCanonicalTable(name string) bool {
	_, server := serverTables[name]
	_, user := canonicalUserTables[name]
	return server || user
}

func isCanonicalPhysicalTable(name string) bool {
	for _, prefix := range []string{"srv_", "usr_"} {
		if !strings.HasPrefix(name, prefix) {
			continue
		}
		logical := strings.TrimPrefix(name, prefix)
		if _, exists := ownershipRegistrations[logical]; exists || isCanonicalTable(logical) {
			return true
		}
	}
	return false
}

func scanSQLTokens(query string) []sqlToken {
	tokens := make([]sqlToken, 0, len(query)/5)
	for index := 0; index < len(query); {
		if end, ok := copyDollarQuotedSQL(query, index, &strings.Builder{}); ok {
			tokens = append(tokens, sqlToken{start: index, end: end, text: query[index:end]})
			index = end
			continue
		}
		if end, ok := copyQuotedSQL(query, index, &strings.Builder{}); ok {
			tokens = append(tokens, sqlToken{start: index, end: end, text: query[index:end]})
			index = end
			continue
		}
		if end, ok := copySQLComment(query, index, &strings.Builder{}); ok {
			index = end
			continue
		}
		char := query[index]
		if isSQLIdentifierStart(char) {
			start := index
			index++
			for index < len(query) && isSQLIdentifierPart(query[index]) {
				index++
			}
			tokens = append(tokens, sqlToken{start: start, end: index, text: query[start:index], word: true})
			continue
		}
		if char == ',' || char == ';' || char == '.' || char == '(' || char == ')' {
			tokens = append(tokens, sqlToken{start: index, end: index + 1, text: query[index : index+1]})
		}
		index++
	}
	return tokens
}

func isSQLIdentifierStart(char byte) bool {
	return char == '_' || char >= 'a' && char <= 'z' || char >= 'A' && char <= 'Z'
}

func isSQLIdentifierPart(char byte) bool {
	return isSQLIdentifierStart(char) || char >= '0' && char <= '9' || char == '$'
}

// BindSQLPlaceholders converts question-mark placeholders to a driver's parameter syntax.
func BindSQLPlaceholders(databaseType, query string) string {
	if resolved, err := ResolveSQLTableNames(databaseType, query); err == nil {
		query = resolved
	}
	var prefix string
	switch strings.ToLower(strings.TrimSpace(databaseType)) {
	case "postgres", "postgresql":
		prefix = "$"
	case "mssql", "sqlserver":
		prefix = "@p"
	default:
		return query
	}
	var result strings.Builder
	result.Grow(len(query) + 8)
	parameter := 0
	for i := 0; i < len(query); {
		if end, ok := copyDollarQuotedSQL(query, i, &result); ok {
			i = end
			continue
		}
		if end, ok := copyQuotedSQL(query, i, &result); ok {
			i = end
			continue
		}
		if end, ok := copySQLComment(query, i, &result); ok {
			i = end
			continue
		}
		if query[i] == '?' {
			parameter++
			result.WriteString(prefix)
			result.WriteString(strconv.Itoa(parameter))
			i++
			continue
		}
		result.WriteByte(query[i])
		i++
	}
	return result.String()
}

func copyDollarQuotedSQL(query string, start int, output *strings.Builder) (int, bool) {
	if query[start] != '$' {
		return start, false
	}
	tagEnd := strings.IndexByte(query[start+1:], '$')
	if tagEnd < 0 {
		return start, false
	}
	tagEnd += start + 1
	for _, char := range query[start+1 : tagEnd] {
		if char != '_' && (char < 'a' || char > 'z') && (char < 'A' || char > 'Z') && (char < '0' || char > '9') {
			return start, false
		}
	}
	delimiter := query[start : tagEnd+1]
	closeOffset := strings.Index(query[tagEnd+1:], delimiter)
	if closeOffset < 0 {
		output.WriteString(query[start:])
		return len(query), true
	}
	end := tagEnd + 1 + closeOffset + len(delimiter)
	output.WriteString(query[start:end])
	return end, true
}

func copyQuotedSQL(query string, start int, output *strings.Builder) (int, bool) {
	quote := query[start]
	if quote != '\'' && quote != '"' && quote != '`' && quote != '[' {
		return start, false
	}
	closing := quote
	if quote == '[' {
		closing = ']'
	}
	output.WriteByte(query[start])
	for i := start + 1; i < len(query); i++ {
		output.WriteByte(query[i])
		if query[i] == closing {
			if i+1 < len(query) && query[i+1] == closing {
				i++
				output.WriteByte(query[i])
				continue
			}
			return i + 1, true
		}
	}
	return len(query), true
}

func copySQLComment(query string, start int, output *strings.Builder) (int, bool) {
	if strings.HasPrefix(query[start:], "--") {
		newline := strings.IndexByte(query[start:], '\n')
		if newline < 0 {
			output.WriteString(query[start:])
			return len(query), true
		}
		end := start + newline + 1
		output.WriteString(query[start:end])
		return end, true
	}
	if !strings.HasPrefix(query[start:], "/*") {
		return start, false
	}
	depth := 1
	for i := start + 2; i < len(query); i++ {
		if strings.HasPrefix(query[i:], "/*") {
			depth++
			i++
			continue
		}
		if strings.HasPrefix(query[i:], "*/") {
			depth--
			i++
			if depth == 0 {
				end := i + 1
				output.WriteString(query[start:end])
				return end, true
			}
		}
	}
	output.WriteString(query[start:])
	return len(query), true
}
