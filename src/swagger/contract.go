package swagger

import (
	"bufio"
	"fmt"
	"os"
	"regexp"
	"sort"
	"strings"
)

var inventoryMethods = regexp.MustCompile(`(?i)^(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)(?:[ /,]+(?:GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS))*$`)
var inventoryPaths = regexp.MustCompile("`(/[^`]+)`")
var inventoryBasePaths = regexp.MustCompile("`(\\{base\\}(?:/[^`]*)?)`")
var inventoryInlineMethodPath = regexp.MustCompile("(?i)`(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)[ \\t]+(/[^`]+)`")
var inventoryLeadingMethodPath = regexp.MustCompile("(?i)^\\s*`?(GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS)[ \\t]+(/[^\\s`]+)")
var inventoryMethodToken = regexp.MustCompile(`(?i)GET|HEAD|POST|PUT|PATCH|DELETE|OPTIONS`)

// ContractRoute is one HTTP method/path pair from the template or product
// route inventory.
type ContractRoute struct {
	Method      string
	Path        string
	PairedAPI   string
	Summary     string
	Tag         string
	Auth        string
	RequestBody bool
}

// OpenAPIRoutes selects machine API endpoints from the larger AI.md route
// contract. Browser pages and well-known documents are checked by the page
// registry and conformance tests instead of appearing as OpenAPI operations.
func OpenAPIRoutes(routes []ContractRoute) []ContractRoute {
	api := make([]ContractRoute, 0, len(routes))
	for _, route := range routes {
		if isInternalMetricsRoute(route.Path) {
			continue
		}
		if route.Path == "/api/json" {
			continue
		}
		if strings.HasPrefix(route.Path, "/api/") || route.Path == "/mcp" || route.Path == "/server/auth/oidc/{provider}/backchannel-logout" {
			api = append(api, route)
		}
	}
	return api
}

func isInternalMetricsRoute(path string) bool {
	if path == "/api/metrics" || strings.HasPrefix(path, "/api/metrics/") {
		return true
	}
	parts := strings.Split(strings.Trim(path, "/"), "/")
	return len(parts) >= 4 && parts[0] == "api" && parts[2] == "server" && parts[3] == "metrics"
}

// ReadContractRoutes reads AI.md's template routes and IDEA.md's project API
// and page inventories, checking each declared HTML-to-API pair.
func ReadContractRoutes(aiPath, ideaPath string) ([]ContractRoute, error) {
	aiData, err := os.ReadFile(aiPath)
	if err != nil {
		return nil, fmt.Errorf("read AI.md: %w", err)
	}
	ideaData, err := os.ReadFile(ideaPath)
	if err != nil {
		return nil, fmt.Errorf("read IDEA.md: %w", err)
	}
	templateRoutes, err := templateRoutes(string(aiData))
	if err != nil {
		return nil, fmt.Errorf("parse AI.md route inventory: %w", err)
	}
	projectRoutes, err := projectRoutes(string(ideaData))
	if err != nil {
		return nil, err
	}
	projectPages, err := ReadPageContractRoutes(ideaPath)
	if err != nil {
		return nil, err
	}
	projectRoutes = filterDisabledProjectRoutes(projectRoutes, projectRoutes, string(ideaData))
	templateRoutes = filterDisabledProjectRoutes(templateRoutes, projectRoutes, string(ideaData))
	all := make(map[string]ContractRoute, len(templateRoutes)+len(projectRoutes))
	for _, route := range append(templateRoutes, projectRoutes...) {
		key := routeKey(route.Method, route.Path)
		if _, exists := all[key]; !exists {
			all[key] = route
		}
	}
	for _, group := range []struct {
		name   string
		routes []ContractRoute
	}{{name: "AI.md", routes: templateRoutes}, {name: "IDEA.md", routes: projectPages}} {
		for _, route := range group.routes {
			for _, pairedAPI := range strings.Split(route.PairedAPI, ";") {
				pairedAPI = strings.TrimSpace(pairedAPI)
				if pairedAPI == "" {
					continue
				}
				if !isAPIRouteKey(pairedAPI) {
					return nil, fmt.Errorf("%s PAGE action %s %s pairs with a non-API route %s", group.name, route.Method, route.Path, pairedAPI)
				}
				if _, exists := all[pairedAPI]; exists || pairedRouteMatches(all, pairedAPI) {
					continue
				}
				return nil, fmt.Errorf("%s PAGE action %s %s pairs with missing API route %s", group.name, route.Method, route.Path, pairedAPI)
			}
		}
	}
	routes := make([]ContractRoute, 0, len(all))
	for _, route := range all {
		routes = append(routes, route)
	}
	sort.Slice(routes, func(i, j int) bool {
		if routes[i].Path == routes[j].Path {
			return routes[i].Method < routes[j].Method
		}
		return routes[i].Path < routes[j].Path
	})
	return routes, nil
}

func isAPIRouteKey(key string) bool {
	_, path, found := strings.Cut(key, " ")
	return found && (strings.HasPrefix(path, "/api/") || path == "/mcp")
}

func pairedRouteMatches(routes map[string]ContractRoute, pairedAPI string) bool {
	method, path, _ := strings.Cut(pairedAPI, " ")
	for key := range routes {
		candidateMethod, candidatePath, _ := strings.Cut(key, " ")
		if method == candidateMethod && routePathPatternMatches(path, candidatePath) {
			return true
		}
	}
	return false
}

func routePathPatternMatches(pattern, path string) bool {
	patternParts := strings.Split(strings.Trim(pattern, "/"), "/")
	pathParts := strings.Split(strings.Trim(path, "/"), "/")
	if len(patternParts) != len(pathParts) {
		return false
	}
	for index, part := range patternParts {
		if strings.HasPrefix(part, "{") && strings.HasSuffix(part, "}") {
			continue
		}
		if part != pathParts[index] {
			return false
		}
	}
	return true
}

func filterDisabledProjectRoutes(template, project []ContractRoute, idea string) []ContractRoute {
	projectHasOrgs := false
	projectHasCustomDomains := false
	projectHasBilling := false
	ideaLower := strings.ToLower(idea)
	agentEnabled, agentDirection := agentProjectConfiguration(idea)
	agentTasksEnabled := agentCapabilityEnabled(idea, "tasks")
	agentStreamEnabled := agentCapabilityEnabled(idea, "stream")
	for _, route := range project {
		projectHasOrgs = projectHasOrgs || isOrgRoute(route.Path)
		projectHasCustomDomains = projectHasCustomDomains || isCustomDomainRoute(route.Path)
		projectHasBilling = projectHasBilling || strings.Contains(route.Path, "/billing")
	}
	filtered := make([]ContractRoute, 0, len(template))
	for _, route := range template {
		if isAgentContractRoute(route.Path) && !agentEnabled {
			continue
		}
		if isAgentReceiveRoute(route.Path) && agentDirection != "receive" && agentDirection != "both" {
			continue
		}
		if isAgentTaskRoute(route.Path) && !agentTasksEnabled {
			continue
		}
		if isAgentStreamRoute(route.Path) && !agentStreamEnabled {
			continue
		}
		if isOrgRoute(route.Path) && !projectHasOrgs {
			continue
		}
		if isCustomDomainRoute(route.Path) && !projectHasCustomDomains {
			continue
		}
		if strings.HasSuffix(route.Path, "/billing") && !projectHasBilling {
			continue
		}
		if strings.HasPrefix(route.Path, "/api/v1/users/{username}/repos") && !strings.Contains(ideaLower, "user_public_repositories") {
			continue
		}
		if (strings.HasPrefix(route.Path, "/api/v1/users/{username}/followers") || strings.HasPrefix(route.Path, "/api/v1/users/{username}/following")) && !strings.Contains(ideaLower, "user_social_graph") {
			continue
		}
		filtered = append(filtered, route)
	}
	return filtered
}

func agentProjectConfiguration(idea string) (bool, string) {
	section := ""
	enabled := false
	direction := ""
	for _, line := range strings.Split(idea, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "### ") {
			section = strings.TrimPrefix(trimmed, "### ")
			continue
		}
		if section == "Product scope & non-goals" && trimmed == "Component: agent" {
			enabled = true
		}
		if section == "Agent" && strings.HasPrefix(trimmed, "- Direction:") {
			value := strings.TrimSpace(strings.TrimPrefix(trimmed, "- Direction:"))
			if fields := strings.Fields(value); len(fields) > 0 {
				direction = strings.ToLower(fields[0])
			}
		}
	}
	return enabled, direction
}

func isAgentContractRoute(path string) bool {
	return strings.Contains(path, "/agents") || strings.HasPrefix(path, "/agent/")
}

func isAgentReceiveRoute(path string) bool {
	return strings.Contains(path, "/agents/signing-key/")
}

func agentCapabilityEnabled(idea, capability string) bool {
	section := ""
	for _, line := range strings.Split(idea, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "### ") {
			section = strings.TrimPrefix(trimmed, "### ")
			continue
		}
		if section != "Agent" || !strings.HasPrefix(trimmed, "- Capabilities:") {
			continue
		}
		values := strings.FieldsFunc(strings.TrimSpace(strings.TrimPrefix(trimmed, "- Capabilities:")), func(char rune) bool {
			return char == ',' || char == ' ' || char == '`'
		})
		for _, value := range values {
			if strings.EqualFold(value, capability) {
				return true
			}
		}
	}
	return false
}

func isAgentTaskRoute(path string) bool {
	return strings.Contains(path, "/tasks")
}

func isAgentStreamRoute(path string) bool {
	return strings.HasSuffix(path, "/channel")
}

func isCustomDomainRoute(path string) bool {
	return strings.Contains(path, "/domains")
}

func isOrgRoute(path string) bool {
	return strings.Contains(path, "/orgs/") || strings.HasSuffix(path, "/orgs")
}

func templateRoutes(contents string) ([]ContractRoute, error) {
	var routes []ContractRoute
	lines := strings.Split(contents, "\n")
	baseRoutes := scopedAgentBaseRoutes(lines)
	inFence := false
	optionalSection := false
	for i := 0; i < len(lines); i++ {
		line := strings.TrimSpace(lines[i])
		if strings.HasPrefix(line, "```") || strings.HasPrefix(line, "~~~") {
			inFence = !inFence
			continue
		}
		if inFence {
			continue
		}
		if strings.Contains(strings.ToLower(line), "api mirror") {
			matches := inventoryInlineMethodPath.FindAllStringSubmatch(line, -1)
			for _, apiMatch := range matches {
				apiPath := strings.ReplaceAll(apiMatch[2], "{api_version}", "v1")
				apiPath = strings.ReplaceAll(apiPath, "{admin_path}", "administration")
				if !strings.HasPrefix(apiPath, "/api/") {
					continue
				}
				for _, webMatch := range matches {
					webPath := strings.ReplaceAll(webMatch[2], "{admin_path}", "administration")
					if strings.HasPrefix(webPath, "/api/") || !strings.EqualFold(apiMatch[1], webMatch[1]) {
						continue
					}
					if apiPath != apiMirrorPath(webPath) {
						continue
					}
					for _, expandedPath := range expandOptionalPath(apiPath) {
						method := strings.ToUpper(apiMatch[1])
						routes = append(routes, ContractRoute{
							Method: method, Path: expandedPath,
							Summary: cleanOperationSummary(line, method, expandedPath),
							Tag:     operationTag(expandedPath), Auth: contractAuth("", expandedPath),
							RequestBody: method == "POST" || method == "PUT" || method == "PATCH",
						})
					}
				}
			}
		}
		if strings.HasPrefix(line, "#") {
			optionalSection = strings.Contains(strings.ToUpper(line), "OPTIONAL")
		}
		if !strings.HasPrefix(line, "|") {
			continue
		}
		header := tableCells(line)
		pathColumn, methodColumn := -1, -1
		for index, cell := range header {
			switch strings.ToLower(strings.TrimSpace(cell)) {
			case "endpoint", "path", "route":
				pathColumn = index
			case "method", "methods":
				methodColumn = index
			}
		}
		if pathColumn < 0 && len(header) > 0 && strings.HasPrefix(strings.ToLower(strings.TrimSpace(header[0])), "web action") {
			pairedAPIColumn := -1
			for index, cell := range header {
				if strings.EqualFold(strings.TrimSpace(cell), "paired API route") {
					pairedAPIColumn = index
					break
				}
			}
			if pairedAPIColumn < 0 {
				return nil, fmt.Errorf("AI.md web action table has no paired API route column")
			}
			for row := i + 1; row < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[row]), "|"); row++ {
				cells := tableCells(strings.TrimSpace(lines[row]))
				if len(cells) == 0 || len(cells) <= pairedAPIColumn {
					if len(cells) != 0 {
						return nil, fmt.Errorf("AI.md web action row is missing its paired API route: %s", strings.TrimSpace(lines[row]))
					}
					continue
				}
				if strings.Trim(cells[0], "-: ") == "" {
					continue
				}
				pairedAPI := strings.TrimSpace(cells[pairedAPIColumn])
				pairedRoutes, pairedRouteErr := parsePairedAPIRoutes(pairedAPI)
				if strings.Contains(pairedAPI, "...") || strings.EqualFold(pairedAPI, "N/A") || strings.HasPrefix(strings.ToUpper(pairedAPI), "N/A ") || strings.EqualFold(pairedAPI, "none") || strings.HasPrefix(strings.ToLower(pairedAPI), "none:") || strings.HasPrefix(strings.ToLower(pairedAPI), "none ") {
					pairedAPI = ""
				} else {
					if pairedRouteErr != nil {
						return nil, fmt.Errorf("AI.md web action row has an invalid paired API route: %s", strings.TrimSpace(lines[row]))
					}
					var expandedPaired []string
					for _, pairedRoute := range pairedRoutes {
						expandedPaired = append(expandedPaired, expandContractPath(pairedRoute)...)
					}
					pairedAPI = strings.Join(expandedPaired, ";")
				}
				actionCell := strings.TrimSpace(cells[0])
				actionMatches := inventoryInlineMethodPath.FindAllStringSubmatch(actionCell, -1)
				unparsedAction := actionCell
				for _, match := range actionMatches {
					unparsedAction = strings.Replace(unparsedAction, match[0], "", 1)
				}
				if len(actionMatches) == 0 || len(inventoryPaths.FindAllStringSubmatch(unparsedAction, -1)) != 0 {
					return nil, fmt.Errorf("AI.md web action row must declare every PAGE action as an explicit method and path: %s", strings.TrimSpace(lines[row]))
				}
				for _, match := range actionMatches {
					method := strings.ToUpper(match[1])
					path := strings.ReplaceAll(match[2], "{api_version}", "v1")
					path = strings.ReplaceAll(path, "{admin_path}", "administration")
					for _, optionalPath := range expandOptionalPath(path) {
						for _, expandedPath := range expandContractPath(optionalPath) {
							pairedForPath := pairedAPI
							if strings.Contains(optionalPath, "/security/auth/{kind}/") {
								kind := strings.SplitN(strings.TrimPrefix(expandedPath, "/server/administration/security/auth/"), "/", 2)[0]
								for _, pairedRoute := range pairedRoutes {
									for _, expandedPair := range expandContractPath(pairedRoute) {
										if strings.Contains(expandedPair, "/security/auth/"+kind+"/") {
											pairedForPath = expandedPair
										}
									}
								}
							}
							routes = append(routes, ContractRoute{
								Method: method, Path: expandedPath, PairedAPI: pairedForPath,
								Summary: cleanOperationSummary(cellAt(cells, 2), method, expandedPath),
								Tag:     operationTag(expandedPath), Auth: contractAuth("", expandedPath),
								RequestBody: method == "POST" || method == "PUT" || method == "PATCH",
							})
						}
					}
				}
			}
			continue
		}
		if pathColumn < 0 {
			if len(header) >= 3 && inventoryMethods.MatchString(strings.TrimSpace(header[1])) && (i == 0 || !strings.HasPrefix(strings.TrimSpace(lines[i-1]), "|")) {
				for row := i; row < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[row]), "|"); row++ {
					cells := tableCells(strings.TrimSpace(lines[row]))
					if len(cells) < 3 || !inventoryMethods.MatchString(strings.TrimSpace(cells[1])) {
						break
					}
					for _, match := range inventoryPaths.FindAllStringSubmatch(cells[0], -1) {
						path := strings.ReplaceAll(match[1], "{api_version}", "v1")
						path = strings.ReplaceAll(path, "{admin_path}", "administration")
						for _, expandedPath := range expandOptionalPath(path) {
							for _, method := range inventoryMethodToken.FindAllString(cells[1], -1) {
								method = strings.ToUpper(method)
								routes = append(routes, ContractRoute{Method: method, Path: expandedPath, Summary: cleanOperationSummary(cells[2], method, expandedPath), Tag: operationTag(expandedPath), Auth: contractAuth("", expandedPath), RequestBody: method == "POST" || method == "PUT" || method == "PATCH"})
							}
						}
					}
					i = row
				}
			}
			continue
		}
		summaryColumn, authColumn := metadataColumns(header)
		exampleTable := false
		for back := i - 1; back >= 0 && back >= i-3; back-- {
			prior := strings.ToLower(strings.TrimSpace(lines[back]))
			if strings.Contains(prior, "example") || strings.Contains(prior, "illustrative") {
				exampleTable = true
			}
			if strings.HasPrefix(prior, "|") {
				break
			}
			if strings.HasPrefix(prior, "#") {
				break
			}
		}
		if exampleTable {
			continue
		}
		if methodColumn < 0 {
			for row := i + 1; row < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[row]), "|"); row++ {
				cells := tableCells(strings.TrimSpace(lines[row]))
				if len(cells) <= pathColumn {
					continue
				}
				for _, match := range inventoryInlineMethodPath.FindAllStringSubmatch(cells[pathColumn], -1) {
					path := strings.ReplaceAll(match[2], "{api_version}", "v1")
					path = strings.ReplaceAll(path, "{admin_path}", "administration")
					if optionalSection {
						continue
					}
					for _, expandedPath := range expandOptionalPath(path) {
						method := strings.ToUpper(match[1])
						routes = append(routes, ContractRoute{
							Method: method, Path: expandedPath,
							Summary: cleanOperationSummary(cellAt(cells, summaryColumn), method, expandedPath),
							Tag:     operationTag(expandedPath), Auth: contractAuth(cellAt(cells, authColumn), expandedPath),
							RequestBody: method == "POST" || method == "PUT" || method == "PATCH",
						})
					}
				}
			}
			continue
		}
		for row := i + 1; row < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[row]), "|"); row++ {
			cells := tableCells(strings.TrimSpace(lines[row]))
			if len(cells) <= pathColumn || len(cells) <= methodColumn {
				continue
			}
			methodCell := strings.TrimSpace(cells[methodColumn])
			pathCell := strings.TrimSpace(cells[pathColumn])
			if !inventoryMethods.MatchString(methodCell) {
				continue
			}
			paths := inventoryPaths.FindAllStringSubmatch(pathCell, -1)
			basePaths := inventoryBasePaths.FindAllStringSubmatch(pathCell, -1)
			if len(paths) == 0 && len(basePaths) == 0 {
				continue
			}
			methods := inventoryMethodToken.FindAllString(methodCell, -1)
			resolvedPaths := make([]string, 0, len(paths)+len(basePaths)*len(baseRoutes))
			for _, pathMatch := range paths {
				resolvedPaths = append(resolvedPaths, pathMatch[1])
			}
			for _, pathMatch := range basePaths {
				for _, base := range baseRoutes {
					resolvedPaths = append(resolvedPaths, strings.Replace(pathMatch[1], "{base}", base, 1))
				}
			}
			for _, unresolvedPath := range resolvedPaths {
				path := strings.ReplaceAll(unresolvedPath, "{api_version}", "v1")
				path = strings.ReplaceAll(path, "{admin_path}", "administration")
				if optionalSection {
					continue
				}
				for _, expandedPath := range expandOptionalPath(path) {
					for _, method := range methods {
						method = strings.ToUpper(method)
						routes = append(routes, ContractRoute{
							Method: method, Path: expandedPath,
							Summary: cleanOperationSummary(cellAt(cells, summaryColumn), method, expandedPath),
							Tag:     operationTag(expandedPath), Auth: contractAuth(cellAt(cells, authColumn), expandedPath),
							RequestBody: method == "POST" || method == "PUT" || method == "PATCH",
						})
					}
				}
			}
		}
	}
	return routes, nil
}

func parsePairedAPIRoutes(value string) ([]string, error) {
	leading := inventoryLeadingMethodPath.FindStringSubmatch(value)
	if len(leading) != 0 {
		path := strings.ReplaceAll(leading[2], "{api_version}", "v1")
		path = strings.ReplaceAll(path, "{admin_path}", "administration")
		return []string{routeKey(strings.ToUpper(leading[1]), path)}, nil
	}
	matches := inventoryInlineMethodPath.FindAllStringSubmatch(value, -1)
	if len(matches) != 0 {
		path := strings.ReplaceAll(matches[0][2], "{api_version}", "v1")
		path = strings.ReplaceAll(path, "{admin_path}", "administration")
		return []string{routeKey(strings.ToUpper(matches[0][1]), path)}, nil
	}
	methods := inventoryMethodToken.FindAllString(value, -1)
	paths := inventoryPaths.FindAllStringSubmatch(value, -1)
	if len(methods) == 0 || len(paths) != 1 {
		return nil, fmt.Errorf("paired API route requires explicit methods and one path")
	}
	path := strings.ReplaceAll(paths[0][1], "{api_version}", "v1")
	path = strings.ReplaceAll(path, "{admin_path}", "administration")
	routes := make([]string, 0, len(methods))
	for _, method := range methods {
		routes = append(routes, routeKey(strings.ToUpper(method), path))
	}
	return routes, nil
}

func apiMirrorPath(webPath string) string {
	if webPath == "/" {
		return "/api/v1"
	}
	return "/api/v1" + webPath
}

func scopedAgentBaseRoutes(lines []string) []string {
	var bases []string
	inSection := false
	for index, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "### ") {
			inSection = strings.EqualFold(strings.TrimSpace(strings.TrimPrefix(trimmed, "### ")), "Scoped Agents API")
			continue
		}
		if !inSection || !strings.HasPrefix(trimmed, "|") {
			continue
		}
		header := tableCells(trimmed)
		scopeColumn, baseColumn := -1, -1
		for column, cell := range header {
			switch strings.ToLower(strings.TrimSpace(cell)) {
			case "scope":
				scopeColumn = column
			case "base route":
				baseColumn = column
			}
		}
		if scopeColumn < 0 || baseColumn < 0 {
			continue
		}
		for row := index + 1; row < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[row]), "|"); row++ {
			cells := tableCells(strings.TrimSpace(lines[row]))
			if len(cells) <= scopeColumn || len(cells) <= baseColumn {
				continue
			}
			scope := strings.TrimSpace(cells[scopeColumn])
			if scope != "Admin" && scope != "User" {
				continue
			}
			for _, match := range inventoryPaths.FindAllStringSubmatch(cells[baseColumn], -1) {
				base := strings.ReplaceAll(match[1], "{api_version}", "v1")
				base = strings.ReplaceAll(base, "{admin_path}", "administration")
				bases = append(bases, strings.TrimSuffix(base, "/"))
			}
		}
		break
	}
	return bases
}

func projectRoutes(contents string) ([]ContractRoute, error) {
	scanner := bufio.NewScanner(strings.NewReader(contents))
	inInventory, found := false, false
	var routes []ContractRoute
	var inventoryHeader []string
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") {
			if inInventory {
				break
			}
			inInventory = line == "### API routes"
			found = found || inInventory
			continue
		}
		if !inInventory || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := tableCells(line)
		if len(cells) >= 2 && strings.EqualFold(cells[0], "method") && (strings.EqualFold(cells[1], "path") || strings.EqualFold(cells[1], "route")) {
			inventoryHeader = cells
			continue
		}
		if len(cells) < 3 || !inventoryMethods.MatchString(strings.TrimSpace(cells[0])) {
			continue
		}
		paths := inventoryPaths.FindAllStringSubmatch(cells[1], -1)
		if len(paths) != 1 {
			return nil, fmt.Errorf("IDEA.md API route row needs one backticked path: %s", line)
		}
		path := strings.ReplaceAll(paths[0][1], "{api_version}", "v1")
		methods := inventoryMethodToken.FindAllString(cells[0], -1)
		summaryColumn, authColumn := metadataColumns(inventoryHeader)
		for _, method := range methods {
			method = strings.ToUpper(method)
			routes = append(routes, ContractRoute{
				Method: method, Path: path,
				Summary: cleanOperationSummary(cellAt(cells, summaryColumn), method, path),
				Tag:     operationTag(path), Auth: contractAuth(cellAt(cells, authColumn), path),
				RequestBody: method == "POST" || method == "PUT" || method == "PATCH",
			})
		}
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan IDEA.md: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("IDEA.md has no ### API routes subsection")
	}
	return routes, nil
}

// ReadPageContractRoutes reads IDEA.md's project-owned page and HTML action
// inventory. Template-owned pages are checked by their AI.md registries.
func ReadPageContractRoutes(ideaPath string) ([]ContractRoute, error) {
	data, err := os.ReadFile(ideaPath)
	if err != nil {
		return nil, fmt.Errorf("read IDEA.md page routes: %w", err)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	inInventory, found := false, false
	var routes []ContractRoute
	var header []string
	pairedAPIColumn := -1
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "### ") {
			if inInventory {
				break
			}
			inInventory = line == "### Page routes"
			found = found || inInventory
			continue
		}
		if !inInventory || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := tableCells(line)
		if len(cells) >= 3 && strings.EqualFold(cells[0], "path") && strings.EqualFold(cells[1], "method") {
			header = cells
			for index, cell := range header {
				if strings.EqualFold(strings.TrimSpace(cell), "paired API route") {
					pairedAPIColumn = index
				}
			}
			continue
		}
		if len(header) == 0 {
			continue
		}
		if len(cells) >= 2 && strings.Trim(cells[0], "-: ") == "" && strings.Trim(cells[1], "-: ") == "" {
			continue
		}
		if len(cells) < len(header) {
			return nil, fmt.Errorf("IDEA.md page route row has %d columns, want %d: %s", len(cells), len(header), line)
		}
		method := strings.ToUpper(strings.TrimSpace(cells[1]))
		if method != "GET" && method != "POST" {
			return nil, fmt.Errorf("IDEA.md page route method must be GET or POST: %s", line)
		}
		paths := inventoryPaths.FindAllStringSubmatch(cells[0], -1)
		if len(paths) != 1 || !strings.HasPrefix(paths[0][1], "/") || strings.HasPrefix(paths[0][1], "/api/") {
			return nil, fmt.Errorf("IDEA.md page route row needs one non-API backticked path: %s", line)
		}
		path := strings.ReplaceAll(paths[0][1], "{admin_path}", "administration")
		summaryColumn, _ := metadataColumns(header)
		pairedAPI := ""
		if method == "POST" && pairedAPIColumn < 0 {
			return nil, fmt.Errorf("IDEA.md POST page route has no paired API route column: %s", line)
		}
		if pairedAPIColumn >= 0 {
			pairCell := strings.TrimSpace(cells[pairedAPIColumn])
			if method == "POST" && pairCell == "" {
				return nil, fmt.Errorf("IDEA.md POST page route has no paired API route value: %s", line)
			}
			if !strings.EqualFold(pairCell, "N/A") {
				matches := inventoryInlineMethodPath.FindAllStringSubmatch(pairCell, -1)
				if len(matches) == 0 {
					return nil, fmt.Errorf("IDEA.md page route has an invalid paired API route: %s", line)
				}
				pairs := make([]string, 0, len(matches))
				for _, match := range matches {
					pairMethod := strings.ToUpper(match[1])
					pairPath := strings.ReplaceAll(match[2], "{api_version}", "v1")
					pairPath = strings.ReplaceAll(pairPath, "{admin_path}", "administration")
					pairs = append(pairs, routeKey(pairMethod, pairPath))
				}
				pairedAPI = strings.Join(pairs, ";")
			}
		}
		routes = append(routes, ContractRoute{Method: method, Path: path, PairedAPI: pairedAPI, Summary: cleanOperationSummary(cellAt(cells, summaryColumn), method, path)})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan IDEA.md page routes: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("IDEA.md has no ### Page routes subsection")
	}
	if len(header) == 0 || len(routes) == 0 {
		return nil, fmt.Errorf("IDEA.md ### Page routes has no explicit page/action rows")
	}
	return routes, nil
}

// ReadTemplatePageRoutes reads the required template admin page registry from
// AI.md. Feature pages and their actions remain in their owning contracts.
func ReadTemplatePageRoutes(aiPath string) ([]ContractRoute, error) {
	data, err := os.ReadFile(aiPath)
	if err != nil {
		return nil, fmt.Errorf("read AI.md page routes: %w", err)
	}
	scanner := bufio.NewScanner(strings.NewReader(string(data)))
	inRegistry, found := false, false
	routes := make([]ContractRoute, 0)
	pathColumn, methodColumn := -1, -1
	summaryColumn := -1
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if strings.HasPrefix(line, "#") {
			if inRegistry {
				break
			}
			inRegistry = line == "### Required Admin Pages"
			found = found || inRegistry
			continue
		}
		if !inRegistry || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := tableCells(line)
		if pathColumn < 0 {
			for index, cell := range cells {
				switch strings.ToLower(strings.TrimSpace(cell)) {
				case "route", "path":
					pathColumn = index
				case "method", "methods":
					methodColumn = index
				case "page":
					if summaryColumn < 0 {
						summaryColumn = index
					}
				case "description", "purpose":
					summaryColumn = index
				}
			}
			if pathColumn >= 0 && methodColumn >= 0 {
				continue
			}
		}
		if pathColumn < 0 || methodColumn < 0 {
			continue
		}
		if len(cells) <= pathColumn || len(cells) <= methodColumn {
			return nil, fmt.Errorf("AI.md admin page row is missing route or method: %s", line)
		}
		if strings.Trim(cells[pathColumn], "-: ") == "" {
			continue
		}
		paths := inventoryPaths.FindAllStringSubmatch(cells[pathColumn], -1)
		method := strings.ToUpper(strings.TrimSpace(cells[methodColumn]))
		if len(paths) != 1 || method != "GET" {
			return nil, fmt.Errorf("AI.md admin page row must contain one path and GET method: %s", line)
		}
		path := strings.ReplaceAll(paths[0][1], "{admin_path}", "administration")
		routes = append(routes, ContractRoute{Method: method, Path: path, Summary: cleanOperationSummary(cellAt(cells, summaryColumn), method, path)})
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("scan AI.md page routes: %w", err)
	}
	if !found {
		return nil, fmt.Errorf("AI.md has no ### Required Admin Pages registry")
	}
	if pathColumn < 0 || methodColumn < 0 || len(routes) == 0 {
		return nil, fmt.Errorf("AI.md ### Required Admin Pages has no explicit page rows")
	}
	return routes, nil
}

func metadataColumns(header []string) (summary, auth int) {
	summary, auth = -1, -1
	for index, cell := range header {
		switch strings.ToLower(strings.TrimSpace(cell)) {
		case "purpose", "description", "behavior", "handler behavior", "purpose and request/response summary":
			if summary < 0 {
				summary = index
			}
		case "auth", "access", "authentication", "token":
			if auth < 0 {
				auth = index
			}
		}
	}
	return summary, auth
}

func cellAt(cells []string, index int) string {
	if index < 0 || index >= len(cells) {
		return ""
	}
	return cells[index]
}

func cleanOperationSummary(summary, method, path string) string {
	summary = strings.Join(strings.Fields(strings.ReplaceAll(summary, "`", "")), " ")
	if summary == "" {
		return method + " " + path
	}
	runes := []rune(summary)
	if len(runes) > 180 {
		summary = string(runes[:177]) + "..."
	}
	return summary
}

func operationTag(path string) string {
	for _, part := range strings.Split(strings.Trim(path, "/"), "/") {
		if part == "api" || part == "v1" || strings.HasPrefix(part, "{") {
			continue
		}
		if part == "server" {
			return "Server"
		}
		return strings.ToUpper(part[:1]) + part[1:]
	}
	return "API"
}

func contractAuth(auth, path string) string {
	value := strings.ToLower(strings.TrimSpace(auth))
	switch {
	case strings.Contains(value, "signature") || strings.Contains(value, "hmac"):
		return "ProviderSignature"
	case strings.Contains(value, "public") || strings.Contains(value, "none") || strings.Contains(value, "no auth"):
		return "None"
	case value != "":
		return "BearerAuth"
	}
	if path == "/api/v1/server/auth/check" || path == "/api/v1/server/auth/logout" ||
		path == "/api/v1/server/auth/password/change-required" ||
		path == "/api/v1/server/administration/setup/security" {
		return "BearerAuth"
	}
	if path == "/api/v1" || path == "/api/v1/" || path == "/api/healthz" ||
		path == "/api/v1/healthz" || path == "/api/v1/server/healthz" ||
		path == "/api/v1/server/security" || path == "/api/v1/server/security/policy" ||
		path == "/api/v1/server/security/thanks" || path == "/api/v1/server/about" ||
		path == "/api/v1/server/privacy" || path == "/api/v1/server/contact" ||
		path == "/api/v1/server/help" || path == "/api/v1/server/help/mcp" ||
		path == "/api/v1/server/terms" || path == "/api/v1/server/dpo" ||
		path == "/api/v1/users/{username}" || path == "/api/v1/cli/binaries/{filename}" ||
		strings.HasPrefix(path, "/api/v1/server/auth/") || strings.HasPrefix(path, "/api/v1/server/reports/") {
		return "None"
	}
	if strings.HasPrefix(path, "/api/v1/server/administration/") ||
		path == "/api/v1/server/administration" || strings.HasPrefix(path, "/api/v1/server/{admin_path}/") {
		return "BearerAuth"
	}
	if strings.HasPrefix(path, "/api/") || path == "/mcp" {
		return "BearerAuth"
	}
	return "None"
}

func tableCells(line string) []string {
	trimmed := strings.Trim(strings.TrimSpace(line), "|")
	cells := strings.Split(trimmed, "|")
	for index := range cells {
		cells[index] = strings.TrimSpace(cells[index])
	}
	return cells
}

func routeKey(method, path string) string {
	path = strings.ReplaceAll(path, "{primary_admin_path}", "administration")
	return strings.ToUpper(method) + " " + path
}

func expandOptionalPath(path string) []string {
	start := strings.IndexByte(path, '[')
	if start < 0 {
		return []string{path}
	}
	end := strings.IndexByte(path[start+1:], ']')
	if end < 0 {
		return []string{path}
	}
	end += start + 1
	without := path[:start] + path[end+1:]
	with := path[:start] + path[start+1:end] + path[end+1:]
	return append(expandOptionalPath(without), expandOptionalPath(with)...)
}

func expandContractPath(path string) []string {
	if !strings.Contains(path, "/security/auth/{kind}/") {
		return []string{path}
	}
	var expanded []string
	for _, kind := range []string{"oidc", "ldap", "saml"} {
		expanded = append(expanded, strings.ReplaceAll(path, "{kind}", kind))
	}
	return expanded
}
