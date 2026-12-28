package graphql

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	gqlhandler "github.com/99designs/gqlgen/graphql/handler"
)

func testGraphQLHandler() http.Handler {
	return gqlhandler.NewDefaultServer(NewExecutableSchema(Config{Schema: parsedSchema, Resolvers: NewResolver()}))
}

func TestGraphQLPublicUserQueryReturnsPublicFields(t *testing.T) {
	lookup := PublicUserLookup(func(_ context.Context, username string) (*PublicUser, error) {
		if username != "public-user" {
			return nil, nil
		}
		return &PublicUser{
			Username: "public-user", DisplayName: "Public User", Bio: "Builds software", Location: "Earth",
			Website: stringPointer("https://example.test"), Avatar: &PublicAvatar{Type: "gravatar", URL: stringPointer("https://example.test/avatar.png"), Variants: []*PublicAvatarVariant{}},
			CreatedAt: "2026-12-01T00:00:00Z",
		}, nil
	})
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ user(username: \"public-user\") { username displayName bio location website email avatar { type url variants { size url } } createdAt } }"}`))
	request = request.WithContext(WithPublicUserLookup(request.Context(), lookup))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	handler := testGraphQLHandler()
	handler.ServeHTTP(recorder, request)
	if recorder.Code != http.StatusOK || !strings.Contains(recorder.Body.String(), `"displayName":"Public User"`) || !strings.Contains(recorder.Body.String(), `"website":"https://example.test"`) || !strings.Contains(recorder.Body.String(), `"avatar":{"type":"gravatar"`) {
		t.Fatalf("GraphQL public user response = %d %s", recorder.Code, recorder.Body.String())
	}
	if strings.Contains(recorder.Body.String(), `"email":"`) {
		t.Fatalf("GraphQL public user query returned a private email value: %s", recorder.Body.String())
	}
}

func stringPointer(value string) *string { return &value }

func intPointer(value int) *int { return &value }

func TestGraphQLMCPHelpReturnsPublicConnectionContract(t *testing.T) {
	lookup := PublicMCPHelpLookup(func(context.Context) (*PublicMCPHelp, error) {
		return &PublicMCPHelp{
			Enabled: true, URL: "https://ci.example.test/api/v1/server/mcp",
			Aliases: []string{"https://ci.example.test/api/mcp", "https://ci.example.test/mcp"},
			Auth:    &PublicMCPAuth{Scheme: "Bearer", Required: true},
			Tools:   []*PublicMCPTool{{Name: "listProjects", Description: "List public project metadata", Path: "/api/v1/projects", Method: "GET"}},
			Project: "Public MCP usage guidance",
		}, nil
	})
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ mcpHelp { enabled url aliases auth { scheme required cookies } tools { name description path method } project } }"}`))
	request = request.WithContext(WithPublicMCPHelpLookup(request.Context(), lookup))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	testGraphQLHandler().ServeHTTP(recorder, request)
	var response struct {
		Data struct {
			MCPHelp PublicMCPHelp `json:"mcpHelp"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode GraphQL MCP help response: %v; body=%s", err, recorder.Body.String())
	}
	help := response.Data.MCPHelp
	if recorder.Code != http.StatusOK || !help.Enabled || help.URL != "https://ci.example.test/api/v1/server/mcp" || len(help.Aliases) != 2 || help.Auth == nil || help.Auth.Scheme != "Bearer" || !help.Auth.Required || len(help.Tools) != 1 || help.Tools[0].Name != "listProjects" || !strings.Contains(help.Project, "Public MCP") {
		t.Fatalf("GraphQL MCP help response = %d %+v; body=%s", recorder.Code, help, recorder.Body.String())
	}
}

func TestGraphQLHealthIsPublicAndReturnsCurrentMetadata(t *testing.T) {
	lookup := PublicHealthLookup(func(context.Context) (*HealthStatus, error) {
		return &HealthStatus{
			Status: "degraded", Timestamp: "2026-12-19T12:30:00Z", Version: "1.2.3",
			Project:        &HealthProject{Name: "tachyonci", Tagline: "Builds", Description: "Build server"},
			PendingRestart: true, RestartReason: []string{"configuration changed"}, DegradedReasons: []string{"database unavailable"},
			PublicIps: &HealthPublicIPs{Ipv4: "192.0.2.1", Ipv6: "2001:db8::1", LastChecked: stringPointer("2026-12-19T12:29:00Z")},
			GoVersion: "go1.27.5", Build: &HealthBuild{Commit: "abc123", Date: "2026-12-18"}, Uptime: "1h", Mode: "server",
			Maintenance: &HealthMaintenance{
				Reason: "backup_restore", Message: "Backup restoration is in progress.", Since: "2026-12-19T12:00:00Z",
				SelfHealing: &HealthSelfHealing{Enabled: false, Exhausted: false, Attempts: 0},
			},
			Cluster: &HealthCluster{Enabled: true, Status: stringPointer("healthy"), Primary: stringPointer("node-1"), Nodes: []string{"node-1"}, NodeCount: intPointer(1), Role: stringPointer("primary")},
			Features: &HealthFeatures{
				Tor:   &HealthTor{Enabled: true, Running: true, State: "ready", Status: "healthy", Hostname: "tachyon.onion"},
				I2p:   &HealthI2p{Enabled: true, Running: true, State: "ready", Status: "healthy", Hostname: "tachyon.i2p", Provider: "router"},
				Geoip: "ready", Cache: &HealthFallback{Fallback: false}, Database: &HealthFallback{Fallback: true}, MultiUser: true, Organizations: true,
			},
			Checks: []*HealthCheckEntry{{Name: "database", Status: "degraded", Message: "remote database unavailable"}},
			Stats:  []*HealthStatEntry{{Name: "requests_total", Value: 4294967296}},
		}, nil
	})
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ health { status project { name tagline description } pendingRestart restartReason degradedReasons maintenance { reason message since selfHealing { enabled exhausted attempts lastAttempt nextAttempt } } publicIps { ipv4 ipv6 lastChecked } goVersion build { commit date } uptime mode timestamp version cluster { enabled status primary nodes nodeCount role } features { tor { enabled running state status hostname } i2p { enabled running state status hostname provider } geoip cache { fallback } database { fallback } multiUser organizations } checks { name status message } stats { name value } } }"}`))
	request = request.WithContext(WithPublicHealthLookup(request.Context(), lookup))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	testGraphQLHandler().ServeHTTP(recorder, request)
	var response struct {
		Data struct {
			Health struct {
				Status          string             `json:"status"`
				Timestamp       string             `json:"timestamp"`
				Version         string             `json:"version"`
				Project         HealthProject      `json:"project"`
				PendingRestart  bool               `json:"pendingRestart"`
				RestartReason   []string           `json:"restartReason"`
				DegradedReasons []string           `json:"degradedReasons"`
				Maintenance     HealthMaintenance  `json:"maintenance"`
				PublicIps       HealthPublicIPs    `json:"publicIps"`
				GoVersion       string             `json:"goVersion"`
				Build           HealthBuild        `json:"build"`
				Uptime          string             `json:"uptime"`
				Mode            string             `json:"mode"`
				Cluster         HealthCluster      `json:"cluster"`
				Features        HealthFeatures     `json:"features"`
				Checks          []HealthCheckEntry `json:"checks"`
				Stats           []HealthStatEntry  `json:"stats"`
			} `json:"health"`
		} `json:"data"`
		Errors []any `json:"errors"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode GraphQL response: %v; body=%s", err, recorder.Body.String())
	}
	if recorder.Code != http.StatusOK || len(response.Errors) != 0 {
		t.Fatalf("GraphQL health response = %d %s", recorder.Code, recorder.Body.String())
	}
	if response.Data.Health.Status != "degraded" || response.Data.Health.Version != "1.2.3" {
		t.Fatalf("GraphQL health data = %+v", response.Data.Health)
	}
	if _, err := time.Parse(time.RFC3339Nano, response.Data.Health.Timestamp); err != nil {
		t.Fatalf("GraphQL health timestamp %q is invalid: %v", response.Data.Health.Timestamp, err)
	}
	if len(response.Data.Health.Checks) != 1 || response.Data.Health.Checks[0].Status != "degraded" || response.Data.Health.Checks[0].Message != "remote database unavailable" {
		t.Fatalf("GraphQL health checks = %+v", response.Data.Health.Checks)
	}
	if len(response.Data.Health.Stats) != 1 || response.Data.Health.Stats[0].Value != 4294967296 {
		t.Fatalf("GraphQL health stats = %+v", response.Data.Health.Stats)
	}
	if !response.Data.Health.PendingRestart || response.Data.Health.Project.Name != "tachyonci" || response.Data.Health.Cluster.NodeCount == nil || *response.Data.Health.Cluster.NodeCount != 1 || response.Data.Health.Features.Tor.Hostname != "tachyon.onion" || !response.Data.Health.Features.Database.Fallback {
		t.Fatalf("GraphQL health metadata = %+v", response.Data.Health)
	}
	if response.Data.Health.Maintenance.Reason != "backup_restore" || response.Data.Health.Maintenance.SelfHealing == nil || response.Data.Health.Maintenance.SelfHealing.Enabled || response.Data.Health.Maintenance.SelfHealing.LastAttempt != nil {
		t.Fatalf("GraphQL maintenance metadata = %+v", response.Data.Health.Maintenance)
	}
}

func TestGraphQLDiscoveryQueriesReturnTypedPublicData(t *testing.T) {
	lookup := PublicAutodiscoverLookup(func(context.Context) (*Autodiscover, error) {
		return &Autodiscover{
			Name: "tachyonci", Version: "1.2.3",
			API:           &DiscoveryAPI{CurrentVersion: "v1"},
			Urls:          []string{"https://ci.example.test"},
			CliVersions:   []*BinaryVersionEntry{{Key: "linux-amd64", Value: &BinaryVersion{Version: "1.2.3", Sha256: "abc"}}},
			CliMinVersion: "1.0.0", AgentVersions: []*BinaryVersionEntry{}, AgentMinVersion: "",
		}, nil
	})
	query := `{"query":"{ apiV1 { name version api { currentVersion } urls cliVersions { key value { version sha256 } } cliMinVersion } apiAutodiscover { name agentVersions { key } agentMinVersion onion i2p } }"}`
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(query))
	request = request.WithContext(WithPublicAutodiscoverLookup(request.Context(), lookup))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	testGraphQLHandler().ServeHTTP(recorder, request)
	var response struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []json.RawMessage          `json:"errors"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode discovery GraphQL response: %v; body=%s", err, recorder.Body.String())
	}
	if recorder.Code != http.StatusOK || len(response.Errors) != 0 {
		t.Fatalf("discovery GraphQL response = %d %s", recorder.Code, recorder.Body.String())
	}
	for _, field := range []string{"apiV1", "apiAutodiscover"} {
		if len(response.Data[field]) == 0 || string(response.Data[field]) == "null" {
			t.Errorf("discovery GraphQL field %s returned no data: %s", field, recorder.Body.String())
		}
	}
	if !strings.Contains(recorder.Body.String(), `"currentVersion":"v1"`) || !strings.Contains(recorder.Body.String(), `"key":"linux-amd64"`) {
		t.Fatalf("discovery GraphQL fields omitted REST discovery values: %s", recorder.Body.String())
	}
}

func TestGraphQLPublicSecurityReadsMatchRESTData(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ security { contacts { type value } expires pgp { available url fingerprint } policyUrl thanksUrl reportUrl } securityPolicy securityThanks { credit date severity } }"}`))
	ctx := WithPublicSecurityOverviewLookup(request.Context(), func(context.Context) (*PublicSecurityOverview, error) {
		return &PublicSecurityOverview{
			Contacts:  []*SecurityContact{{Type: "contact_form", Value: "https://tachyonci.example/server/contact"}},
			Expires:   "2030-01-01T00:00:00Z",
			PGP:       &PublicPGPKey{Available: true, URL: stringPointer("https://tachyonci.example/.well-known/pgp-key.asc"), Fingerprint: stringPointer("AABBCC")},
			PolicyURL: "https://tachyonci.example/server/security/policy",
			ThanksURL: "https://tachyonci.example/server/security/thanks",
			ReportURL: "https://tachyonci.example/server/contact",
		}, nil
	})
	ctx = WithPublicSecurityPolicyLookup(ctx, func(context.Context) (string, error) {
		return "# Coordinated Disclosure Policy", nil
	})
	ctx = WithPublicSecurityThanksLookup(ctx, func(context.Context) ([]*SecurityThankYou, error) {
		return []*SecurityThankYou{{Credit: "Public Researcher", Date: "2026", Severity: "low"}}, nil
	})
	request = request.WithContext(ctx)
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	testGraphQLHandler().ServeHTTP(recorder, request)
	var response struct {
		Data struct {
			Security struct {
				Contacts []SecurityContact `json:"contacts"`
				Expires  string            `json:"expires"`
				PGP      PublicPGPKey      `json:"pgp"`
			} `json:"security"`
			SecurityPolicy string             `json:"securityPolicy"`
			SecurityThanks []SecurityThankYou `json:"securityThanks"`
		} `json:"data"`
		Errors []any `json:"errors"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode public security response: %v; body=%s", err, recorder.Body.String())
	}
	if recorder.Code != http.StatusOK || len(response.Errors) != 0 {
		t.Fatalf("public security response = %d %s", recorder.Code, recorder.Body.String())
	}
	if len(response.Data.Security.Contacts) != 1 || response.Data.Security.Contacts[0].Type != "contact_form" || response.Data.Security.Contacts[0].Value != "https://tachyonci.example/server/contact" {
		t.Fatalf("public security contacts = %+v", response.Data.Security.Contacts)
	}
	if response.Data.Security.Expires != "2030-01-01T00:00:00Z" || !response.Data.Security.PGP.Available {
		t.Fatalf("public security overview = %+v", response.Data.Security)
	}
	if response.Data.SecurityPolicy != "# Coordinated Disclosure Policy" || len(response.Data.SecurityThanks) != 1 || response.Data.SecurityThanks[0].Credit != "Public Researcher" {
		t.Fatalf("public disclosure data = policy %q, thanks %+v", response.Data.SecurityPolicy, response.Data.SecurityThanks)
	}
}

func TestGraphQLSchemaHasNoWriteOrSubscriptionRoot(t *testing.T) {
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"{ __schema { queryType { name } mutationType { name } subscriptionType { name } } }"}`))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	testGraphQLHandler().ServeHTTP(recorder, request)
	var response struct {
		Data struct {
			Schema struct {
				Query        map[string]string `json:"queryType"`
				Mutation     map[string]string `json:"mutationType"`
				Subscription map[string]string `json:"subscriptionType"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode schema response: %v; body=%s", err, recorder.Body.String())
	}
	if recorder.Code != http.StatusOK || response.Data.Schema.Query["name"] != "Query" || response.Data.Schema.Mutation != nil || response.Data.Schema.Subscription != nil {
		t.Fatalf("GraphQL root types = %d %s", recorder.Code, recorder.Body.String())
	}

	request = httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(`{"query":"mutation { deleteUser(id: \"1\") }"}`))
	request.Header.Set("Content-Type", "application/json")
	recorder = httptest.NewRecorder()
	testGraphQLHandler().ServeHTTP(recorder, request)
	var writeResponse struct {
		Errors []json.RawMessage `json:"errors"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &writeResponse); err != nil {
		t.Fatalf("decode write rejection: %v; body=%s", err, recorder.Body.String())
	}
	if len(writeResponse.Errors) == 0 {
		t.Fatalf("GraphQL accepted a write operation: %s", recorder.Body.String())
	}
}

func TestGraphQLSupportsCompleteSchemaIntrospection(t *testing.T) {
	const query = `query SchemaIntrospection {
	  __schema {
	    description
	    queryType { name }
	    mutationType { name }
	    subscriptionType { name }
	    types {
	      kind name description specifiedByURL isOneOf
	      fields(includeDeprecated: true) {
	        name description isDeprecated deprecationReason
	        args { name description defaultValue isDeprecated deprecationReason type { ...TypeReference } }
	        type { ...TypeReference }
	      }
	      inputFields(includeDeprecated: true) { name description defaultValue isDeprecated deprecationReason type { ...TypeReference } }
	      interfaces { ...TypeReference }
	      enumValues(includeDeprecated: true) { name description isDeprecated deprecationReason }
	      possibleTypes { ...TypeReference }
	    }
	    directives { name description isRepeatable locations args { name description defaultValue type { ...TypeReference } } }
	  }
	  publicUserType: __type(name: "PublicUser") {
	    name kind
	    fields { name type { ...TypeReference } }
	  }
}
fragment TypeReference on __Type {
	kind name
	ofType {
	  kind name
	  ofType {
	    kind name
	    ofType {
	      kind name
	      ofType {
	        kind name
	        ofType {
	          kind name
	          ofType { kind name }
	        }
	      }
	    }
	  }
	}
}`
	requestBody, err := json.Marshal(map[string]string{"query": query})
	if err != nil {
		t.Fatal(err)
	}
	request := httptest.NewRequest(http.MethodPost, "/graphql", strings.NewReader(string(requestBody)))
	request.Header.Set("Content-Type", "application/json")
	recorder := httptest.NewRecorder()
	testGraphQLHandler().ServeHTTP(recorder, request)
	var response struct {
		Data   map[string]json.RawMessage `json:"data"`
		Errors []json.RawMessage          `json:"errors"`
	}
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatalf("decode full schema response: %v; body=%s", err, recorder.Body.String())
	}
	if recorder.Code != http.StatusOK || len(response.Errors) != 0 || len(response.Data["__schema"]) == 0 {
		t.Fatalf("full schema introspection response = %d %s", recorder.Code, recorder.Body.String())
	}
	var typeInfo struct {
		Name   string `json:"name"`
		Kind   string `json:"kind"`
		Fields []struct {
			Name string `json:"name"`
		} `json:"fields"`
	}
	if err := json.Unmarshal(response.Data["publicUserType"], &typeInfo); err != nil {
		t.Fatalf("decode public user type introspection: %v; body=%s", err, recorder.Body.String())
	}
	if typeInfo.Name != "PublicUser" || typeInfo.Kind != "OBJECT" || len(typeInfo.Fields) == 0 {
		t.Fatalf("public user type introspection = %+v", typeInfo)
	}
	fieldNames := make(map[string]bool, len(typeInfo.Fields))
	for _, field := range typeInfo.Fields {
		fieldNames[field.Name] = true
	}
	if !fieldNames["username"] || !fieldNames["avatar"] {
		t.Fatalf("public user type fields = %+v", typeInfo.Fields)
	}
}
