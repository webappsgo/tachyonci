package server

import "testing"

func TestGraphQLAutodiscoverConvertsDynamicMapsToSortedEntries(t *testing.T) {
	data := autodiscoverData{
		API:  autodiscoverAPI{CurrentVersion: "v1"},
		Name: "tachyonci", Version: "1.2.3", URLs: []string{"https://ci.example.test"},
		CLIVersions: map[string]binaryRelease{
			"linux-arm64": {Version: "1.2.3", SHA256: "arm-hash"},
			"linux-amd64": {Version: "1.2.3", SHA256: "amd-hash"},
		},
		AgentVersions: map[string]binaryRelease{},
	}
	got := graphQLAutodiscoverData(data)
	if got.Name != data.Name || got.API.CurrentVersion != data.API.CurrentVersion || len(got.Urls) != 1 {
		t.Fatalf("GraphQL discovery metadata = %+v", got)
	}
	if len(got.CliVersions) != 2 || got.CliVersions[0].Key != "linux-amd64" || got.CliVersions[1].Key != "linux-arm64" {
		t.Fatalf("GraphQL CLI versions are not key-sorted entries: %+v", got.CliVersions)
	}
	if got.CliVersions[0].Value.Sha256 != "amd-hash" || len(got.AgentVersions) != 0 {
		t.Fatalf("GraphQL version values = %+v", got.CliVersions)
	}
	if got.Onion != nil || got.I2p != nil {
		t.Fatalf("unexposed overlay address should be omitted: onion=%v i2p=%v", got.Onion, got.I2p)
	}
}
