package identity

import (
	"context"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/database"
)

func TestExternalSubjectUsesThe255CharacterProviderLimit(t *testing.T) {
	if !validExternalSubject(strings.Repeat("a", 255)) {
		t.Fatal("valid 255-character external subject was rejected")
	}
	if !validExternalSubject(strings.Repeat("界", 255)) {
		t.Fatal("valid 255-rune external subject was rejected")
	}
	for _, subject := range []string{"", strings.Repeat("a", 256), strings.Repeat("界", 256), string([]byte{0xff})} {
		if validExternalSubject(subject) {
			t.Errorf("invalid external subject of byte length %d was accepted", len(subject))
		}
	}
}

func TestExternalIdentityLookupUsesCanonicalTableNamesAndPlaceholders(t *testing.T) {
	for _, test := range []struct {
		dialect string
		want    string
	}{
		{dialect: "sqlite", want: "SELECT id, groups, role, last_sync FROM users WHERE source = ? AND external_id = ?"},
		{dialect: "postgres", want: `SELECT id, "groups", role, last_sync FROM usr_users WHERE source = $1 AND external_id = $2`},
		{dialect: "mysql", want: "SELECT id, `groups`, role, last_sync FROM usr_users WHERE source = ? AND external_id = ?"},
		{dialect: "mssql", want: "SELECT id, [groups], role, last_sync FROM dbo.usr_users WHERE source = @p1 AND external_id = @p2"},
	} {
		query, err := externalIdentityLookupQuery(test.dialect, "user")
		if err != nil {
			t.Fatalf("%s externalIdentityLookupQuery() error = %v", test.dialect, err)
		}
		if query != test.want {
			t.Errorf("%s external identity query = %q, want %q", test.dialect, query, test.want)
		}
	}
}

func TestAccountLinkClaimIsSerializedAcrossConcurrentAccounts(t *testing.T) {
	ctx := context.Background()
	db, err := database.New(ctx, config.DatabaseConfig{Type: "sqlite", DSN: t.TempDir() + "/identity.db", MaxConns: 1, MaxIdleConn: 1})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	store, err := NewAccountLinkStore(db)
	if err != nil {
		t.Fatal(err)
	}
	ids := make([]int64, 2)
	for i, username := range []string{"identity-claim-a", "identity-claim-b"} {
		result, err := db.Exec(ctx, "INSERT INTO users (username, email, password_hash, role_id) VALUES (?, ?, ?, 3)", username, username+"@example.test", "hash")
		if err != nil {
			t.Fatal(err)
		}
		ids[i], err = result.LastInsertId()
		if err != nil {
			t.Fatal(err)
		}
	}
	start := make(chan struct{})
	errorsByAccount := make([]error, len(ids))
	var group sync.WaitGroup
	for index, id := range ids {
		group.Add(1)
		go func(index int, id int64) {
			defer group.Done()
			<-start
			errorsByAccount[index] = store.Upsert(ctx, ExternalAccountLink{
				ProviderType: ProviderOIDC, ProviderName: "work", Subject: "shared-subject",
				AccountKind: "user", AccountID: strconv.FormatInt(id, 10),
			})
		}(index, id)
	}
	close(start)
	group.Wait()
	successes := 0
	for _, err := range errorsByAccount {
		if err == nil {
			successes++
		}
	}
	if successes != 1 {
		t.Fatalf("concurrent identity claims succeeded %d times; want exactly one", successes)
	}
}
