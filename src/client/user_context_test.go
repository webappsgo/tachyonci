package main

import (
	"reflect"
	"strings"
	"testing"
)

func TestScopeClientUser(t *testing.T) {
	tests := []struct {
		name   string
		target string
		args   []string
		want   []string
		err    string
	}{
		{
			name:   "explicit user scope",
			target: "@alice",
			args:   []string{"api", "GET", "/users/projects"},
			want:   []string{"api", "GET", "/users/alice/projects"},
		},
		{
			name:   "bare user scope",
			target: "alice",
			args:   []string{"api", "GET", "/users/builds"},
			want:   []string{"api", "GET", "/users/alice/builds"},
		},
		{
			name: "no target preserves command",
			args: []string{"projects", "list"},
			want: []string{"projects", "list"},
		},
		{
			name:   "non-user command rejected",
			target: "alice",
			args:   []string{"projects", "list"},
			err:    "different route family",
		},
		{
			name:   "organization rejected while disabled",
			target: "+acme",
			args:   []string{"api", "GET", "/users/projects"},
			err:    "requires PART 35",
		},
		{
			name:   "explicit target in path rejected",
			target: "alice",
			args:   []string{"api", "GET", "/users/bob/projects"},
			err:    "already names a target",
		},
		{
			name:   "invalid target rejected",
			target: "../alice",
			args:   []string{"api", "GET", "/users/projects"},
			err:    "valid user name",
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := scopeClientUser(tt.target, tt.args)
			if tt.err != "" {
				if err == nil || !strings.Contains(err.Error(), tt.err) {
					t.Fatalf("scopeClientUser() error = %v, want text %q", err, tt.err)
				}
				return
			}
			if err != nil {
				t.Fatalf("scopeClientUser() error = %v", err)
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Fatalf("scopeClientUser() = %#v, want %#v", got, tt.want)
			}
		})
	}
}

func TestRunRejectsUserFlagAfterCommand(t *testing.T) {
	err := run([]string{"projects", "list", "--user", "alice"})
	if err == nil || !strings.Contains(err.Error(), "must appear before the command") {
		t.Fatalf("run() error = %v, want global flag ordering error", err)
	}
}
