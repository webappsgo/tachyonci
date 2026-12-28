package project

import (
	"errors"
	"testing"
)

func TestCreateProjectRequestValidationAndDefaultBranch(t *testing.T) {
	tests := []struct {
		name    string
		request CreateProjectRequest
		want    error
	}{
		{name: "missing name", request: CreateProjectRequest{RepositoryURL: "https://example.invalid/repo.git"}, want: ErrInvalidProjectName},
		{name: "short name", request: CreateProjectRequest{Name: "ab", RepositoryURL: "https://example.invalid/repo.git"}, want: ErrProjectNameTooShort},
		{name: "missing repository", request: CreateProjectRequest{Name: "project"}, want: ErrInvalidRepositoryURL},
		{name: "valid defaults branch", request: CreateProjectRequest{Name: "project", RepositoryURL: "https://example.invalid/repo.git"}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := tt.request.Validate()
			if !errors.Is(err, tt.want) {
				t.Fatalf("Validate() error = %v, want %v", err, tt.want)
			}
			if tt.want == nil && tt.request.Branch != "main" {
				t.Fatalf("default branch = %q, want main", tt.request.Branch)
			}
		})
	}
}

func TestUpdateProjectRequestValidation(t *testing.T) {
	for _, tt := range []struct {
		name  string
		input UpdateProjectRequest
		want  error
	}{
		{name: "empty name preserves existing name"},
		{name: "short name", input: UpdateProjectRequest{Name: "ab"}, want: ErrProjectNameTooShort},
		{name: "valid name", input: UpdateProjectRequest{Name: "new name"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if err := tt.input.Validate(); !errors.Is(err, tt.want) {
				t.Fatalf("Validate() error = %v, want %v", err, tt.want)
			}
		})
	}
}
