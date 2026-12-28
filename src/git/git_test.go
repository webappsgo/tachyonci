package git

import (
	"context"
	"os"
	"path/filepath"
	"testing"
	"time"

	goGit "github.com/go-git/go-git/v5"
	"github.com/go-git/go-git/v5/plumbing/object"
)

func TestValidateURLEnforcesPublicHTTPSPolicy(t *testing.T) {
	service := NewService()
	for _, input := range []string{"", "git@host", "git@example.test:owner/repository", "http://example.test/repository", "https://127.0.0.1/repository"} {
		if err := service.ValidateURL(input); err == nil {
			t.Errorf("ValidateURL(%q) accepted invalid input", input)
		}
	}
	for _, input := range []string{"https://example.test/repository", "https://github.com/owner/repository.git"} {
		if err := service.ValidateURL(input); err != nil {
			t.Errorf("ValidateURL(%q) error = %v", input, err)
		}
	}
}

func TestServiceCloneRejectsLocalRepositoryURL(t *testing.T) {
	workspace := filepath.Join(t.TempDir(), "checkout")
	if _, err := NewService().Clone(context.Background(), workspace, CloneOptions{URL: "file:///tmp/repository"}); err == nil {
		t.Fatal("Clone(file URL) succeeded, want rejection")
	}
	if _, err := os.Stat(workspace); !os.IsNotExist(err) {
		t.Fatalf("Clone(file URL) created workspace: stat error = %v", err)
	}
}

func TestGetInfoReturnsCommitAndBranchMetadata(t *testing.T) {
	source := filepath.Join(t.TempDir(), "source")
	repo, err := goGit.PlainInit(source, false)
	if err != nil {
		t.Fatalf("PlainInit() error = %v", err)
	}
	if err := os.WriteFile(filepath.Join(source, "README.md"), []byte("local repository fixture\n"), 0o600); err != nil {
		t.Fatalf("write source file: %v", err)
	}
	worktree, err := repo.Worktree()
	if err != nil {
		t.Fatalf("Worktree() error = %v", err)
	}
	if _, err := worktree.Add("README.md"); err != nil {
		t.Fatalf("Add() error = %v", err)
	}
	commitTime := time.Date(2025, time.January, 2, 3, 4, 5, 0, time.UTC)
	commitHash, err := worktree.Commit("fixture commit", &goGit.CommitOptions{Author: &object.Signature{Name: "Test Author", Email: "author@example.test", When: commitTime}})
	if err != nil {
		t.Fatalf("Commit() error = %v", err)
	}
	sourceHead, err := repo.Head()
	if err != nil {
		t.Fatalf("source Head() error = %v", err)
	}

	info, err := NewService().GetInfo(repo)
	if err != nil {
		t.Fatalf("GetInfo() error = %v", err)
	}
	if info.CommitSHA != commitHash.String() || info.CommitAuthor != "Test Author" || info.Branch != sourceHead.Name().Short() || info.CommitMessage != "fixture commit" {
		t.Fatalf("GetInfo() metadata = %+v", info)
	}
}
