package git

import (
	"context"
	"fmt"
	"log"

	"github.com/go-git/go-git/v5"
)

// Service handles Git operations
type Service struct{}

// NewService creates a new Git service
func NewService() *Service {
	return &Service{}
}

// CloneOptions represents options for cloning a repository
type CloneOptions struct {
	URL       string
	Branch    string
	CommitSHA string
	Depth     int
	MaxBytes  int64
	ProxyURL  string
}

// Clone clones a repository to the specified path
func (s *Service) Clone(ctx context.Context, workspacePath string, opts CloneOptions) (*RepositoryInfo, error) {
	log.Printf("Cloning repository %s to %s", safeRepositoryURL(opts.URL), workspacePath)
	repo, err := ClonePublicHTTPS(ctx, workspacePath, opts)
	if err != nil {
		return nil, fmt.Errorf("failed to clone repository: %w", err)
	}
	info, err := s.GetInfo(repo)
	if err != nil {
		return nil, fmt.Errorf("failed to get repository info: %w", err)
	}

	log.Printf("Successfully cloned repository: %s (commit: %s)", safeRepositoryURL(opts.URL), info.CommitSHA)
	return info, nil
}

// RepositoryInfo contains information about a cloned repository
type RepositoryInfo struct {
	CommitSHA     string
	CommitMessage string
	CommitAuthor  string
	Branch        string
}

// GetInfo extracts information from a repository
func (s *Service) GetInfo(repo *git.Repository) (*RepositoryInfo, error) {
	// Get HEAD reference
	head, err := repo.Head()
	if err != nil {
		return nil, fmt.Errorf("failed to get HEAD: %w", err)
	}

	// Get commit object
	commit, err := repo.CommitObject(head.Hash())
	if err != nil {
		return nil, fmt.Errorf("failed to get commit: %w", err)
	}

	info := &RepositoryInfo{
		CommitSHA:     commit.Hash.String(),
		CommitMessage: commit.Message,
		CommitAuthor:  commit.Author.Name,
		Branch:        head.Name().Short(),
	}

	return info, nil
}

// ValidateURL checks a repository URL against the public HTTPS clone policy.
func (s *Service) ValidateURL(repositoryURL string) error {
	return ValidatePublicHTTPSURL(repositoryURL)
}
