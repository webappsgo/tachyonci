package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/webappsgo/tachyonci/src/apiresponse"
	artifacts "github.com/webappsgo/tachyonci/src/artifact"
	builds "github.com/webappsgo/tachyonci/src/build"
	tachyonciGit "github.com/webappsgo/tachyonci/src/git"
	"github.com/webappsgo/tachyonci/src/paths"
	"github.com/webappsgo/tachyonci/src/pipeline"
	projects "github.com/webappsgo/tachyonci/src/project"
	users "github.com/webappsgo/tachyonci/src/user"
)

type pipelineSummary struct {
	ID     string                  `json:"id"`
	Format pipeline.PipelineFormat `json:"format"`
	Name   string                  `json:"name"`
}

type pipelineResponse struct {
	ID         string                  `json:"id"`
	Format     pipeline.PipelineFormat `json:"format"`
	Definition any                     `json:"definition"`
}

type detectedPipeline struct {
	ID         string
	Name       string
	Format     pipeline.PipelineFormat
	Definition *pipeline.Pipeline
}

type artifactMetadata struct {
	ID          int       `json:"id"`
	BuildID     int       `json:"build_id"`
	Name        string    `json:"name"`
	Path        string    `json:"path"`
	Size        int64     `json:"size"`
	ContentType string    `json:"content_type,omitempty"`
	Hash        string    `json:"hash"`
	ExpiresAt   time.Time `json:"expires_at,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

func (s *Server) handleProjectPipelines(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		apiresponse.ErrorWithStatusKey(w, r, http.StatusMethodNotAllowed, "METHOD_NOT_ALLOWED", "errors.method_not_allowed")
		return
	}
	projectID, pipelineID, detail, ok := parseProjectPipelinePath(r.URL.Path)
	if !ok {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.pipeline_not_found")
		return
	}
	project, status, err := s.ownedProject(r.Context(), projectID)
	if err != nil {
		apiresponse.ErrorForStatus(w, status, "project not found")
		return
	}
	if detail && pipelineID != "configured" && pipelineID != "detected" && !pipeline.IsGitHubActionsWorkflowID(pipelineID) {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.pipeline_not_found")
		return
	}
	if len(project.PipelineConfig) > 0 {
		if !detail {
			apiresponse.Success(w, []pipelineSummary{{ID: "configured", Format: pipeline.FormatTachyonCI, Name: project.Name}})
			return
		}
		if pipelineID != "configured" {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.pipeline_not_found")
			return
		}
		if !json.Valid(project.PipelineConfig) {
			apiresponse.ErrorWithStatus(w, http.StatusUnprocessableEntity, "VALIDATION_FAILED", "configured pipeline is invalid")
			return
		}
		apiresponse.Success(w, pipelineResponse{ID: "configured", Format: pipeline.FormatTachyonCI, Definition: json.RawMessage(project.PipelineConfig)})
		return
	}
	if !project.AutoDetect {
		if detail {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.pipeline_not_found")
		} else {
			apiresponse.Success(w, []pipelineSummary{})
		}
		return
	}
	detected, err := s.detectProjectPipelines(r.Context(), project)
	if err != nil {
		apiresponse.ErrorWithStatus(w, http.StatusBadGateway, "SERVER_ERROR", "pipeline source could not be read")
		return
	}
	if len(detected) == 0 {
		if detail {
			apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.pipeline_not_found")
		} else {
			apiresponse.Success(w, []pipelineSummary{})
		}
		return
	}
	if !detail {
		result := make([]pipelineSummary, 0, len(detected))
		for _, item := range detected {
			result = append(result, pipelineSummary{ID: item.ID, Format: item.Format, Name: item.Name})
		}
		apiresponse.Success(w, result)
		return
	}
	for _, item := range detected {
		if item.ID == pipelineID {
			apiresponse.Success(w, pipelineResponse{ID: item.ID, Format: item.Format, Definition: item.Definition})
			return
		}
	}
	apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.pipeline_not_found")
}

func parseProjectPipelinePath(requestPath string) (projectID int, pipelineID string, detail, ok bool) {
	parts := splitPath(requestPath)
	for i := 0; i+2 < len(parts); i++ {
		if parts[i] != "projects" || parts[i+2] != "pipelines" {
			continue
		}
		id, err := strconv.Atoi(parts[i+1])
		if err != nil || id <= 0 {
			return 0, "", false, false
		}
		remaining := parts[i+3:]
		if len(remaining) == 0 {
			return id, "", false, true
		}
		if len(remaining) == 1 {
			return id, remaining[0], true, true
		}
	}
	return 0, "", false, false
}

func (s *Server) detectProjectPipelines(parent context.Context, project *projects.Project) (results []detectedPipeline, returnErr error) {
	workspace, err := paths.NewRunTempDir()
	if err != nil {
		return nil, err
	}
	defer func() {
		if cleanupErr := paths.RemoveRunTempDir(workspace); cleanupErr != nil {
			returnErr = errors.Join(returnErr, fmt.Errorf("remove temporary pipeline detection workspace: %w", cleanupErr))
		}
	}()
	if err := os.Chmod(workspace, 0o700); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	cloneOptions := tachyonciGit.CloneOptions{URL: project.RepositoryURL, Branch: project.Branch, Depth: 1}
	if _, err := tachyonciGit.ClonePublicHTTPS(ctx, workspace, cloneOptions); err != nil {
		return nil, err
	}
	parser := pipeline.NewParser()
	format := parser.DetectFormat(workspace)
	if format == pipeline.FormatUnknown {
		return nil, nil
	}
	if format == pipeline.FormatGitHubActions {
		workflows, err := parser.GitHubActionsWorkflows(workspace)
		if err != nil {
			return nil, err
		}
		detected := make([]detectedPipeline, 0, len(workflows))
		for _, workflow := range workflows {
			detected = append(detected, detectedPipeline{ID: workflow.ID, Name: workflow.ID, Format: format, Definition: workflow.Pipeline})
		}
		return detected, nil
	}
	definition, err := parser.Parse(workspace)
	if err != nil {
		return nil, err
	}
	return []detectedPipeline{{ID: "detected", Name: string(format), Format: format, Definition: definition}}, nil
}

func (s *Server) handleBuildArtifacts(w http.ResponseWriter, r *http.Request) {
	buildID, ok := buildIDFromPath(r.URL.Path)
	if !ok {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.build_not_found")
		return
	}
	if _, status, err := s.ownedBuild(r.Context(), buildID); err != nil {
		apiresponse.ErrorForStatusKey(w, r, status, "errors.build_not_found")
		return
	}
	if s.artifactService == nil {
		apiresponse.ErrorForStatus(w, http.StatusServiceUnavailable, "artifact storage is unavailable")
		return
	}
	items, err := s.artifactService.ListByBuild(r.Context(), buildID)
	if err != nil {
		apiresponse.ErrorForStatus(w, http.StatusInternalServerError, "artifacts could not be listed")
		return
	}
	result := make([]artifactMetadata, 0, len(items))
	for _, item := range items {
		result = append(result, publicArtifactMetadata(item))
	}
	apiresponse.Success(w, result)
}

func (s *Server) handleBuildArtifactDownload(w http.ResponseWriter, r *http.Request, artifactIDValue string) {
	buildID, ok := buildIDFromPath(r.URL.Path)
	if !ok {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.artifact_not_found")
		return
	}
	if _, status, err := s.ownedBuild(r.Context(), buildID); err != nil {
		apiresponse.ErrorForStatusKey(w, r, status, "errors.artifact_not_found")
		return
	}
	artifactID, err := strconv.Atoi(artifactIDValue)
	if err != nil || artifactID <= 0 || s.artifactService == nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.artifact_not_found")
		return
	}
	metadata, data, err := s.artifactService.RetrieveForBuild(r.Context(), artifactID, buildID)
	if err != nil {
		apiresponse.ErrorForStatusKey(w, r, http.StatusNotFound, "errors.artifact_not_found")
		return
	}
	contentType := safeArtifactContentType(metadata.ContentType, metadata.Name)
	filename := path.Base(strings.ReplaceAll(metadata.Name, "\\", "/"))
	disposition := mime.FormatMediaType("attachment", map[string]string{"filename": filename})
	if disposition == "" {
		disposition = `attachment; filename="artifact"`
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Disposition", disposition)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "private, no-store")
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) ownedBuild(ctx context.Context, buildID int) (*builds.Build, int, error) {
	user := users.GetUserFromContext(ctx)
	if user == nil {
		return nil, http.StatusUnauthorized, errors.New("authenticated user is unavailable")
	}
	if s.buildService == nil || s.projectService == nil {
		return nil, http.StatusServiceUnavailable, errors.New("build service is unavailable")
	}
	build, err := s.buildService.GetByID(ctx, buildID)
	if err != nil {
		return nil, http.StatusNotFound, err
	}
	if err := s.projectService.CheckAccess(ctx, build.ProjectID, user.ID); err != nil {
		return nil, http.StatusNotFound, err
	}
	return build, http.StatusOK, nil
}

func (s *Server) ownedProject(ctx context.Context, projectID int) (*projects.Project, int, error) {
	user := users.GetUserFromContext(ctx)
	if user == nil {
		return nil, http.StatusUnauthorized, errors.New("authenticated user is unavailable")
	}
	if s.projectService == nil {
		return nil, http.StatusServiceUnavailable, errors.New("project service is unavailable")
	}
	project, err := s.projectService.GetByID(ctx, projectID)
	if err != nil {
		return nil, http.StatusNotFound, err
	}
	if project.UserID != user.ID {
		return nil, http.StatusNotFound, fmt.Errorf("project %d is not owned by user", projectID)
	}
	return project, http.StatusOK, nil
}

func buildIDFromPath(requestPath string) (int, bool) {
	parts := splitPath(requestPath)
	for i := 0; i+1 < len(parts); i++ {
		if parts[i] != "builds" {
			continue
		}
		id, err := strconv.Atoi(parts[i+1])
		if err == nil && id > 0 {
			return id, true
		}
	}
	return 0, false
}

func splitPath(value string) []string {
	trimmed := strings.Trim(value, "/")
	if trimmed == "" {
		return nil
	}
	return strings.Split(trimmed, "/")
}

func publicArtifactMetadata(value *artifacts.Artifact) artifactMetadata {
	return artifactMetadata{
		ID: value.ID, BuildID: value.BuildID, Name: value.Name, Path: value.Path,
		Size: value.Size, ContentType: value.ContentType, Hash: value.Hash,
		ExpiresAt: value.ExpiresAt, CreatedAt: value.CreatedAt,
	}
}

func safeArtifactContentType(value, filename string) string {
	if parsed, _, err := mime.ParseMediaType(value); err == nil && parsed != "" {
		return parsed
	}
	if guessed := mime.TypeByExtension(filepath.Ext(filename)); guessed != "" {
		if parsed, _, err := mime.ParseMediaType(guessed); err == nil {
			return parsed
		}
	}
	return "application/octet-stream"
}
