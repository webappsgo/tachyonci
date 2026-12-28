package pipeline

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"

	jenkinsfile "github.com/webappsgo/tachyonci/src/jenkins"
	"gopkg.in/yaml.v3"
)

// PipelineFormat represents the detected CI/CD format
type PipelineFormat string

const (
	FormatJenkinsfile        PipelineFormat = "jenkinsfile"
	FormatGitHubActions      PipelineFormat = "github-actions"
	FormatGitLabCI           PipelineFormat = "gitlab-ci"
	FormatCircleCI           PipelineFormat = "circleci"
	FormatTravisCI           PipelineFormat = "travis-ci"
	FormatAzurePipelines     PipelineFormat = "azure-pipelines"
	FormatBitbucketPipelines PipelineFormat = "bitbucket-pipelines"
	FormatDroneCI            PipelineFormat = "drone-ci"
	FormatBuildkite          PipelineFormat = "buildkite"
	FormatTachyonCI          PipelineFormat = "tachyonci"
	FormatUnknown            PipelineFormat = "unknown"
)

// Pipeline represents the internal pipeline format
type Pipeline struct {
	Version     string            `json:"version"`
	Environment map[string]string `json:"environment"`
	Secrets     []string          `json:"secrets"`
	Stages      []Stage           `json:"stages"`
}

// GitHubWorkflow holds a parsed workflow and the stable repository-relative
// filename used to address it through the pipeline API.
type GitHubWorkflow struct {
	ID       string
	Pipeline *Pipeline
}

// Stage represents a pipeline stage
type Stage struct {
	Name      string   `json:"name"`
	Parallel  bool     `json:"parallel"`
	Jobs      []Job    `json:"jobs"`
	When      string   `json:"when,omitempty"`
	DependsOn []string `json:"depends_on,omitempty"`
}

// Job represents a job within a stage
type Job struct {
	Name        string            `json:"name"`
	Container   string            `json:"container,omitempty"`
	Commands    []string          `json:"commands"`
	Environment map[string]string `json:"environment,omitempty"`
	Artifacts   []Artifact        `json:"artifacts,omitempty"`
	Cache       []string          `json:"cache,omitempty"`
	Services    []Service         `json:"services,omitempty"`
}

// Artifact represents a build artifact
type Artifact struct {
	Path string `json:"path"`
	Name string `json:"name"`
}

// Service represents a sidecar service
type Service struct {
	Name  string            `json:"name"`
	Image string            `json:"image"`
	Env   map[string]string `json:"env,omitempty"`
}

// Parser handles pipeline detection and parsing
type Parser struct{}

// NewParser creates a new pipeline parser
func NewParser() *Parser {
	return &Parser{}
}

// DetectFormat detects the CI/CD format in a repository
func (p *Parser) DetectFormat(repoPath string) PipelineFormat {
	checks := []struct {
		path   string
		format PipelineFormat
		dir    bool
	}{
		{"Jenkinsfile", FormatJenkinsfile, false},
		{".github/workflows", FormatGitHubActions, true},
		{".gitlab-ci.yml", FormatGitLabCI, false},
		{".circleci/config.yml", FormatCircleCI, false},
		{".travis.yml", FormatTravisCI, false},
		{"azure-pipelines.yml", FormatAzurePipelines, false},
		{"bitbucket-pipelines.yml", FormatBitbucketPipelines, false},
		{".drone.yml", FormatDroneCI, false},
		{"buildkite.yml", FormatBuildkite, false},
		{".buildkite/pipeline.yml", FormatBuildkite, false},
	}

	for _, check := range checks {
		_, info, err := repoPathInfo(repoPath, check.path)
		if err == nil && (check.dir && info.IsDir() || !check.dir && info.Mode().IsRegular()) {
			return check.format
		}
	}

	return FormatUnknown
}

// Parse parses a pipeline file and converts it to the internal format
func (p *Parser) Parse(repoPath string) (*Pipeline, error) {
	format := p.DetectFormat(repoPath)

	switch format {
	case FormatJenkinsfile:
		return p.parseJenkinsfile(repoPath)
	case FormatGitHubActions:
		return p.parseGitHubActions(repoPath)
	case FormatGitLabCI:
		return p.parseGitLabCI(repoPath)
	case FormatCircleCI:
		return p.parseCircleCI(repoPath)
	case FormatTravisCI:
		return p.parseTravisCI(repoPath)
	case FormatAzurePipelines:
		return p.parseAzurePipelines(repoPath)
	case FormatBitbucketPipelines:
		return p.parseBitbucketPipelines(repoPath)
	case FormatDroneCI:
		return p.parseDroneCI(repoPath)
	case FormatBuildkite:
		return p.parseBuildkite(repoPath)
	default:
		return nil, fmt.Errorf("no supported pipeline format detected")
	}
}

// parseJenkinsfile converts supported Jenkins declarative syntax to a pipeline.
func (p *Parser) parseJenkinsfile(repoPath string) (*Pipeline, error) {
	data, err := readRepoFile(repoPath, "Jenkinsfile")
	if err != nil {
		return nil, err
	}

	parsed, err := jenkinsfile.ParseJenkinsfile(string(data))
	if err != nil {
		return nil, fmt.Errorf("parse Jenkinsfile: %w", err)
	}
	if len(parsed.Stages) == 0 {
		return nil, fmt.Errorf("jenkinsfile contains no supported stages")
	}
	encoded, err := json.Marshal(parsed.ConvertToTachyonCI())
	if err != nil {
		return nil, fmt.Errorf("convert Jenkinsfile pipeline: %w", err)
	}
	var pipeline Pipeline
	if err := json.Unmarshal(encoded, &pipeline); err != nil {
		return nil, fmt.Errorf("decode converted Jenkinsfile pipeline: %w", err)
	}
	return &pipeline, nil
}

// parseGitHubActions parses GitHub Actions workflows
func (p *Parser) parseGitHubActions(repoPath string) (*Pipeline, error) {
	workflows, err := p.GitHubActionsWorkflows(repoPath)
	if err != nil {
		return nil, err
	}
	if len(workflows) == 0 {
		return nil, fmt.Errorf("no workflow files found")
	}
	return workflows[0].Pipeline, nil
}

// IsGitHubActionsWorkflowID reports whether id is a single workflow filename
// that can be used as a pipeline detail identifier.
func IsGitHubActionsWorkflowID(id string) bool {
	if id == "" || filepath.Base(id) != id || strings.ContainsAny(id, `/\\`) || strings.ContainsRune(id, '\x00') {
		return false
	}
	extension := strings.ToLower(filepath.Ext(id))
	return extension == ".yml" || extension == ".yaml"
}

// GitHubActionsWorkflows reads each regular workflow file in sorted filename
// order. Symlinks and non-files are ignored so repository-controlled links
// cannot make the server read outside the cloned repository.
func (p *Parser) GitHubActionsWorkflows(repoPath string) ([]GitHubWorkflow, error) {
	workflowsDir, err := githubWorkflowsDirectory(repoPath)
	if err != nil {
		return nil, err
	}
	entries, err := os.ReadDir(workflowsDir)
	if err != nil {
		return nil, err
	}
	workflows := make([]GitHubWorkflow, 0, len(entries))
	for _, entry := range entries {
		id := entry.Name()
		if entry.IsDir() || !IsGitHubActionsWorkflowID(id) {
			continue
		}
		info, err := os.Lstat(filepath.Join(workflowsDir, id))
		if err != nil {
			return nil, fmt.Errorf("inspect workflow %q: %w", id, err)
		}
		if !info.Mode().IsRegular() {
			continue
		}
		definition, err := p.parseGitHubActionsFile(filepath.Join(workflowsDir, id))
		if err != nil {
			return nil, fmt.Errorf("parse workflow %q: %w", id, err)
		}
		workflows = append(workflows, GitHubWorkflow{ID: id, Pipeline: definition})
	}
	sort.Slice(workflows, func(i, j int) bool { return workflows[i].ID < workflows[j].ID })
	return workflows, nil
}

// ParseGitHubActionsWorkflow reads one workflow by its stable filename ID.
func (p *Parser) ParseGitHubActionsWorkflow(repoPath, id string) (*Pipeline, error) {
	if !IsGitHubActionsWorkflowID(id) {
		return nil, fmt.Errorf("invalid GitHub Actions workflow ID")
	}
	workflowsDir, err := githubWorkflowsDirectory(repoPath)
	if err != nil {
		return nil, err
	}
	workflowPath := filepath.Join(workflowsDir, id)
	info, err := os.Lstat(workflowPath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, os.ErrNotExist
	}
	return p.parseGitHubActionsFile(workflowPath)
}

func githubWorkflowsDirectory(repoPath string) (string, error) {
	githubDir := filepath.Join(repoPath, ".github")
	workflowsDir := filepath.Join(githubDir, "workflows")
	for _, dir := range []string{githubDir, workflowsDir} {
		info, err := os.Lstat(dir)
		if err != nil {
			return "", err
		}
		if !info.IsDir() {
			return "", fmt.Errorf("workflow path is not a directory")
		}
	}
	return workflowsDir, nil
}

func (p *Parser) parseGitHubActionsFile(filePath string) (*Pipeline, error) {
	data, err := os.ReadFile(filePath)
	if err != nil {
		return nil, err
	}

	var ghWorkflow map[string]interface{}
	if err := yaml.Unmarshal(data, &ghWorkflow); err != nil {
		return nil, err
	}

	pipeline := &Pipeline{
		Version:     "1.0",
		Environment: make(map[string]string),
		Stages:      []Stage{},
	}

	// Extract jobs
	if jobs, ok := ghWorkflow["jobs"].(map[string]interface{}); ok {
		jobNames := make([]string, 0, len(jobs))
		for jobName := range jobs {
			jobNames = append(jobNames, jobName)
		}
		sort.Strings(jobNames)
		for _, jobName := range jobNames {
			jobData := jobs[jobName]
			job := p.convertGitHubActionsJob(jobName, jobData)
			stage := Stage{
				Name:     jobName,
				Parallel: false,
				Jobs:     []Job{job},
			}
			pipeline.Stages = append(pipeline.Stages, stage)
		}
	}

	return pipeline, nil
}

func (p *Parser) convertGitHubActionsJob(name string, data interface{}) Job {
	job := Job{
		Name:        name,
		Commands:    []string{},
		Environment: make(map[string]string),
	}

	jobMap, ok := data.(map[string]interface{})
	if !ok {
		return job
	}

	// Extract container
	if runsOn, ok := jobMap["runs-on"].(string); ok {
		job.Container = p.mapGitHubRunsOnToContainer(runsOn)
	}

	// Extract steps
	if steps, ok := jobMap["steps"].([]interface{}); ok {
		for _, step := range steps {
			if stepMap, ok := step.(map[string]interface{}); ok {
				if run, ok := stepMap["run"].(string); ok {
					job.Commands = append(job.Commands, run)
				}
			}
		}
	}

	return job
}

func (p *Parser) mapGitHubRunsOnToContainer(runsOn string) string {
	mapping := map[string]string{
		"ubuntu-latest":  "ubuntu:22.04",
		"ubuntu-22.04":   "ubuntu:22.04",
		"ubuntu-20.04":   "ubuntu:20.04",
		"macos-latest":   "",
		"windows-latest": "",
	}

	if container, ok := mapping[runsOn]; ok {
		return container
	}
	return "ubuntu:22.04"
}

// parseGitLabCI parses GitLab CI configuration
func (p *Parser) parseGitLabCI(repoPath string) (*Pipeline, error) {
	data, err := readRepoFile(repoPath, ".gitlab-ci.yml")
	if err != nil {
		return nil, err
	}

	var gitlabCI map[string]interface{}
	if err := yaml.Unmarshal(data, &gitlabCI); err != nil {
		return nil, err
	}

	pipeline := &Pipeline{
		Version:     "1.0",
		Environment: make(map[string]string),
		Stages:      []Stage{},
	}

	// Extract stages
	stagesRaw, hasStages := gitlabCI["stages"]
	if hasStages {
		if stagesList, ok := stagesRaw.([]interface{}); ok {
			for _, stageName := range stagesList {
				if name, ok := stageName.(string); ok {
					stage := Stage{
						Name:     name,
						Parallel: true,
						Jobs:     []Job{},
					}
					pipeline.Stages = append(pipeline.Stages, stage)
				}
			}
		}
	}

	// Extract jobs
	for key, value := range gitlabCI {
		if key == "stages" || key == "variables" || key == "image" || strings.HasPrefix(key, ".") {
			continue
		}

		if jobData, ok := value.(map[string]interface{}); ok {
			job := p.convertGitLabCIJob(key, jobData)

			// Add to appropriate stage
			stageName := "build"
			if stg, ok := jobData["stage"].(string); ok {
				stageName = stg
			}

			// Find or create stage
			stageIndex := -1
			for i, stage := range pipeline.Stages {
				if stage.Name == stageName {
					stageIndex = i
					break
				}
			}

			if stageIndex == -1 {
				pipeline.Stages = append(pipeline.Stages, Stage{
					Name:     stageName,
					Parallel: true,
					Jobs:     []Job{job},
				})
			} else {
				pipeline.Stages[stageIndex].Jobs = append(pipeline.Stages[stageIndex].Jobs, job)
			}
		}
	}

	return pipeline, nil
}

func (p *Parser) convertGitLabCIJob(name string, data map[string]interface{}) Job {
	job := Job{
		Name:        name,
		Commands:    []string{},
		Environment: make(map[string]string),
	}

	// Extract image
	if image, ok := data["image"].(string); ok {
		job.Container = image
	}

	// Extract script
	if script, ok := data["script"].([]interface{}); ok {
		for _, cmd := range script {
			if cmdStr, ok := cmd.(string); ok {
				job.Commands = append(job.Commands, cmdStr)
			}
		}
	}

	return job
}

// parseCircleCI parses CircleCI configuration
func (p *Parser) parseCircleCI(repoPath string) (*Pipeline, error) {
	data, err := readRepoFile(repoPath, filepath.Join(".circleci", "config.yml"))
	if err != nil {
		return nil, err
	}

	var circleCI map[string]interface{}
	if err := yaml.Unmarshal(data, &circleCI); err != nil {
		return nil, err
	}

	pipeline := &Pipeline{
		Version:     "1.0",
		Environment: make(map[string]string),
		Stages:      []Stage{},
	}

	// Extract jobs
	if jobs, ok := circleCI["jobs"].(map[string]interface{}); ok {
		for jobName, jobData := range jobs {
			job := p.convertCircleCIJob(jobName, jobData)
			stage := Stage{
				Name:     jobName,
				Parallel: false,
				Jobs:     []Job{job},
			}
			pipeline.Stages = append(pipeline.Stages, stage)
		}
	}

	return pipeline, nil
}

func (p *Parser) convertCircleCIJob(name string, data interface{}) Job {
	job := Job{
		Name:        name,
		Commands:    []string{},
		Environment: make(map[string]string),
	}

	jobMap, ok := data.(map[string]interface{})
	if !ok {
		return job
	}

	// Extract docker image
	if docker, ok := jobMap["docker"].([]interface{}); ok && len(docker) > 0 {
		if dockerMap, ok := docker[0].(map[string]interface{}); ok {
			if image, ok := dockerMap["image"].(string); ok {
				job.Container = image
			}
		}
	}

	// Extract steps
	if steps, ok := jobMap["steps"].([]interface{}); ok {
		for _, step := range steps {
			if stepMap, ok := step.(map[string]interface{}); ok {
				if run, ok := stepMap["run"].(string); ok {
					job.Commands = append(job.Commands, run)
				} else if runMap, ok := stepMap["run"].(map[string]interface{}); ok {
					if cmd, ok := runMap["command"].(string); ok {
						job.Commands = append(job.Commands, cmd)
					}
				}
			}
		}
	}

	return job
}

// parseTravisCI parses Travis CI configuration
func (p *Parser) parseTravisCI(repoPath string) (*Pipeline, error) {
	data, err := readRepoFile(repoPath, ".travis.yml")
	if err != nil {
		return nil, err
	}

	var travisCI map[string]interface{}
	if err := yaml.Unmarshal(data, &travisCI); err != nil {
		return nil, err
	}

	pipeline := &Pipeline{
		Version:     "1.0",
		Environment: make(map[string]string),
		Stages:      []Stage{},
	}

	// Build job
	job := Job{
		Name:        "build",
		Commands:    []string{},
		Environment: make(map[string]string),
	}

	// Extract language for container
	if lang, ok := travisCI["language"].(string); ok {
		job.Container = p.mapTravisLanguageToContainer(lang)
	}

	// Extract script
	if script, ok := travisCI["script"].([]interface{}); ok {
		for _, cmd := range script {
			if cmdStr, ok := cmd.(string); ok {
				job.Commands = append(job.Commands, cmdStr)
			}
		}
	} else if script, ok := travisCI["script"].(string); ok {
		job.Commands = append(job.Commands, script)
	}

	stage := Stage{
		Name:     "build",
		Parallel: false,
		Jobs:     []Job{job},
	}
	pipeline.Stages = append(pipeline.Stages, stage)

	return pipeline, nil
}

func (p *Parser) mapTravisLanguageToContainer(lang string) string {
	mapping := map[string]string{
		"node_js": "node:18-alpine",
		"python":  "python:3.11-slim",
		"ruby":    "ruby:3.2-alpine",
		"go":      "golang:1.21-alpine",
		"java":    "maven:3.9-eclipse-temurin-17",
	}

	if container, ok := mapping[lang]; ok {
		return container
	}
	return "ubuntu:22.04"
}

// parseAzurePipelines parses Azure Pipelines configuration
func (p *Parser) parseAzurePipelines(repoPath string) (*Pipeline, error) {
	data, err := readRepoFile(repoPath, "azure-pipelines.yml")
	if err != nil {
		return nil, err
	}

	var azureCI map[string]interface{}
	if err := yaml.Unmarshal(data, &azureCI); err != nil {
		return nil, err
	}

	pipeline := &Pipeline{
		Version:     "1.0",
		Environment: make(map[string]string),
		Stages:      []Stage{},
	}

	// Extract stages
	if stages, ok := azureCI["stages"].([]interface{}); ok {
		for _, stageData := range stages {
			if stageMap, ok := stageData.(map[string]interface{}); ok {
				stage := p.convertAzureStage(stageMap)
				pipeline.Stages = append(pipeline.Stages, stage)
			}
		}
	}

	return pipeline, nil
}

func (p *Parser) convertAzureStage(data map[string]interface{}) Stage {
	stage := Stage{
		Name:     "build",
		Parallel: false,
		Jobs:     []Job{},
	}

	if name, ok := data["stage"].(string); ok {
		stage.Name = name
	}

	if jobs, ok := data["jobs"].([]interface{}); ok {
		for _, jobData := range jobs {
			if jobMap, ok := jobData.(map[string]interface{}); ok {
				job := p.convertAzureJob(jobMap)
				stage.Jobs = append(stage.Jobs, job)
			}
		}
	}

	return stage
}

func (p *Parser) convertAzureJob(data map[string]interface{}) Job {
	job := Job{
		Name:        "job",
		Commands:    []string{},
		Environment: make(map[string]string),
	}

	if name, ok := data["job"].(string); ok {
		job.Name = name
	}

	if steps, ok := data["steps"].([]interface{}); ok {
		for _, step := range steps {
			if stepMap, ok := step.(map[string]interface{}); ok {
				if script, ok := stepMap["script"].(string); ok {
					job.Commands = append(job.Commands, script)
				}
			}
		}
	}

	return job
}

// parseBitbucketPipelines parses Bitbucket Pipelines configuration
func (p *Parser) parseBitbucketPipelines(repoPath string) (*Pipeline, error) {
	data, err := readRepoFile(repoPath, "bitbucket-pipelines.yml")
	if err != nil {
		return nil, err
	}

	var bitbucket map[string]interface{}
	if err := yaml.Unmarshal(data, &bitbucket); err != nil {
		return nil, err
	}

	pipeline := &Pipeline{
		Version:     "1.0",
		Environment: make(map[string]string),
		Stages:      []Stage{},
	}

	// Extract default pipeline
	if pipelines, ok := bitbucket["pipelines"].(map[string]interface{}); ok {
		if defaultPipeline, ok := pipelines["default"].([]interface{}); ok {
			for i, stepData := range defaultPipeline {
				if stepMap, ok := stepData.(map[string]interface{}); ok {
					job := p.convertBitbucketStep(stepMap)
					stage := Stage{
						Name:     fmt.Sprintf("step-%d", i+1),
						Parallel: false,
						Jobs:     []Job{job},
					}
					pipeline.Stages = append(pipeline.Stages, stage)
				}
			}
		}
	}

	return pipeline, nil
}

func (p *Parser) convertBitbucketStep(data map[string]interface{}) Job {
	job := Job{
		Name:        "step",
		Commands:    []string{},
		Environment: make(map[string]string),
	}

	if step, ok := data["step"].(map[string]interface{}); ok {
		if name, ok := step["name"].(string); ok {
			job.Name = name
		}

		if script, ok := step["script"].([]interface{}); ok {
			for _, cmd := range script {
				if cmdStr, ok := cmd.(string); ok {
					job.Commands = append(job.Commands, cmdStr)
				}
			}
		}
	}

	return job
}

// parseDroneCI parses Drone CI configuration
func (p *Parser) parseDroneCI(repoPath string) (*Pipeline, error) {
	data, err := readRepoFile(repoPath, ".drone.yml")
	if err != nil {
		return nil, err
	}

	var drone map[string]interface{}
	if err := yaml.Unmarshal(data, &drone); err != nil {
		return nil, err
	}

	pipeline := &Pipeline{
		Version:     "1.0",
		Environment: make(map[string]string),
		Stages:      []Stage{},
	}

	// Extract steps
	if steps, ok := drone["steps"].([]interface{}); ok {
		for _, stepData := range steps {
			if stepMap, ok := stepData.(map[string]interface{}); ok {
				job := p.convertDroneStep(stepMap)
				stage := Stage{
					Name:     job.Name,
					Parallel: false,
					Jobs:     []Job{job},
				}
				pipeline.Stages = append(pipeline.Stages, stage)
			}
		}
	}

	return pipeline, nil
}

func (p *Parser) convertDroneStep(data map[string]interface{}) Job {
	job := Job{
		Name:        "step",
		Commands:    []string{},
		Environment: make(map[string]string),
	}

	if name, ok := data["name"].(string); ok {
		job.Name = name
	}

	if image, ok := data["image"].(string); ok {
		job.Container = image
	}

	if commands, ok := data["commands"].([]interface{}); ok {
		for _, cmd := range commands {
			if cmdStr, ok := cmd.(string); ok {
				job.Commands = append(job.Commands, cmdStr)
			}
		}
	}

	return job
}

// parseBuildkite parses Buildkite configuration
func (p *Parser) parseBuildkite(repoPath string) (*Pipeline, error) {
	data, err := readRepoFile(repoPath, "buildkite.yml")
	if err != nil {
		// Try .buildkite/pipeline.yml
		data, err = readRepoFile(repoPath, filepath.Join(".buildkite", "pipeline.yml"))
		if err != nil {
			return nil, err
		}
	}

	var buildkite map[string]interface{}
	if err := yaml.Unmarshal(data, &buildkite); err != nil {
		return nil, err
	}

	pipeline := &Pipeline{
		Version:     "1.0",
		Environment: make(map[string]string),
		Stages:      []Stage{},
	}

	// Extract steps
	if steps, ok := buildkite["steps"].([]interface{}); ok {
		for _, stepData := range steps {
			if stepMap, ok := stepData.(map[string]interface{}); ok {
				job := p.convertBuildkiteStep(stepMap)
				stage := Stage{
					Name:     job.Name,
					Parallel: false,
					Jobs:     []Job{job},
				}
				pipeline.Stages = append(pipeline.Stages, stage)
			}
		}
	}

	return pipeline, nil
}

func readRepoFile(repoPath, relativePath string) ([]byte, error) {
	filePath, info, err := repoPathInfo(repoPath, relativePath)
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("pipeline configuration is not a regular file")
	}
	return os.ReadFile(filePath)
}

func repoPathInfo(repoPath, relativePath string) (string, os.FileInfo, error) {
	root, err := filepath.Abs(repoPath)
	if err != nil {
		return "", nil, err
	}
	rootInfo, err := os.Lstat(root)
	if err != nil {
		return "", nil, err
	}
	if rootInfo.Mode()&os.ModeSymlink != 0 || !rootInfo.IsDir() {
		return "", nil, fmt.Errorf("repository root is not a regular directory")
	}
	cleanPath := filepath.Clean(relativePath)
	if cleanPath == "." || filepath.IsAbs(cleanPath) || cleanPath == ".." || strings.HasPrefix(cleanPath, ".."+string(filepath.Separator)) {
		return "", nil, fmt.Errorf("pipeline path escapes repository root")
	}
	current := root
	parts := strings.Split(cleanPath, string(filepath.Separator))
	var info os.FileInfo
	for index, part := range parts {
		current = filepath.Join(current, part)
		info, err = os.Lstat(current)
		if err != nil {
			return "", nil, err
		}
		if info.Mode()&os.ModeSymlink != 0 {
			return "", nil, fmt.Errorf("pipeline path contains a symbolic link")
		}
		if index < len(parts)-1 && !info.IsDir() {
			return "", nil, fmt.Errorf("pipeline path parent is not a directory")
		}
	}
	return current, info, nil
}

func (p *Parser) convertBuildkiteStep(data map[string]interface{}) Job {
	job := Job{
		Name:        "step",
		Commands:    []string{},
		Environment: make(map[string]string),
	}

	if label, ok := data["label"].(string); ok {
		job.Name = label
	}

	if command, ok := data["command"].(string); ok {
		job.Commands = append(job.Commands, command)
	} else if commands, ok := data["command"].([]interface{}); ok {
		for _, cmd := range commands {
			if cmdStr, ok := cmd.(string); ok {
				job.Commands = append(job.Commands, cmdStr)
			}
		}
	}

	return job
}

// ToJSON converts a pipeline to JSON
func (p *Pipeline) ToJSON() (string, error) {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return "", err
	}
	return string(data), nil
}

// ToYAML converts a pipeline to YAML
func (p *Pipeline) ToYAML() (string, error) {
	data, err := yaml.Marshal(p)
	if err != nil {
		return "", err
	}
	return string(data), nil
}
