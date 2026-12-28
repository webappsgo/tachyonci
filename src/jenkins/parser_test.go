package jenkins

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseAndConvertJobConfig(t *testing.T) {
	input := []byte(`<project>
<description>  Build TachyonCI
Imported from Jenkins  </description>
<disabled>true</disabled>
<scm class="hudson.plugins.git.GitSCM"><userRemoteConfigs><hudson.plugins.git.UserRemoteConfig><url>https://example.invalid/repo.git</url></hudson.plugins.git.UserRemoteConfig></userRemoteConfigs><branches><hudson.plugins.git.BranchSpec><name>*/main</name></hudson.plugins.git.BranchSpec></branches></scm>
<triggers><hudson.triggers.SCMTrigger/><hudson.triggers.TimerTrigger/></triggers>
<builders><hudson.tasks.Shell><command>go test ./...</command></hudson.tasks.Shell><hudson.tasks.Maven><pom>service/pom.xml</pom><goals>verify</goals></hudson.tasks.Maven><hudson.tasks.Ant/><hudson.plugins.gradle.Gradle/></builders>
<properties><hudson.model.ParametersDefinitionProperty><parameterDefinitions><hudson.model.StringParameterDefinition><name>BRANCH</name><defaultValue>main</defaultValue></hudson.model.StringParameterDefinition></parameterDefinitions></hudson.model.ParametersDefinitionProperty></properties>
<publishers><hudson.tasks.ArtifactArchiver><artifacts>dist/*.zip, reports/*.xml</artifacts></hudson.tasks.ArtifactArchiver></publishers>
</project>`)
	config, err := ParseJobConfig(input)
	if err != nil {
		t.Fatalf("ParseJobConfig() error = %v", err)
	}
	project := config.ConvertToTachyonCI()
	if project.Name != "Build TachyonCI" || project.Enabled {
		t.Fatalf("converted identity = (%q, %v)", project.Name, project.Enabled)
	}
	if project.RepositoryURL != "https://example.invalid/repo.git" || project.Branch != "main" {
		t.Fatalf("converted repository = (%q, %q)", project.RepositoryURL, project.Branch)
	}
	wantCommands := []string{"go test ./...", "mvn -f service/pom.xml verify", "ant build", "gradle build"}
	if !reflect.DeepEqual(project.BuildCommands, wantCommands) {
		t.Fatalf("BuildCommands = %#v, want %#v", project.BuildCommands, wantCommands)
	}
	if !reflect.DeepEqual(project.Triggers, []string{"scm", "schedule"}) {
		t.Fatalf("Triggers = %#v", project.Triggers)
	}
	if project.Parameters["BRANCH"] != "main" {
		t.Fatalf("BRANCH parameter = %q, want main", project.Parameters["BRANCH"])
	}
	if !reflect.DeepEqual(project.Artifacts, []string{"dist/*.zip", "reports/*.xml"}) {
		t.Fatalf("Artifacts = %#v", project.Artifacts)
	}
}

func TestParseJobConfigRejectsMalformedXML(t *testing.T) {
	if _, err := ParseJobConfig([]byte("<project>")); err == nil {
		t.Fatal("ParseJobConfig() accepted malformed XML")
	}
}

func TestParseJenkinsfileStagesAndConvertCommands(t *testing.T) {
	input := `pipeline {
  agent { docker { image 'golang:1.24' } }
  stages {
    stage('Test') {
      steps {
        sh 'go test ./...'
        sh(script: 'go vet ./...')
      }
    }
    stage("Package") {
      steps {
        sh "make package"
      }
    }
  }
}`
	parsed, err := ParseJenkinsfile(input)
	if err != nil {
		t.Fatalf("ParseJenkinsfile() error = %v", err)
	}
	if parsed.Agent != "docker" || len(parsed.Stages) != 2 || parsed.Stages[0].Name != "Test" || !reflect.DeepEqual(parsed.Stages[0].Steps, []Step{{Type: "sh", Content: "go test ./..."}, {Type: "sh", Content: "go vet ./..."}}) {
		t.Fatalf("ParseJenkinsfile() result = %+v", parsed)
	}
	converted := parsed.ConvertToTachyonCI()
	stages, ok := converted["stages"].([]map[string]interface{})
	if !ok || len(stages) != 2 {
		t.Fatalf("ConvertToTachyonCI() stages = %#v", converted["stages"])
	}
	jobs := stages[0]["jobs"].([]map[string]interface{})
	if got := jobs[0]["commands"].([]string); !reflect.DeepEqual(got, []string{"go test ./...", "go vet ./..."}) {
		t.Fatalf("converted stage commands = %#v", got)
	}
}

func TestJenkinsConversionDefaultsAndNameTruncation(t *testing.T) {
	project := (&JobConfig{}).ConvertToTachyonCI()
	if project.Name != "Imported Job" || !project.Enabled || !reflect.DeepEqual(project.Triggers, []string{"manual"}) {
		t.Fatalf("empty job conversion = %+v", project)
	}
	if got := extractJobName("   \nsecond line"); got != "Imported Job" {
		t.Fatalf("blank description first line = %q", got)
	}
	if got := extractJobName(strings.Repeat("x", 55)); len(got) != 50 {
		t.Fatalf("long job name length = %d, want 50", len(got))
	}
}
