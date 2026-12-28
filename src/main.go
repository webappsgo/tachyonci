package main

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/webappsgo/tachyonci/src/app"
	"github.com/webappsgo/tachyonci/src/cli"
	"github.com/webappsgo/tachyonci/src/config"
	"github.com/webappsgo/tachyonci/src/executor"
	"github.com/webappsgo/tachyonci/src/paths"
)

func main() {
	if len(os.Args) == 3 && os.Args[1] == "--internal-build-step" {
		if err := executor.RunInternalBuildStep(os.Args[2]); err != nil {
			fmt.Fprintln(os.Stderr, "restricted build step failed")
			os.Exit(1)
		}
		return
	}
	if len(os.Args) == 2 && os.Args[1] == "--internal-build-proxy" {
		if err := executor.RunBuildEgressProxy(); err != nil {
			fmt.Fprintln(os.Stderr, "build proxy failed")
			os.Exit(1)
		}
		return
	}
	if err := paths.MigrateLegacyInternalName(os.Args[1:]...); err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(os.Args[0]), err)
		os.Exit(78)
	}
	cfg, err := config.Load(os.Args[1:])
	if err != nil {
		fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(os.Args[0]), err)
		if config.IsArgumentError(err) {
			if hint := cli.UsageHint(filepath.Base(os.Args[0]), cli.NewUsageError(err)); hint != "" {
				fmt.Fprintln(os.Stderr, hint)
			}
			os.Exit(2)
		}
		os.Exit(78)
	}
	cfg.Build = config.BuildMetadata{
		Version: Version, CommitID: CommitID, BuildEpoch: BuildEpoch, OfficialSite: OfficialSite, DocumentationURL: DocumentationURL,
	}
	if err := app.Run(context.Background(), cfg); err != nil {
		var exitErr app.ExitError
		if errors.As(err, &exitErr) {
			os.Exit(exitErr.Code)
		}
		fmt.Fprintf(os.Stderr, "%s: %v\n", filepath.Base(os.Args[0]), err)
		os.Exit(1)
	}
}
