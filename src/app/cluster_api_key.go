package app

import (
	"context"
	"log/slog"

	"github.com/webappsgo/tachyonci/src/database"
)

const clusterAPIKeyWarning = "CLUSTER_API_KEY is enabled: a non-expiring, unlimited global admin key. Not recommended; remove it when automation no longer needs it."

type clusterStateReader interface {
	GetClusterState(context.Context, string) (string, bool, error)
	Dialect() string
}

func warnClusterAPIKeyEnabled(ctx context.Context, state clusterStateReader, logger *slog.Logger) {
	if state.Dialect() == "sqlite" {
		return
	}
	_, configured, err := state.GetClusterState(ctx, database.ClusterAPIKeyStateKey)
	if err != nil {
		logger.Error("could not inspect global cluster API key state", "error", err)
		return
	}
	if configured {
		logger.Warn(clusterAPIKeyWarning)
	}
}
