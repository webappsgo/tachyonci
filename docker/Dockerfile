# =============================================================================
# Build Stage - Compile Go binary
# =============================================================================
# hadolint ignore=DL3007
FROM casjaysdev/go:latest AS builder

# Install git and bash (git: required for go mod download; bash: for build scripts)
# hadolint ignore=DL3018
RUN apk add --no-cache git bash

ARG TARGETARCH
ARG VERSION=dev
ARG BUILD_DATE
ARG BUILD_EPOCH
ARG COMMIT_ID
# Optional: set via --build-arg OFFICIAL_SITE=... (empty by default)
ARG OFFICIAL_SITE

WORKDIR /app

# Copy go.mod first for layer caching
COPY go.mod go.sum ./
RUN go mod download

# Copy source and build
COPY . .
RUN ./scripts/verify-generated-api.sh \
    && CGO_ENABLED=0 GOOS=linux GOARCH=${TARGETARCH} go build -buildvcs=false -trimpath \
    -ldflags "-s -w -X 'main.Version=${VERSION}' -X 'main.CommitID=${COMMIT_ID}' -X 'main.BuildEpoch=${BUILD_EPOCH}' -X 'main.OfficialSite=${OFFICIAL_SITE}'" \
    -o /app/binary/tachyonci ./src

# =============================================================================
# Runtime Stage - Minimal Alpine image
# =============================================================================
# hadolint ignore=DL3007
FROM alpine:latest

# ARGs for build-time values (set by docker build --build-arg)
ARG VERSION=dev
ARG BUILD_DATE
ARG BUILD_EPOCH
ARG COMMIT_ID
ARG OFFICIAL_SITE
ARG LICENSE=MIT
ARG TARGETARCH

# No LABEL blocks - all image metadata is applied as OCI annotations at build time
# by CI (docker/metadata-action annotations: output / docker buildx --annotation).
# Annotations attach to the manifest index and are visible on multiarch pulls,
# while LABEL applies only to per-platform image layers.

# Install required packages
# NOTE: Tor binary installed but NOT configured here - binary handles all Tor setup
# hadolint ignore=DL3018
RUN apk add --no-cache \
    git \
    curl \
    bash \
    tini \
    tor \
    i2pd \
    tzdata \
    ca-certificates \
    && apk upgrade --no-cache

# NO directory creation - binary handles ALL setup based on env vars
# This allows users to override CONFIG_DIR, DATA_DIR, etc.

# Copy binary from builder stage (multi-stage build)
COPY --from=builder /app/binary/tachyonci /usr/local/bin/tachyonci

# Copy BUILD-TIME overlay (entrypoint.sh) from docker/rootfs/ into image
COPY docker/rootfs/ /

# Copy Dockerfile to image (for reference and backup)
COPY docker/Dockerfile /root/Dockerfile

# Make all binaries/scripts in /usr/local/bin executable (755)
RUN chmod 755 /usr/local/bin/*

# Set environment
# DATABASE_DIR: SQLite location (binary auto-detects container, but explicit is clearer)
# MODE is never baked into the image - binary defaults to production
ENV TZ=America/New_York \
    DATABASE_DIR=/data/db/sqlite

# Expose internal port (always 80)
EXPOSE 80

# Stop signal for graceful shutdown
STOPSIGNAL SIGRTMIN+3

# Health check (long start period for services that need initialization)
HEALTHCHECK --start-period=10m --interval=5m --timeout=15s --retries=3 \
    CMD ["/usr/local/bin/tachyonci", "--status"]

# Use tini as init with signal propagation
# -p SIGTERM: propagate SIGTERM to child processes
ENTRYPOINT [ "tini", "-p", "SIGTERM", "--", "/usr/local/bin/entrypoint.sh" ]
