FROM ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 AS trivy
FROM ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f AS gitleaks
FROM ghcr.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a AS syft
FROM docker.io/library/golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280 AS licenses

ENV GOBIN=/out
# hadolint ignore=DL3018
RUN apk add --no-cache git \
    && go install github.com/google/go-licenses/v2@v2.0.1

FROM docker.io/library/ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb

LABEL org.opencontainers.image.title="TachyonCI restricted build helper" \
    io.github.webappsgo.tachyonci.build-helper.trivy.version="0.77.0" \
    io.github.webappsgo.tachyonci.build-helper.trivy.digest="sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36" \
    io.github.webappsgo.tachyonci.build-helper.gitleaks.version="8.30.1" \
    io.github.webappsgo.tachyonci.build-helper.gitleaks.digest="sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f" \
    io.github.webappsgo.tachyonci.build-helper.syft.version="1.57.2" \
    io.github.webappsgo.tachyonci.build-helper.syft.digest="sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a" \
    io.github.webappsgo.tachyonci.build-helper.go-licenses.version="2.0.1"

ENV PATH=/usr/local/go/bin:/usr/local/bin:/usr/bin:/bin \
    GOROOT=/usr/local/go \
    TRIVY_CACHE_DIR=/scanner-db/trivy

# hadolint ignore=DL3008
RUN apt-get update \
    && apt-get install --yes --no-install-recommends ca-certificates git \
    && rm -rf /var/lib/apt/lists/*

COPY --from=trivy /usr/local/bin/trivy /usr/local/bin/trivy
COPY --from=gitleaks /usr/bin/gitleaks /usr/local/bin/gitleaks
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=licenses /out/go-licenses /usr/local/bin/go-licenses
COPY --from=licenses /usr/local/go /usr/local/go

RUN mkdir -p /workspace && chown 65532:65532 /workspace

WORKDIR /workspace
ENTRYPOINT ["/bin/sh"]
