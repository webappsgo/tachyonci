# Project-specific AI.md overrides

## Optional PART activation

- PART 34 Multi-User is enabled in full. IDEA.md requires regular user accounts, user-owned projects, user-managed infrastructure connections, and isolation of user data and workloads.
- PARTS 35 Organizations and 36 Custom Domains are not enabled; IDEA.md does not define organization-owned resources or user/org branded domains.

## Restricted build helper and scanner data

- The restricted build helper is assembled locally from `docker/build-helper.Dockerfile`. Its Ubuntu base is `docker.io/library/ubuntu:22.04@sha256:b000e69a50ff940390233025e7a337fb8469b509e2334fa4d018ac30f3e18cdb`.
- The helper copies these multi-architecture tool images by immutable manifest digest: Trivy 0.77.0, `ghcr.io/aquasecurity/trivy@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36`; Gitleaks 8.30.1, `ghcr.io/gitleaks/gitleaks@sha256:c00b6bd0aeb3071cbcb79009cb16a60dd9e0a7c60e2be9ab65d25e6bc8abbb7f`; and Syft 1.57.2, `ghcr.io/anchore/syft@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a`.
- `go-licenses` 2.0.1 is installed from `github.com/google/go-licenses/v2@v2.0.1` in the digest-pinned Go 1.27.4 Alpine toolchain image `docker.io/library/golang:1.27.4-alpine@sha256:70bd7ddea8b6cbe5d6943cde279d6b67feb10cc924fb9100d1d8757c1575b280`. It uses the repository's module graph and license files; module resolution uses the build's configured egress proxy.
- `make docker` builds `local/tachyonci-build-helper:trivy-0.77.0-gitleaks-8.30.1-syft-1.57.2-go-licenses-2.0.1` on the local Docker daemon before the application images. The server inspects the helper labels, resolves the image to Docker's immutable `sha256:` image ID, and uses only that ID for build containers. Each build host must build and verify the same helper inputs before accepting builds; no registry tag is used as the execution identity.
- Trivy's vulnerability database source is the OCI repository `ghcr.io/aquasecurity/trivy-db:2`; the Java vulnerability database source is `ghcr.io/aquasecurity/trivy-java-db:1`. These versioned schema channels are refreshed by the existing `cve_update` scheduler task using the configured `scheduler.cve_update` schedule and retry policy. The task fetches each source manifest and the exact Trivy OCI layer media type over HTTPS, verifies layer digest and size, safely extracts `trivy.db` and `metadata.json` into a sibling temporary directory under `{data_dir}/security/`, validates both databases, and atomically replaces `{data_dir}/security/trivy/`. It copies the validated databases into a sibling staging directory and atomically replaces `{data_dir}/builds/db/` for build use. The build helper mounts this directory read-only at `/scanner-db`; Trivy uses `/scanner-db` as its cache and skips all database updates during scans. A failed refresh preserves the last valid copies; a build fails closed when the required database is absent, invalid, or stale.
- Gitleaks uses the rules bundled in its pinned binary image. Syft uses its bundled catalogers and makes no network requests. License results come from package license files and module metadata resolved by `go-licenses`; no license database is downloaded. Semgrep/SAST is not a required build step.

## User-owned artifact storage contract

- A project may select one storage connection owned by its user. An empty
  selection stores artifacts in the server's local artifact directory.
- A remote artifact records the exact storage connection ID used at write
  time. Reads and deletes resolve that connection under the build owner's
  account; they never substitute the project's current selection.
- A project may change its selected connection. A storage connection cannot
  be updated or revoked while any project is bound to it or any retained
  artifact references it. Once projects are unbound and artifacts are deleted
  or expire, the connection can be changed or revoked.
- Connection credentials remain encrypted and write-only. Remote storage
  endpoints must use HTTPS and reject loopback, private, link-local,
  carrier-grade NAT, and metadata-service destinations.

## Project-wide compliance storage

- `compliance_reports`, `compliance_breaches`, and
  `compliance_breach_events` contain project-wide compliance state with no
  regular-user owner. They belong to `server.db` in SQLite and use the `srv_`
  prefix in a shared remote database. Server database backups and restores
  preserve them; regular-user exports and account deletion do not include or
  remove them.
