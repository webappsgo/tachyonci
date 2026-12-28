pipeline {
    agent none

    options {
        disableConcurrentBuilds()
    }

    triggers {
        // Devel build at 3am UTC (matches GitHub Actions devel.yml)
        cron('0 3 * * *')
        // Devel image build at 4am UTC (matches GitHub Actions docker.yml build-devel job)
        cron('0 4 * * *')
    }

    environment {
        PROJECT_NAME = 'tachyonci'
        PROJECT_ORG = 'webappsgo'
        INTERNAL_NAME = 'tachyonci'
        PROJECT_TMP_DIR = "${env.TMPDIR ?: env.HOME + '/.local/tmp'}/${PROJECT_ORG}/${INTERNAL_NAME}"
        BINDIR = "${PROJECT_TMP_DIR}/go/bin"
        RELDIR = "${PROJECT_TMP_DIR}/go/release"
        ARCHIVE_DIR = 'binaries'
        GO_CACHE = "${PROJECT_TMP_DIR}/go/mod"
        GO_BUILD = "${PROJECT_TMP_DIR}/go/build"
        DOCKER_MEM = '8g'
        DOCKER_CPUS = '2'
        DOCKER_CPU_SHARES = '256'
        DOCKER_TIMEOUT = '3600'
        GIT_TOKEN_CREDENTIAL_ID = 'github-token'

        // =========================================================================
        // GIT PROVIDER CONFIGURATION
        // Uncomment ONE block below based on your git hosting platform
        // =========================================================================

        // ----- GITHUB (default) -----
        GIT_FQDN = 'github.com'
        DOCS_URL = "https://${GIT_FQDN}/${PROJECT_ORG}/${INTERNAL_NAME}/tree/main/docs"
        // Jenkins credentials ID
        REGISTRY = "ghcr.io/${PROJECT_ORG}/${PROJECT_NAME}"

        // Configure GIT_FQDN, GIT_TOKEN, and REGISTRY in Jenkins for Gitea or Forgejo.

        // Configure GIT_FQDN, GIT_TOKEN, and REGISTRY in Jenkins for GitLab.

        // Configure REGISTRY in Jenkins for Docker Hub; GIT_FQDN remains the Git provider.

        // =========================================================================
    }

    stages {
        stage('Setup') {
            agent { label 'amd64' }
            steps {
                script {
                    // Determine build type and version
                    if ((env.TAG_NAME ?: '') ==~ /^[vV]?(\d{14}|\d+\.\d+\.\d+)-beta$/) {
                        // Beta build (timestamp-beta or SemVer-beta tag) - matches beta.yml
                        env.BUILD_TYPE = 'beta'
                        env.VERSION = env.TAG_NAME.replaceFirst('^[vV]', '')
                    } else if ((env.TAG_NAME ?: '') ==~ /^[vV]?\d+\.\d+\.\d+$/) {
                        // Stable release build (strict SemVer tag) - matches release.yml
                        env.BUILD_TYPE = 'release'
                        env.VERSION = env.TAG_NAME.replaceFirst('^[vV]', '')
                    } else if (env.BRANCH_NAME == 'main') {
                        // Devel build - matches devel.yml
                        env.BUILD_TYPE = 'devel'
                        env.VERSION = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    } else {
                        // Other branches exist only as change requests from forks or bots; build them but never publish.
                        env.BUILD_TYPE = 'dev'
                        env.VERSION = sh(script: 'date -u +"%Y%m%d%H%M%S"', returnStdout: true).trim() + '-dev'
                    }
                    env.COMMIT_ID = sh(script: 'git rev-parse --short=7 HEAD', returnStdout: true).trim()
                    env.BUILD_EPOCH = sh(script: 'date -u +%s', returnStdout: true).trim()
                    env.BUILD_DATE = sh(script: "date -u -d @${env.BUILD_EPOCH} +\"%Y-%m-%dT%H:%M:%SZ\"", returnStdout: true).trim()
                    // OFFICIAL_SITE (optional): site.txt wins; otherwise use Jenkins credentials or leave empty
                    // Never guess or assume - must be explicitly defined by user
                    env.OFFICIAL_SITE = sh(script: '''
                        if [ -f site.txt ]; then SITE="$(head -n 1 site.txt)"; else SITE="${OFFICIAL_SITE:-}"; fi
                        case "$SITE" in ''|http://*|https://*) ;; *) echo "OFFICIAL_SITE must be an http(s) URL" >&2; exit 1 ;; esac
                        if printf '%s' "$SITE" | grep -q '[^A-Za-z0-9._~:/?#@!&()*+,;=%-]'; then echo "OFFICIAL_SITE has characters outside a URL" >&2; exit 1; fi
                        if [ "$(printf '%s' "$SITE" | wc -l)" -ne 0 ]; then echo "OFFICIAL_SITE must be one line" >&2; exit 1; fi
                        printf '%s' "$SITE"
                    ''', returnStdout: true).trim()
                    env.LDFLAGS = "-s -w -X 'main.Version=${env.VERSION}' -X 'main.CommitID=${env.COMMIT_ID}' -X 'main.BuildEpoch=${env.BUILD_EPOCH}' -X 'main.OfficialSite=${env.OFFICIAL_SITE}'"
                    env.HAS_CLI = sh(script: '[ -d src/client ] && echo true || echo false', returnStdout: true).trim()
                    env.HAS_AGENT = sh(script: '[ -d src/agent ] && echo true || echo false', returnStdout: true).trim()
                }
                sh 'mkdir -p "${BINDIR}" "${RELDIR}" "${GO_CACHE}" "${GO_BUILD}"'
                sh '''
                    timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                        --name "${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \n')" \
                        -v "${WORKSPACE}:/app" \
                        -v "${BINDIR}:${BINDIR}" \
                        -v "${RELDIR}:${RELDIR}" \
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        -e CGO_ENABLED=0 \
                        casjaysdev/go:latest \
                        sh -c 'set -eu; ./scripts/verify-generated-api.sh'
                '''
                echo "Build type: ${BUILD_TYPE}, Version: ${VERSION}"
            }
        }

        stage('Build Server') {
            parallel {
                // Linux
                stage('Linux AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-linux-amd64 ./src
                        '''
                    }
                }
                stage('Linux ARM64') {
                    agent { label 'arm64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-linux-arm64 ./src
                        '''
                    }
                }
                // Darwin (macOS)
                stage('Darwin AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-darwin-amd64 ./src
                        '''
                    }
                }
                stage('Darwin ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-darwin-arm64 ./src
                        '''
                    }
                }
                // Windows
                stage('Windows AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-windows-amd64.exe ./src
                        '''
                    }
                }
                stage('Windows ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-windows-arm64.exe ./src
                        '''
                    }
                }
                // FreeBSD
                stage('FreeBSD AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-freebsd-amd64 ./src
                        '''
                    }
                }
                stage('FreeBSD ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-freebsd-arm64 ./src
                        '''
                    }
                }
            }
        }

        // CLI builds - only if src/client/ exists (matches GitHub Actions)
        stage('Build CLI') {
            when {
                expression { env.HAS_CLI == 'true' }
            }
            parallel {
                stage('CLI Linux AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-linux-amd64 ./src/client
                        '''
                    }
                }
                stage('CLI Linux ARM64') {
                    agent { label 'arm64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-linux-arm64 ./src/client
                        '''
                    }
                }
                stage('CLI Darwin AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-darwin-amd64 ./src/client
                        '''
                    }
                }
                stage('CLI Darwin ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-darwin-arm64 ./src/client
                        '''
                    }
                }
                stage('CLI Windows AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-windows-amd64.exe ./src/client
                        '''
                    }
                }
                stage('CLI Windows ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-windows-arm64.exe ./src/client
                        '''
                    }
                }
                stage('CLI FreeBSD AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-freebsd-amd64 ./src/client
                        '''
                    }
                }
                stage('CLI FreeBSD ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-cli-freebsd-arm64 ./src/client
                        '''
                    }
                }
            }
        }

        // Agent builds - only if src/agent/ exists (matches GitHub Actions)
        stage('Build Agent') {
            when {
                expression { env.HAS_AGENT == 'true' }
            }
            parallel {
                stage('Agent Linux AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-linux-amd64 ./src/agent
                        '''
                    }
                }
                stage('Agent Linux ARM64') {
                    agent { label 'arm64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=linux \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-linux-arm64 ./src/agent
                        '''
                    }
                }
                stage('Agent Darwin AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-darwin-amd64 ./src/agent
                        '''
                    }
                }
                stage('Agent Darwin ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=darwin \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-darwin-arm64 ./src/agent
                        '''
                    }
                }
                stage('Agent Windows AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-windows-amd64.exe ./src/agent
                        '''
                    }
                }
                stage('Agent Windows ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=windows \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-windows-arm64.exe ./src/agent
                        '''
                    }
                }
                stage('Agent FreeBSD AMD64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=amd64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-freebsd-amd64 ./src/agent
                        '''
                    }
                }
                stage('Agent FreeBSD ARM64') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                -e CGO_ENABLED=0 \
                                -e GOOS=freebsd \
                                -e GOARCH=arm64 \
                                casjaysdev/go:latest \
                                go build -buildvcs=false -trimpath -ldflags "${LDFLAGS}" -o ${BINDIR}/${PROJECT_NAME}-agent-freebsd-arm64 ./src/agent
                        '''
                    }
                }
            }
        }

        stage('Test') {
            agent { label 'amd64' }
            steps {
                sh '''
                    set -eu
                    umask 077
                    mkdir -p "${PROJECT_TMP_DIR}/runs"
                    COVDIR=$(mktemp -d "${PROJECT_TMP_DIR}/runs/${INTERNAL_NAME}-XXXXXX")
                    chmod 700 "$COVDIR"
                    trap 'if [ -n "${COVDIR:-}" ] && [ -d "$COVDIR" ]; then rm -r -- "$COVDIR"; fi' EXIT INT TERM
                    timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                        --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                        -v "${WORKSPACE}:/app" \
                        -v "${COVDIR}:/cov" \
                        -e CGO_ENABLED=0 \
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        sh -ec 'mkdir -p /cov/data; TMPDIR=/cov go test -timeout=30m -p 1 -cover ./... -args -test.gocoverdir=/cov/data; go tool covdata textfmt -i=/cov/data -o=/cov/coverage.out; PCT=$(go tool cover -func=/cov/coverage.out | awk '\''$1 == "total:" { value=$3; sub(/%$/, "", value) } END { if (value !~ /^[0-9]+([.][0-9]+)?$/) exit 1; print value }'\''); if ! awk -v coverage="$PCT" '\''BEGIN { exit !(coverage >= 60) }'\''; then echo "ERROR: coverage $PCT% < threshold 60%"; exit 1; fi; echo "coverage $PCT% (>= 60% required)"'
                '''
            }
        }

        stage('Lint') {
            agent { label 'amd64' }
            steps {
                sh '''
                    timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                        --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                        -v ${WORKSPACE}:/app \
                        -v "${BINDIR}:${BINDIR}" \
                        -v "${RELDIR}:${RELDIR}" \
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        go vet ./...
                '''
                sh '''
                    timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                        --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                        -v ${WORKSPACE}:/app \
                        -v "${BINDIR}:${BINDIR}" \
                        -v "${RELDIR}:${RELDIR}" \
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        staticcheck ./...
                '''
                sh '''
                    timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                        --name "${PROJECT_NAME}-$(od -An -N4 -tx1 /dev/urandom | tr -d ' \\n')" \
                        -v "${WORKSPACE}:/app:ro" \
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        sh -ec 'shellcheck tests/*.sh && shfmt -d -i 2 -ci tests/*.sh'
                '''
            }
        }

        stage('Security') {
            parallel {
                stage('Secret Scan') {
                    agent { label 'amd64' }
                    steps {
                        // Scheduled (timer) and manual runs scan full history; other runs scan the latest commit range.
                        script {
                            env.SCAN_FULL = (currentBuild.getBuildCauses('hudson.triggers.TimerTrigger$TimerTriggerCause') || currentBuild.getBuildCauses('hudson.model.Cause$UserIdCause')) ? 'true' : 'false'
                        }
                        sh '''
                            if [ "${SCAN_FULL}" = true ] || ! git rev-parse -q --verify HEAD~1 >/dev/null 2>&1; then
                                SCAN_ARGS="--results=verified"
                            else
                                SCAN_ARGS="--since-commit HEAD~1 --results=verified,unknown"
                            fi
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/repo \
                                -w /repo \
                                trufflesecurity/trufflehog:3.99.0@sha256:39ee0643ae620664287bcc95f133f3fc8484590d6ca4e7105d96b90dac4b9f6f \
                                git file:///repo ${SCAN_ARGS} --exclude-paths=.github/trufflehog-exclude.txt --fail
                        '''
                    }
                }
                stage('Vulnerability Scan') {
                    agent { label 'amd64' }
                    when {
                        expression { fileExists('go.sum') }
                    }
                    steps {
                        sh '''
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v ${WORKSPACE}:/app \
                                -v "${BINDIR}:${BINDIR}" \
                                -v "${RELDIR}:${RELDIR}" \
                                -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                                -v "${GO_BUILD}:/usr/local/share/go/cache" \
                                -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                                -e GOCACHE=/usr/local/share/go/cache \
                                -w /app \
                                casjaysdev/go:latest \
                                sh -c 'govulncheck ./... && ./scripts/verify-licenses.sh'
                        '''
                    }
                }
                stage('Workflow Policy') {
                    agent { label 'amd64' }
                    steps {
                        sh '''
                            set -eu
                            umask 077
                            mkdir -p "${PROJECT_TMP_DIR}/runs"
                            USES_FILE="$(mktemp "${PROJECT_TMP_DIR}/runs/${INTERNAL_NAME}-uses-XXXXXX")"
                            trap 'rm -f -- "$USES_FILE"' EXIT INT TERM
                            grep -RInE '^[[:space:]]*(-[[:space:]]*)?uses:' .github/workflows .gitea/workflows .forgejo/workflows > "$USES_FILE" || true
                            if grep -Rqn 'pull_request_target' .github/workflows .gitea/workflows .forgejo/workflows; then
                                echo "ERROR: unsafe workflow trigger is forbidden for untrusted workflows"
                                exit 1
                            fi
                            status=0
                            while IFS= read -r line; do
                                file="${line%%:*}"
                                ref="${line#*uses:}"
                                ref="${ref%%#*}"
                                ref="$(printf '%s' "$ref" | tr -d ' \\r')"
                                case "$ref" in ./*|docker://*|"") continue ;; esac
                                pin="${ref##*@}"
                                if ! printf '%s' "$pin" | grep -qE '^[0-9a-f]{40}$'; then
                                    echo "ERROR: $file action '$ref' is not pinned to a full 40-character commit SHA"
                                    status=1
                                fi
                            done < "$USES_FILE"
                            if [ "$status" -ne 0 ]; then exit 1; fi
                            docker_run=0
                            bad_images=""
                            while IFS= read -r line; do
                                if [[ "$line" =~ docker[[:space:]]+run([[:space:]]|$) ]]; then
                                    docker_run=1
                                fi
                                if [ "$docker_run" -eq 1 ]; then
                                    for token in $line; do
                                        token="${token//[\"\\]/}"
                                        if [[ "$token" =~ ^([[:alnum:].-]+(:[0-9]+)?/)*[[:alnum:]_][[:alnum:]_.-]*(:[[:alnum:]_][[:alnum:]_.-]*)?(@sha256:[0-9a-f]{64})?$ ]] && [[ "$token" == *:* || "$token" == *@* ]]; then
                                            case "$token" in
                                                casjaysdev/go:latest|*@sha256:????????????????????????????????????????????????????????????????) ;;
                                                *) bad_images="${bad_images}${line}\n" ;;
                                            esac
                                            docker_run=0
                                            break
                                        fi
                                    done
                                    [[ "$line" == *\\ ]] || docker_run=0
                                fi
                            done < Jenkinsfile
                            if [ -n "$bad_images" ]; then
                                printf 'ERROR: unpinned Jenkins docker run images:\n%b' "$bad_images"
                                exit 1
                            fi
                        '''
                    }
                }
                stage('Image Scan') {
                    agent { label 'amd64' }
                    when {
                        expression { fileExists('docker/Dockerfile') }
                    }
                    steps {
                        sh '''
                            set -eu
                            umask 077
                            mkdir -p "${PROJECT_TMP_DIR}/runs"
                            SCAN_DIR="$(mktemp -d "${PROJECT_TMP_DIR}/runs/${INTERNAL_NAME}-XXXXXX")"
                            chmod 700 "$SCAN_DIR"
                            trap 'if [ -n "${SCAN_DIR:-}" ] && [ -d "$SCAN_DIR" ]; then rm -r -- "$SCAN_DIR"; fi' EXIT INT TERM
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker build -f docker/Dockerfile -t tachyonci:ci-scan .
                            docker save -o "$SCAN_DIR/image.tar" tachyonci:ci-scan
                            timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                                --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                                -v "$SCAN_DIR/image.tar:/image.tar:ro" \
                                aquasec/trivy:0.77.0@sha256:6c905f47039ccead7e05e9c452b9a880e02d5a410d7eb6b70fa71fd9f7f54a36 \
                                image --input /image.tar --format table --exit-code 1 --ignore-unfixed --severity CRITICAL,HIGH
                        '''
                    }
                }
            }
        }

        stage('Prepare Release Notes') {
            agent { label 'amd64' }
            when {
                allOf {
                    expression { env.BUILD_TYPE in ['release', 'beta', 'devel'] }
                    not { changeRequest() }
                }
            }
            steps {
                sh '''
                    git fetch --tags
                    if [ "$BUILD_TYPE" = release ]; then
                        RELEASE_REF="$TAG_NAME"
                    else
                        RELEASE_REF=HEAD
                    fi
                    if [ "$BUILD_TYPE" = release ]; then
                        CURRENT_VERSION="${TAG_NAME#[vV]}"
                        PREVIOUS_TAG=""
                        PREVIOUS_VERSION=""
                        for candidate in $(git tag --list); do
                            case "$candidate" in *-beta) continue ;; esac
                            candidate_version="${candidate#[vV]}"
                            printf '%s\n' "$candidate_version" | grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$' || continue
                            [ "$candidate_version" = "$CURRENT_VERSION" ] && continue
                            lower_version="$(printf '%s\n%s\n' "$candidate_version" "$CURRENT_VERSION" | sort -V | head -n 1)"
                            [ "$lower_version" = "$candidate_version" ] || continue
                            if [ -z "$PREVIOUS_VERSION" ] || [ "$(printf '%s\n%s\n' "$PREVIOUS_VERSION" "$candidate_version" | sort -V | tail -n 1)" = "$candidate_version" ]; then
                                PREVIOUS_TAG="$candidate"
                                PREVIOUS_VERSION="$candidate_version"
                            fi
                        done
                    else
                        PREVIOUS_TAG="$(git describe --tags --abbrev=0 "${RELEASE_REF}^" 2>/dev/null || true)"
                    fi
                    if [ -n "$PREVIOUS_TAG" ]; then
                        RANGE="$PREVIOUS_TAG..$RELEASE_REF"
                    else
                        RANGE="$RELEASE_REF"
                    fi
                    CHANGES="$(git log --format='- %s (%h)' "$RANGE" || true)"
                    if [ -z "$CHANGES" ]; then
                        CHANGES='- No commits were found in the release range.'
                    fi
                    BREAKING="$(git log "$RANGE" --grep='BREAKING CHANGE' --format='- %s (%h)' || true)"
                    if [ -z "$BREAKING" ]; then
                        BREAKING='- None explicitly marked in the included commit messages.'
                    fi
                    {
                        printf '## Changes\n%s\n\n' "$CHANGES"
                        printf '## Breaking changes\n%s\n' "$BREAKING"
                    } > "${RELDIR}/RELEASE_NOTES.md"
                    if grep -nE '\\$\\{|\\{\\{|\\{(project_name|project_org|version)\\}' "${RELDIR}/RELEASE_NOTES.md"; then
                        echo "ERROR: generated release notes contain an unexpanded variable or placeholder"
                        exit 1
                    fi
                '''
            }
        }

        // Stable Release - matches release.yml (tag push only)
        stage('Release: Stable') {
            agent { label 'amd64' }
            when {
                allOf {
                    expression { env.BUILD_TYPE == 'release' }
                    not { changeRequest() }
                }
            }
            steps {
                sh '''
                    echo "${VERSION}" > ${RELDIR}/version.txt

                    for f in ${BINDIR}/${PROJECT_NAME}-*; do
                        [ -f "$f" ] || continue
                        cp "$f" ${RELDIR}/
                    done

                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
                        --exclude='.forgejo' \
                        --exclude='*.tar.gz' \
                        -czf ${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz .
                '''
                sh '''
                    timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                        --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                        -v ${WORKSPACE}:/app \
                        -v "${BINDIR}:${BINDIR}" \
                        -v "${RELDIR}:${RELDIR}" \
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        cyclonedx-gomod mod -json -output ${RELDIR}/${PROJECT_NAME}-sbom.cdx.json
                '''
                sh '''
                    cd ${RELDIR}
                    umask 077
                    CHECKSUM_TMPBASE="${TMPDIR:-$HOME/.local/tmp}/webappsgo/tachyonci/runs"
                    mkdir -p "$CHECKSUM_TMPBASE"
                    CHECKSUM_TMPDIR=$(mktemp -d "$CHECKSUM_TMPBASE/checksums.XXXXXX")
                    trap 'rm -r -- "$CHECKSUM_TMPDIR"' EXIT
                    FILES=(*)
                    : > "$CHECKSUM_TMPDIR/sha256.txt"
                    : > "$CHECKSUM_TMPDIR/sha512.txt"
                    for file in "${FILES[@]}"; do
                      case "$file" in sha256.txt|sha512.txt) continue ;; esac
                      sha256sum "$file" >> "$CHECKSUM_TMPDIR/sha256.txt"
                      sha512sum "$file" >> "$CHECKSUM_TMPDIR/sha512.txt"
                    done
                    mv "$CHECKSUM_TMPDIR/sha256.txt" sha256.txt
                    mv "$CHECKSUM_TMPDIR/sha512.txt" sha512.txt
                '''
                sh 'mkdir -p "${ARCHIVE_DIR}" && cp -a "${RELDIR}/." "${ARCHIVE_DIR}/"'
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true
                sh 'rm -r -- "${ARCHIVE_DIR}"'
            }
        }

        // Beta Release - matches beta.yml (*-beta tag only)
        stage('Release: Beta') {
            agent { label 'amd64' }
            when {
                allOf {
                    expression { env.BUILD_TYPE == 'beta' }
                    not { changeRequest() }
                }
            }
            steps {
                sh '''
                    echo "${VERSION}" > ${RELDIR}/version.txt

                    for f in ${BINDIR}/${PROJECT_NAME}-*; do
                        [ -f "$f" ] || continue
                        cp "$f" ${RELDIR}/
                    done

                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
                        --exclude='.forgejo' \
                        --exclude='*.tar.gz' \
                        -czf ${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz .
                '''
                sh '''
                    timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                        --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                        -v ${WORKSPACE}:/app \
                        -v "${BINDIR}:${BINDIR}" \
                        -v "${RELDIR}:${RELDIR}" \
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        cyclonedx-gomod mod -json -output ${RELDIR}/${PROJECT_NAME}-sbom.cdx.json
                '''
                sh '''
                    cd ${RELDIR}
                    umask 077
                    CHECKSUM_TMPBASE="${TMPDIR:-$HOME/.local/tmp}/webappsgo/tachyonci/runs"
                    mkdir -p "$CHECKSUM_TMPBASE"
                    CHECKSUM_TMPDIR=$(mktemp -d "$CHECKSUM_TMPBASE/checksums.XXXXXX")
                    trap 'rm -r -- "$CHECKSUM_TMPDIR"' EXIT
                    FILES=(*)
                    : > "$CHECKSUM_TMPDIR/sha256.txt"
                    : > "$CHECKSUM_TMPDIR/sha512.txt"
                    for file in "${FILES[@]}"; do
                      case "$file" in sha256.txt|sha512.txt) continue ;; esac
                      sha256sum "$file" >> "$CHECKSUM_TMPDIR/sha256.txt"
                      sha512sum "$file" >> "$CHECKSUM_TMPDIR/sha512.txt"
                    done
                    mv "$CHECKSUM_TMPDIR/sha256.txt" sha256.txt
                    mv "$CHECKSUM_TMPDIR/sha512.txt" sha512.txt
                '''
                sh 'mkdir -p "${ARCHIVE_DIR}" && cp -a "${RELDIR}/." "${ARCHIVE_DIR}/"'
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true
                sh 'rm -r -- "${ARCHIVE_DIR}"'
            }
        }

        // Devel Release - matches devel.yml (main + scheduled)
        stage('Release: Devel') {
            agent { label 'amd64' }
            when {
                allOf {
                    expression { env.BUILD_TYPE == 'devel' }
                    not { changeRequest() }
                }
            }
            steps {
                sh '''
                    echo "${VERSION}" > ${RELDIR}/version.txt

                    for f in ${BINDIR}/${PROJECT_NAME}-*; do
                        [ -f "$f" ] || continue
                        cp "$f" ${RELDIR}/
                    done

                    tar --exclude='.git' --exclude='.github' --exclude='.gitea' \
                        --exclude='.forgejo' \
                        --exclude='*.tar.gz' \
                        -czf ${RELDIR}/${PROJECT_NAME}-${VERSION}-source.tar.gz .
                '''
                sh '''
                    timeout -k 30 "${DOCKER_TIMEOUT}" docker run --rm --no-healthcheck --memory="${DOCKER_MEM}" --cpus="${DOCKER_CPUS}" --cpu-shares="${DOCKER_CPU_SHARES}" \
                        --name "${PROJECT_NAME}-$(od -An -N4 -tx4 /dev/urandom | awk '{print $1}')" \
                        -v ${WORKSPACE}:/app \
                        -v "${BINDIR}:${BINDIR}" \
                        -v "${RELDIR}:${RELDIR}" \
                        -v "${GO_CACHE}:/usr/local/share/go/pkg/mod" \
                        -v "${GO_BUILD}:/usr/local/share/go/cache" \
                        -e GOMODCACHE=/usr/local/share/go/pkg/mod \
                        -e GOCACHE=/usr/local/share/go/cache \
                        -w /app \
                        casjaysdev/go:latest \
                        cyclonedx-gomod mod -json -output ${RELDIR}/${PROJECT_NAME}-sbom.cdx.json
                '''
                sh '''
                    cd ${RELDIR}
                    umask 077
                    CHECKSUM_TMPBASE="${TMPDIR:-$HOME/.local/tmp}/webappsgo/tachyonci/runs"
                    mkdir -p "$CHECKSUM_TMPBASE"
                    CHECKSUM_TMPDIR=$(mktemp -d "$CHECKSUM_TMPBASE/checksums.XXXXXX")
                    trap 'rm -r -- "$CHECKSUM_TMPDIR"' EXIT
                    FILES=(*)
                    : > "$CHECKSUM_TMPDIR/sha256.txt"
                    : > "$CHECKSUM_TMPDIR/sha512.txt"
                    for file in "${FILES[@]}"; do
                      case "$file" in sha256.txt|sha512.txt) continue ;; esac
                      sha256sum "$file" >> "$CHECKSUM_TMPDIR/sha256.txt"
                      sha512sum "$file" >> "$CHECKSUM_TMPDIR/sha512.txt"
                    done
                    mv "$CHECKSUM_TMPDIR/sha256.txt" sha256.txt
                    mv "$CHECKSUM_TMPDIR/sha512.txt" sha512.txt
                '''
                sh 'mkdir -p "${ARCHIVE_DIR}" && cp -a "${RELDIR}/." "${ARCHIVE_DIR}/"'
                archiveArtifacts artifacts: "${ARCHIVE_DIR}/*", fingerprint: true
                sh 'rm -r -- "${ARCHIVE_DIR}"'
            }
        }

        // Docker - matches docker.yml (ALL branches and tags)
        stage('Docker') {
            agent { label 'amd64' }
            when { not { changeRequest() } }
            steps {
                script {
                    def tags = "-t ${REGISTRY}:${COMMIT_ID}"

                    if (env.BUILD_TYPE == 'release') {
                        // Release tag - version, latest, YYMM
                        def yymm = new Date().format('yyMM')
                        tags += " -t ${REGISTRY}:${VERSION}"
                        tags += " -t ${REGISTRY}:latest"
                        tags += " -t ${REGISTRY}:${yymm}"
                    } else if (env.BUILD_TYPE == 'beta') {
                        // Beta branch - beta
                        tags += " -t ${REGISTRY}:beta"
                    }
                    // All other branches - {commit_id} only (no :devel tag — see Docker Devel stage)

                    // Login to container registry
                    // Works with: ghcr.io, registry.gitlab.com, gitea/forgejo, docker.io
                    withCredentials([string(credentialsId: env.GIT_TOKEN_CREDENTIAL_ID, variable: 'GIT_TOKEN')]) {
                        sh """
                            echo "\${GIT_TOKEN}" | docker login ${REGISTRY.split('/')[0]} -u ${PROJECT_ORG} --password-stdin
                        """
                    }

                    // Build multi-arch with OCI labels and manifest annotations
                    sh """
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        timeout -k 30 "${DOCKER_TIMEOUT}" docker buildx build \
                            -f docker/Dockerfile \
                            --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="${VERSION}" \
                            --build-arg COMMIT_ID="${COMMIT_ID}" \
                            --build-arg BUILD_DATE="${BUILD_DATE}" \
                            --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \
                            --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" \
                            --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.title=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.description=${PROJECT_NAME} - standard image (alpine)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "org.opencontainers.image.version=${VERSION}" \
                            --label "org.opencontainers.image.created=${BUILD_DATE}" \
                            --label "org.opencontainers.image.revision=${COMMIT_ID}" \
                            --label "org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${PROJECT_NAME}" \
                            --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${PROJECT_NAME}" \
                            --label "org.opencontainers.image.documentation=${DOCS_URL}" \
                            --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - standard image (alpine)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:org.opencontainers.image.version=${VERSION}" \
                            --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \
                            --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.documentation=${DOCS_URL}" \
                            ${tags} \
                            --push \
                            .
                    """
                    if (env.DOCKER_USERNAME?.trim()) {
                        def thirdPartyRegistry = env.DOCKER_REGISTRY?.trim() ?: 'docker.io'
                        def thirdPartyOrg = env.DOCKER_ORG?.trim() ?: env.DOCKER_USERNAME
                        def thirdPartyImage = "${thirdPartyRegistry}/${thirdPartyOrg}/${INTERNAL_NAME}"
                        def sourceRefs = tags.split('-t ').drop(1).collect { it.trim() }
                        withCredentials([string(credentialsId: 'DOCKER_TOKEN', variable: 'DOCKER_TOKEN')]) {
                            sh """
                                printf '%s' "\${DOCKER_TOKEN}" | docker login '${thirdPartyRegistry}' --username '${env.DOCKER_USERNAME}' --password-stdin
                                ${sourceRefs.collect { sourceRef -> "docker buildx imagetools create --tag '${thirdPartyImage}:${sourceRef.substring(sourceRef.lastIndexOf(':') + 1)}' '${sourceRef}'" }.join('\n                                ')}
                            """
                        }
                    }
                }
            }
        }

        // Docker Devel - matches docker.yml build-devel job (main push + daily 4am cron)
        stage('Docker Devel') {
            agent { label 'amd64' }
            when {
                allOf {
                    anyOf {
                        branch 'main'
                        triggeredBy 'TimerTrigger'
                    }
                    not { buildingTag() }
                    not { changeRequest() }
                }
            }
            steps {
                script {
                    // Login to container registry
                    withCredentials([string(credentialsId: env.GIT_TOKEN_CREDENTIAL_ID, variable: 'GIT_TOKEN')]) {
                        sh """
                            echo "\${GIT_TOKEN}" | docker login ${REGISTRY.split('/')[0]} -u ${PROJECT_ORG} --password-stdin
                        """
                    }

                    // Build multi-arch devel image with OCI labels and manifest annotations
                    sh """
                        docker buildx create --name multiarch-builder --use 2>/dev/null || docker buildx use multiarch-builder
                        timeout -k 30 "${DOCKER_TIMEOUT}" docker buildx build \
                            -f docker/Dockerfile.dev \
                            --platform linux/amd64,linux/arm64 \
                            --build-arg VERSION="devel" \
                            --build-arg COMMIT_ID="${COMMIT_ID}" \
                            --build-arg BUILD_DATE="${BUILD_DATE}" \
                            --build-arg BUILD_EPOCH="${BUILD_EPOCH}" \
                            --build-arg OFFICIAL_SITE="${OFFICIAL_SITE}" \
                            --label "org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --label "org.opencontainers.image.title=${PROJECT_NAME}-devel" \
                            --label "org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --label "org.opencontainers.image.description=${PROJECT_NAME} - development image (alpine, debug mode)" \
                            --label "org.opencontainers.image.licenses=MIT" \
                            --label "org.opencontainers.image.version=devel" \
                            --label "org.opencontainers.image.created=${BUILD_DATE}" \
                            --label "org.opencontainers.image.revision=${COMMIT_ID}" \
                            --label "org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${PROJECT_NAME}" \
                            --label "org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${PROJECT_NAME}" \
                            --label "org.opencontainers.image.documentation=${DOCS_URL}" \
                            --annotation "manifest:org.opencontainers.image.vendor=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.authors=${PROJECT_ORG}" \
                            --annotation "manifest:org.opencontainers.image.title=${PROJECT_NAME}-devel" \
                            --annotation "manifest:org.opencontainers.image.base.name=${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.description=${PROJECT_NAME} - development image (alpine, debug mode)" \
                            --annotation "manifest:org.opencontainers.image.licenses=MIT" \
                            --annotation "manifest:org.opencontainers.image.version=devel" \
                            --annotation "manifest:org.opencontainers.image.created=${BUILD_DATE}" \
                            --annotation "manifest:org.opencontainers.image.revision=${COMMIT_ID}" \
                            --annotation "manifest:org.opencontainers.image.url=https://${GIT_FQDN}/${PROJECT_ORG}/${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.source=https://${GIT_FQDN}/${PROJECT_ORG}/${PROJECT_NAME}" \
                            --annotation "manifest:org.opencontainers.image.documentation=${DOCS_URL}" \
                            -t ${REGISTRY}:devel \
                            --push \
                            .
                    """
                    if (env.DOCKER_USERNAME?.trim()) {
                        def thirdPartyRegistry = env.DOCKER_REGISTRY?.trim() ?: 'docker.io'
                        def thirdPartyOrg = env.DOCKER_ORG?.trim() ?: env.DOCKER_USERNAME
                        def thirdPartyImage = "${thirdPartyRegistry}/${thirdPartyOrg}/${INTERNAL_NAME}"
                        withCredentials([string(credentialsId: 'DOCKER_TOKEN', variable: 'DOCKER_TOKEN')]) {
                            sh """
                                printf '%s' "\${DOCKER_TOKEN}" | docker login '${thirdPartyRegistry}' --username '${env.DOCKER_USERNAME}' --password-stdin
                                docker buildx imagetools create --tag '${thirdPartyImage}:devel' '${REGISTRY}:devel'
                            """
                        }
                    }
                }
            }
        }
    }

    post {
        always {
            cleanWs()
        }
    }
}
