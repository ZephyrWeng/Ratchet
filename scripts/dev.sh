#!/usr/bin/env bash
# One entry point for the local environment. Works in Git Bash on Windows and in
# any POSIX shell; the Makefile only forwards to these subcommands.
set -euo pipefail

cd "$(dirname "$0")/.."

PG_PORT="${PG_PORT:-5433}"
PG_DSN="${PG_DSN:-postgres://ratchet:ratchet@localhost:${PG_PORT}/ratchet?sslmode=disable}"
COMPOSE="docker compose -f deploy/docker-compose.yml"
DEMO="examples/demo-java"
OSS="examples/oss-java"
DATA=".ratchet-data"

usage() {
	cat <<'EOF'
usage: bash scripts/dev.sh <command>

  up            start PostgreSQL
  down          stop PostgreSQL and delete its volume
  ps            show container status
  pull          pull semgrep + trivy images (~1.2 GB first time)
  dsn           print the DSN for tests
  test-pg       PostgreSQL integration test (real queue semantics)
  demo-repo     make examples/demo-java a git repository
  scan-demo     semgrep + trivy over examples/demo-java (file storage)
  scan-pg       same scan, tasks stored in PostgreSQL
  fetch-oss     download log4j-core 2.14.1 sources into examples/oss-java
  scan-oss      semgrep over those real sources
  serve-pg      run the MCP server over stdio with PostgreSQL storage
  check         go vet + full test suite
EOF
}

require_docker() {
	if ! docker info >/dev/null 2>&1; then
		echo "error: the Docker daemon is not reachable." >&2
		echo "       Start Docker Desktop and wait for the tray icon to settle," >&2
		echo "       then retry. 'docker info' must print a ServerVersion." >&2
		exit 1
	fi
}

repo_init() {
	dir="$1"
	if [ ! -d "$dir/.git" ]; then
		git -C "$dir" init -q
		git -C "$dir" add .
		git -C "$dir" -c user.email=demo@example.com -c user.name=demo commit -q -m "snapshot: $dir"
		echo "initialized $dir"
	else
		echo "$dir is already a git repository"
	fi
}

cmd="${1:-}"
case "$cmd" in
	up)        require_docker; $COMPOSE up -d --wait; $COMPOSE ps ;;
	down)      $COMPOSE down -v ;;
	ps)        $COMPOSE ps ;;
	pull)      require_docker; docker pull semgrep/semgrep; docker pull aquasec/trivy ;;
	dsn)       echo "$PG_DSN" ;;
	test-pg)   RATCHET_PG_DSN="$PG_DSN" go test ./internal/store/postgres/ -run Integration -v -count=1 ;;
	demo-repo) repo_init "$DEMO" ;;
	scan-demo) require_docker; repo_init "$DEMO"
	           go run ./cmd/ratchet scan --repo "$DEMO" --engines semgrep,trivy \
	               --config deploy/engines.docker.json --data "$DATA" ;;
	scan-pg)   require_docker; repo_init "$DEMO"
	           RATCHET_PG_DSN="$PG_DSN" go run ./cmd/ratchet scan --repo "$DEMO" \
	               --engines semgrep,trivy --config deploy/engines.pg.json --data "$DATA" ;;
	fetch-oss) bash scripts/fetch-oss-java.sh "$OSS"; repo_init "$OSS" ;;
	scan-oss)  require_docker; repo_init "$OSS"
	           go run ./cmd/ratchet scan --repo "$OSS" --engines semgrep \
	               --config deploy/engines.docker.json --data "$DATA" ;;
	serve-pg)  RATCHET_PG_DSN="$PG_DSN" go run ./cmd/ratchet serve --config deploy/engines.pg.json ;;
	check)     go vet ./... && go test ./... ;;
	*)         usage; exit 2 ;;
esac
