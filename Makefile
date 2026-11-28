# Thin wrapper: every target forwards to scripts/dev.sh so the same behaviour is
# available with or without make installed.
.PHONY: help up down ps pull dsn test-pg demo-repo scan-demo scan-pg \
        fetch-oss scan-oss serve-pg check

help:
	@bash scripts/dev.sh help

up:
	@bash scripts/dev.sh up

down:
	@bash scripts/dev.sh down

ps:
	@bash scripts/dev.sh ps

pull:
	@bash scripts/dev.sh pull

dsn:
	@bash scripts/dev.sh dsn

test-pg:
	@bash scripts/dev.sh test-pg

demo-repo:
	@bash scripts/dev.sh demo-repo

scan-demo:
	@bash scripts/dev.sh scan-demo

scan-pg:
	@bash scripts/dev.sh scan-pg

fetch-oss:
	@bash scripts/dev.sh fetch-oss

scan-oss:
	@bash scripts/dev.sh scan-oss

serve-pg:
	@bash scripts/dev.sh serve-pg

check:
	@bash scripts/dev.sh check
