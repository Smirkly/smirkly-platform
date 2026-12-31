SHELL := /usr/bin/env bash
.DEFAULT_GOAL := help

-include .env

.PHONY: help init up up-auth-e2e test-auth-e2e test-auth-secrets test-auth-chat-e2e test-auth-access-e2e test-auth-ops-e2e test-auth-devices-e2e up-foundation \
	up-observability up-secrets health-foundation down clean logs ps config \
	validate

PYTHON ?= python3
SMIRKLY_AUTH_PORT ?= 18080
MAILPIT_HTTP_PORT ?= 8025
AUTH_BASE_URL ?= http://127.0.0.1:$(SMIRKLY_AUTH_PORT)
SMIRKLY_CHAT_PORT ?= 18081
CHAT_BASE_URL ?= http://127.0.0.1:$(SMIRKLY_CHAT_PORT)
MAILPIT_BASE_URL ?= http://127.0.0.1:$(MAILPIT_HTTP_PORT)

export SMIRKLY_AUTH_PORT SMIRKLY_CHAT_PORT MAILPIT_HTTP_PORT

help:
	@printf '%s\n' \
	  'make init              Generate ignored local service config, keys, and secret seeds' \
	  'make up                Start auth, chat, and their dependencies' \
	  'make up-auth-e2e       Start auth, OpenBao, PostgreSQL, migrations, and Mailpit' \
	  'make test-auth-e2e     Start dependencies and run the auth lifecycle E2E test' \
	  'make test-auth-chat-e2e Run HTTPS cookie, session and chat integration tests' \
	  'make test-auth-passkeys-e2e Test WebAuthn in Chromium with isolated TLS and Auth' \
	  'make test-auth-mfa-e2e Check TOTP, device trust and recovery over HTTPS' \
	  'make test-auth-qr-e2e  Check two-client QR sign-in and cancellation over HTTPS' \
	  'make test-auth-devices-e2e Check device bindings and security mail over HTTPS' \
	  'make test-auth-account-e2e Verify mailbox changes and account suspension with Chat' \
	  'make test-auth-ops-e2e   Exercise key rotation and recovery in a disposable project' \
	  'make test-auth-access-e2e Check two Chat instances in a disposable project' \
	  'make test-auth-secrets Check rendered credentials and file permissions' \
	  'make up-foundation     Start Mailpit, observability, and local OpenBao' \
	  'make up-observability  Start the complete application and observability stack' \
	  'make up-secrets        Recreate local OpenBao, bootstrap, and Agent' \
	  'make health-foundation Check foundation endpoints and rendered secrets' \
	  'make down              Stop the stack and preserve volumes' \
	  'make clean             Stop the stack and delete local data' \
	  'make logs              Follow service logs' \
	  'make validate          Validate all tracked configuration'

init:
	./scripts/init-local.sh

up: init
	docker compose up --build --detach

up-auth-e2e: init
	docker compose up --build --detach smirkly-auth

test-auth-e2e: up-auth-e2e
	AUTH_BASE_URL="$(AUTH_BASE_URL)" \
	MAILPIT_BASE_URL="$(MAILPIT_BASE_URL)" \
	$(PYTHON) -m unittest -v tests.e2e.test_auth_lifecycle

.PHONY: test-auth-passkeys-e2e
test-auth-passkeys-e2e:
	SMIRKLY_AUTH_CONTEXT="$(SMIRKLY_AUTH_CONTEXT)" ./tests/e2e/run-passkeys.sh

.PHONY: test-auth-mfa-e2e
test-auth-mfa-e2e: up-auth-e2e
	AUTH_BASE_URL="$(AUTH_BASE_URL)" MAILPIT_BASE_URL="$(MAILPIT_BASE_URL)" \
	$(PYTHON) -m unittest -v tests.e2e.test_auth_mfa

.PHONY: test-auth-qr-e2e
test-auth-qr-e2e: up-auth-e2e
	AUTH_BASE_URL="$(AUTH_BASE_URL)" MAILPIT_BASE_URL="$(MAILPIT_BASE_URL)" \
	$(PYTHON) -m unittest -v tests.e2e.test_auth_qr

test-auth-devices-e2e: up-auth-e2e
	AUTH_BASE_URL="$(AUTH_BASE_URL)" MAILPIT_BASE_URL="$(MAILPIT_BASE_URL)" \
	$(PYTHON) -m unittest -v tests.e2e.test_auth_devices

.PHONY: test-auth-account-e2e
test-auth-account-e2e:
	SMIRKLY_AUTH_CONTEXT="$(SMIRKLY_AUTH_CONTEXT)" SMIRKLY_CHAT_CONTEXT="$(SMIRKLY_CHAT_CONTEXT)" \
	PYTHON="$(PYTHON)" ./tests/e2e/run-access.sh account

test-auth-ops-e2e:
	SMIRKLY_AUTH_CONTEXT="$(SMIRKLY_AUTH_CONTEXT)" SMIRKLY_CHAT_CONTEXT="$(SMIRKLY_CHAT_CONTEXT)" \
	PYTHON="$(PYTHON)" ./tests/e2e/run-access.sh operations

test-auth-access-e2e:
	SMIRKLY_AUTH_CONTEXT="$(SMIRKLY_AUTH_CONTEXT)" SMIRKLY_CHAT_CONTEXT="$(SMIRKLY_CHAT_CONTEXT)" \
	PYTHON="$(PYTHON)" ./tests/e2e/run-access.sh

test-auth-chat-e2e: init
	docker compose up --build --wait --wait-timeout 90 --force-recreate smirkly-chat
	AUTH_BASE_URL="$(AUTH_BASE_URL)" CHAT_BASE_URL="$(CHAT_BASE_URL)" \
	MAILPIT_BASE_URL="$(MAILPIT_BASE_URL)" \
	$(PYTHON) -m unittest -v tests.e2e.test_auth_chat

test-auth-secrets: up-secrets
	$(PYTHON) -m unittest -v tests.e2e.test_auth_secdist

up-foundation: up-secrets
	docker compose --profile observability up --wait --wait-timeout 90 mailpit prometheus grafana

up-observability: init
	docker compose --profile observability up --build --detach

up-secrets: init
	docker compose up --wait --wait-timeout 90 --force-recreate \
	  openbao openbao-bootstrap openbao-agent-auth

health-foundation:
	./scripts/check-foundation.sh

down:
	docker compose --profile observability down --remove-orphans

clean:
	docker compose --profile observability down --volumes --remove-orphans
	rm -rf .local

logs:
	docker compose --profile observability logs --follow

ps:
	docker compose --profile observability ps

config:
	docker compose --profile observability config

validate:
	bash -n tests/e2e/run-access.sh
	bash -n tests/e2e/run-passkeys.sh
	bash -n scripts/init-local.sh
	bash -n scripts/check-foundation.sh
	sh -n openbao/bootstrap/bootstrap.sh
	$(PYTHON) -m compileall -q tests
	$(PYTHON) -m unittest discover -s tests/unit
	docker compose --env-file .env.example --profile observability config --quiet
	docker compose -f compose.yaml -f tests/e2e/compose.access.yaml config --quiet
	PASSKEY_TEST_DIR="$(CURDIR)/tests" docker compose -f compose.yaml -f tests/e2e/compose.passkeys.yaml config --quiet
	jq empty observability/grafana/dashboards/smirkly-auth.json
	docker run --rm --entrypoint promtool \
	  --volume "$(CURDIR)/observability/prometheus:/etc/prometheus:ro" \
	  prom/prometheus:v3.13.2@sha256:508729e0e2d18e11fd742a5a5ca70e557b940a93948c3c95fd0123a6fd538b69 \
	  check config /etc/prometheus/prometheus.yml
