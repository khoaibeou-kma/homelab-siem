# homelab-siem - make targets (works in cmd.exe and POSIX shells)
ifeq ($(OS),Windows_NT)
PYTHON ?= python
PY := .venv/Scripts/python.exe
else
PYTHON ?= python3
PY := .venv/bin/python
endif

COMPOSE := docker compose --env-file .env
WAIT_TIMEOUT ?= 600

.PHONY: help init setup up upgrade-security lan docker-logs down logs simulate test lint validate verify clean remote firewall-remote

help:
	@echo homelab-siem targets:
	@echo   make setup     - prepare local credentials and start the demo
	@echo   make init      - generate missing credentials and install dev dependencies
	@echo   make up        - start local stack with demo data
	@echo   make remote    - up + expose the Dashboards UI via TLS gateway (profile remote)
	@echo   make down      - stop stack
	@echo   make logs      - tail all container logs
	@echo   make verify    - check healthy services and fresh alerts from inert fixtures
	@echo   make test      - run pytest (rule fixtures, normalization, engine units)
	@echo   make lint      - ruff check + format check
	@echo   make validate  - validate Compose and run Vector tests
	@echo   make clean     - stop stack and delete volumes (data loss!)

init:
	$(PYTHON) scripts/init_env.py --force
	$(PYTHON) -m venv .venv
	$(PY) -m pip install --quiet -r requirements.txt -r requirements-dev.txt -e ".[dev]"

setup:
	"$(MAKE)" init
	"$(MAKE)" up

up:
	$(COMPOSE) --profile demo up -d --build --wait --wait-timeout $(WAIT_TIMEOUT) opensearch opensearch-dashboards vector detector loggen
	$(COMPOSE) run --rm --no-deps dashboards-import
	@echo "Local dashboard address:"
	@$(COMPOSE) port opensearch-dashboards 5601

lan:
	$(COMPOSE) -f docker-compose.yml -f compose.lan.yml config --quiet
	"$(MAKE)" up
	$(COMPOSE) -f docker-compose.yml -f compose.lan.yml up -d --wait vector

docker-logs:
	"$(MAKE)" up
	$(COMPOSE) --profile docker-logs up -d vector-docker

remote:
	"$(MAKE)" up WAIT_TIMEOUT=$(WAIT_TIMEOUT)
	$(COMPOSE) --profile remote up -d --build gateway
	@echo "Remote HTTPS gateway address (self-signed certificate):"
	@$(COMPOSE) --profile remote port gateway 8443

down:
	$(COMPOSE) --profile demo --profile remote --profile docker-logs down

logs:
	$(COMPOSE) logs -f --tail=100

simulate:
	$(COMPOSE) run --rm detector python -m detector.simulate

test:
	$(PY) -m pytest

lint:
	$(PY) -m ruff check detector scripts tests
	$(PY) -m ruff format --check detector scripts tests

validate:
	$(COMPOSE) config --quiet
	$(COMPOSE) run --rm --no-deps vector validate --no-environment /etc/vector/vector.toml
	$(COMPOSE) run --rm --no-deps vector test /etc/vector/vector.toml

clean:
	$(COMPOSE) --profile demo --profile remote --profile docker-logs down -v --remove-orphans

verify:
	$(PY) scripts/validate.py --compose "$(COMPOSE)"

upgrade-security: init
	$(COMPOSE) up -d --wait --wait-timeout $(WAIT_TIMEOUT) opensearch
	$(PY) scripts/migrate_dashboards.py --compose "$(COMPOSE)"
	"$(MAKE)" up
