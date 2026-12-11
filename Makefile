# Every workflow is a make target. `make help` lists them.
VENV := .venv
PY := $(VENV)/bin/python
NAC := $(VENV)/bin/nac
GROUP ?= core
# Containerlab is setuid for clab_admins members: `make up SUDO=` runs it without sudo.
SUDO ?= sudo
SHELL_SCRIPTS = $(wildcard scripts/*.sh lab/common.sh lab/nodes/*/*.sh lab/nodes/radius/quarantine-check)

.DEFAULT_GOAL := help
.PHONY: help preflight venv secrets pki crl render dirs build images spike radius-only up smoke scenarios \
	sessions destroy redeploy test lint golden ci clean shell-sw1

help: ## List targets
	@grep -E '^[a-zA-Z0-9_-]+:.*## ' $(MAKEFILE_LIST) | awk -F':.*## ' '{printf "  %-12s %s\n", $$1, $$2}'

preflight: ## Check tools and load kernel modules (sudo)
	bash scripts/preflight.sh

$(VENV)/.installed: pyproject.toml
	python3 -m venv $(VENV)
	$(VENV)/bin/pip install -q -e '.[dev]'
	touch $@

venv: $(VENV)/.installed ## Create .venv and install the package with dev extras

secrets: ## Generate missing secrets into build/secrets
	bash scripts/secrets.sh

pki: ## Build the lab PKI and stage it into build/pki
	bash scripts/build_pki.sh
	bash scripts/stage_pki.sh

crl: ## Reissue the CRL
	bash scripts/crl.sh

render: venv secrets ## Render FreeRADIUS data, nacd.yaml and supplicant configs into build/
	$(NAC) render --policy policy/nac.yaml --secrets build/secrets -o build

dirs: ## Create every bind-mount source (W12, W43)
	install -d build/hosts/h3 build/hosts/h4 build/pki/hosts/h3 build/pki/hosts/h4 build/live/incidents
	install -d -m 0777 build/events
	test -e build/live/quarantine || touch build/live/quarantine

build: pki render dirs ## Everything the lab mounts

images: ## Build naclab/node and naclab/radius
	docker build -t naclab/node:latest -f images/node/Dockerfile .
	docker build -t naclab/radius:latest -f images/radius/Dockerfile .

spike: ## Phase 2 data-plane spike: deploy, check, destroy (sudo)
	$(SUDO) containerlab deploy -t lab/spike.clab.yml --reconfigure
	bash scripts/spike.sh; rc=$$?; $(SUDO) containerlab destroy -t lab/spike.clab.yml --cleanup; exit $$rc

radius-only: build ## Phase 6 FreeRADIUS-only lab and self-test (sudo)
	SUDO=$(SUDO) bash scripts/radius_only.sh

up: build ## Deploy the full lab and wait for every node (sudo)
	$(SUDO) containerlab deploy -t lab/nac.clab.yml --reconfigure
	bash scripts/wait_lab.sh 240

smoke: ## Default port states, DHCP and reachability
	bash scripts/smoke.sh

scenarios: venv ## Run lab scenarios (GROUP=core|slow|all)
	$(NAC) lab scenarios --group $(GROUP)

sessions: ## Show the switch's port sessions
	curl -s http://172.20.25.11:9200/sessions | python3 -m json.tool

destroy: ## Destroy the full lab (sudo)
	$(SUDO) containerlab destroy -t lab/nac.clab.yml --cleanup

redeploy: destroy up ## Destroy, then deploy again

test: venv ## Unit tests
	$(PY) -m pytest

lint: venv ## ruff, shellcheck, policy lint, every YAML parses
	$(VENV)/bin/ruff check .
	shellcheck -x -e SC1091 $(SHELL_SCRIPTS)
	$(NAC) lint --policy policy/nac.yaml
	find . \( -path ./.venv -o -path './lab/clab-*' -o -path ./.git \) -prune -o \( -name '*.yml' -o -name '*.yaml' \) -print \
	  | $(PY) -c 'import sys, yaml; [list(yaml.safe_load_all(open(f.strip()))) for f in sys.stdin]; print("yaml ok")'

golden: venv ## Render with the fixture secrets into tests/golden
	rm -rf tests/golden
	$(NAC) render --policy policy/nac.yaml --secrets tests/fixtures/secrets -o tests/golden

ci: lint test ## What the unit CI job runs, plus a golden diff
	rm -rf build/golden-check
	$(NAC) render --policy policy/nac.yaml --secrets tests/fixtures/secrets -o build/golden-check >/dev/null
	diff -r build/golden-check tests/golden
	@echo "golden ok"

clean: destroy ## Remove generated files; CLEAN_SECRETS=1 also removes build/secrets
	rm -rf pki/out reports lab/clab-*
	if [ "$(CLEAN_SECRETS)" = "1" ]; then rm -rf build; else find build -mindepth 1 -maxdepth 1 ! -name secrets -exec rm -rf {} +; fi

shell-sw1: ## Shell on the access switch
	docker exec -it clab-nac-sw1 bash
