# Local mirror of .github/workflows/tests.yml. `make ci` runs the same commands in the same order, from
# the exact pins in web/requirements.txt and requirements-dev.txt. `make hooks` installs a pre-push hook.
PY   ?= python3
VENV ?= .venv
VPY  := $(VENV)/bin/python

.DEFAULT_GOAL := help
.PHONY: help venv ci hooks

help: ## List targets
	@grep -E '^[a-z-]+:.*## ' $(MAKEFILE_LIST) | sed 's/:.*## /\t/'

venv: ## Create .venv with the CI pins (web/requirements.txt + requirements-dev.txt)
	@test -x $(VPY) || $(PY) -m venv $(VENV)
	$(VPY) -m pip install -q -r web/requirements.txt -r requirements-dev.txt

ci: venv ## Everything tests.yml runs: pytest, the stdlib-only CLI check, the web image build
	$(VPY) -m pytest -q
	$(VPY) -I provision_agent.py --help > /dev/null
	@docker info >/dev/null 2>&1 || { echo "make ci: the Docker daemon is not running (start Colima or Docker Desktop); CI builds the image" >&2; exit 1; }
	docker build -t fsoc-agent-provisioner .

hooks: venv ## Install the pre-push hook (pytest, the first gate CI runs)
	@src=.githooks/pre-push; \
	g_raw="$$(git config --global core.hooksPath || true)"; \
	case "$$g_raw" in "~"*) g="$$HOME$${g_raw#\~}";; *) g="$$g_raw";; esac; \
	d="$$(git rev-parse --path-format=absolute --git-common-dir)/hooks"; \
	if [ -n "$$g" ] && { [ "$$d" = "$$g" ] || { [ -d "$$g" ] && [ -d "$$d" ] && [ "$$(cd "$$g" && pwd -P)" = "$$(cd "$$d" && pwd -P)" ]; }; }; then \
		echo "hooks: refusing: $$d is the global core.hooksPath ($$g); this target never writes there" >&2; exit 1; fi; \
	mkdir -p "$$d" && \
	if [ -e "$$d/pre-push" ] && ! cmp -s "$$src" "$$d/pre-push"; then mv "$$d/pre-push" "$$d/pre-push.previous" && echo "hooks: existing pre-push kept as $$d/pre-push.previous"; fi; \
	cp "$$src" "$$d/pre-push" && chmod +x "$$d/pre-push" && echo "pre-push hook installed: $$d/pre-push"
