# chutes-tdx-measure. See BUILD.md.
PYTHON ?= python3

# chutes-attest: the commit pyproject.toml names; requirements.lock pins GitHub's archive of it with
# its sha256 (pip's hash mode cannot hash a git checkout).
ATTEST_REPO = https://github.com/chutesai/chutes-attest
ATTEST_COMMIT := $(shell sed -n 's|.*"chutes-attest @ git+$(ATTEST_REPO)@\([0-9a-f]\{40\}\)".*|\1|p' pyproject.toml)
ATTEST_SHA256 := $(shell sed -n '/^chutes-attest @ /{n;s|^ *--hash=sha256:\([0-9a-f]\{64\}\).*|\1|p;}' requirements.lock)
ATTEST_OUT = out/attest

.PHONY: test vectors mutants lock attest-archive

test:
	PYTHONPATH=. $(PYTHON) -m pytest -q -p no:cacheprovider tests

vectors:
	cd spec/vectors && sha256sum -c SHA256SUMS

mutants:
	$(PYTHON) mutants/run.py --python $(PYTHON) --out mutants-result.json

# requirements.lock and requirements-test.lock: the dependencies and pytest with hashes (uv pip
# compile from standard input; Python 3.12; no annotations). Each starts with its comment line.
lock:
	{ echo "# chutes-tdx-measure's dependencies, chutes-attest included, pinned with hashes (pip install --require-hashes -r requirements.lock)."; \
	  printf 'chutes-attest @ $(ATTEST_REPO)/archive/$(ATTEST_COMMIT).tar.gz\ncryptography>=46.0.5\ndcap-qvl==0.5.3\nhttpx>=0.28.1,<1\n' | uv pip compile --generate-hashes --no-annotate --no-header --python-version 3.12 -; } > requirements.lock
	{ echo "# The tests' runner for CI (ubuntu-24.04, Python 3.12), pinned with hashes (pip install --require-hashes -r requirements-test.lock)."; \
	  echo 'pytest==8.4.2' | uv pip compile --generate-hashes --no-annotate --no-header --python-version 3.12 -; } > requirements-test.lock

# The chutes-attest archive requirements.lock pins is the commit pyproject.toml names: its sha256,
# the commit id git archive writes into it, and its files against a clone of that commit.
attest-archive:
	test -n "$(ATTEST_COMMIT)" && test -n "$(ATTEST_SHA256)"
	rm -rf $(ATTEST_OUT) && mkdir -p $(ATTEST_OUT)/archive
	curl -fsSL -o $(ATTEST_OUT)/archive.tar.gz $(ATTEST_REPO)/archive/$(ATTEST_COMMIT).tar.gz
	echo "$(ATTEST_SHA256)  $(ATTEST_OUT)/archive.tar.gz" | sha256sum -c
	test "$$(gzip -dc $(ATTEST_OUT)/archive.tar.gz | git get-tar-commit-id)" = "$(ATTEST_COMMIT)"
	tar -xzf $(ATTEST_OUT)/archive.tar.gz -C $(ATTEST_OUT)/archive --strip-components=1
	git init -q $(ATTEST_OUT)/clone
	git -C $(ATTEST_OUT)/clone fetch -q --depth 1 $(ATTEST_REPO) $(ATTEST_COMMIT)
	git -C $(ATTEST_OUT)/clone -c advice.detachedHead=false checkout -q FETCH_HEAD
	test "$$(git -C $(ATTEST_OUT)/clone rev-parse HEAD)" = "$(ATTEST_COMMIT)"
	diff -r --exclude=.git $(ATTEST_OUT)/clone $(ATTEST_OUT)/archive
	@echo "chutes-attest $(ATTEST_COMMIT): archive sha256 $(ATTEST_SHA256) is that commit's tree"
