# SPDX-FileCopyrightText: 2026 Navid Yaghoobi
# SPDX-License-Identifier: MIT

TARGET := "thorcon"
BIN := "./bin/"
ZIG := zig
ZIG_OUT := "./zig-out/"
ZIG_CACHE_DIR := "./zig-cache/"
ZIG_CACHE_HIDDEN_DIR := "./.zig-cache/"
ZIG_TEST_DIR := "./tests/"
ZIG_TEST_OUT_DIR := "./test-out/"
ZOG_PKG = "./zig-pkg"
LOG_DIR = "./log/"
ZIG_KCOV_DIR := "./.coverage/"
PKG_MANAGER ?= $(shell command -v dnf yum|head -n1)
PRE_COMMIT = $(shell command -v bin/venv/bin/pre-commit ~/.local/bin/pre-commit pre-commit | head -n1)
SELINUXOPT ?= $(shell test -x /usr/sbin/selinuxenabled && selinuxenabled && echo -Z)
DESTDIR = /usr/bin
RELEASE_MODE = -Doptimize=ReleaseSafe
VERSION_FLAG = $(if $(VERSION),-Dversion="$(VERSION)")
BENCHMARK_DIR = /tmp/thorcon_benchmark_dir/
CPU_ARCH ?=
SYSTEM_SECCOMP ?= 0
ifeq ($(filter 0 1,$(SYSTEM_SECCOMP)),)
$(error SYSTEM_SECCOMP must be 0 or 1)
endif
ABI ?= $(if $(filter 1,$(SYSTEM_SECCOMP)),gnu,musl)
SECCOMP_FLAG = $(if $(filter 1,$(SYSTEM_SECCOMP)),-Dsystem-seccomp=true)
LINUX_BUILDS := build.x86_64.gnu build.x86_64.musl build.aarch64.gnu build.aarch64.musl

.PHONY: build
build: ## Build bin/thorcon (SYSTEM_SECCOMP=1 selects the native GNU build with system libseccomp)
	$(ZIG) build $(RELEASE_MODE) $(VERSION_FLAG) $(if $(CPU_ARCH),-Dcpu_arch=$(CPU_ARCH)) -Dabi=$(ABI) $(SECCOMP_FLAG)
	@mkdir -p $(BIN)
	@cp -f $(ZIG_OUT)/bin/$(TARGET) $(BIN)

.PHONY: build.all $(LINUX_BUILDS)
build.all: $(LINUX_BUILDS) ## Build all four Linux binaries in bin/

build.x86_64.gnu:   ## Build Linux x86_64 with glibc
build.x86_64.musl:  ## Build Linux x86_64 with musl
build.aarch64.gnu:  ## Build Linux ARM64 with glibc
build.aarch64.musl: ## Build Linux ARM64 with musl

# Separate install prefixes keep parallel builds independent of bin/thorcon.
$(LINUX_BUILDS): build.%:
	$(ZIG) build $(RELEASE_MODE) $(VERSION_FLAG) -Dtarget=$(subst .,-linux-,$*) --prefix $(ZIG_OUT)$*
	@mkdir -p $(BIN)
	@cp -f $(ZIG_OUT)$*/bin/$(TARGET) $(BIN)$(TARGET)-$(subst .,-linux-,$*)

.PHONY: docs
docs: ## Generate documentations
	$(ZIG) build docs

.PHONY: clean
clean:
	@rm -rf $(ZIG_OUT)
	@rm -rf $(ZIG_CACHE_DIR)
	@rm -rf $(ZIG_CACHE_HIDDEN_DIR)
	@rm -rf $(ZIG_KCOV_DIR)
	@rm -rf $(ZIG_TEST_OUT_DIR)
	@rm -rf $(BIN)
	@rm -rf $(ZOG_PKG)
	@rm -rf $(LOG_DIR)

.PHONY: install
install:    ## Install binary
	@install ${SELINUXOPT} -D -m0755 $(BIN)/$(TARGET) $(DESTDIR)/$(TARGET)

.PHONY: uninstall
uninstall:  ## Uninstall binary
	@rm -f $(DESTDIR)/$(TARGET)

.PHONY: validate
validate: pre-commit codespell fmt test.spdx test ## Check pre-commit, spelling, formatting, SPDX headers and unit tests

#=================================================
# Required tools installation tartgets
#=================================================

.PHONY: install.tools
install.tools: .install.pre-commit .install.codespell .install.kcov .install.hyperfine ## Install needed tools

.PHONY: .install.pre-commit
.install.pre-commit:
	if [ -z "$(PRE_COMMIT)" ]; then \
		python3 -m pip install --user pre-commit; \
	fi

.PHONY: .install.codespell
.install.codespell:
	sudo ${PKG_MANAGER} -y install codespell

.PHONY: .install.kcov
.install.kcov:
	sudo ${PKG_MANAGER} -y install kcov

.PHONY: .install.hyperfine
.install.hyperfine:
	sudo ${PKG_MANAGER} -y install hyperfine

#=================================================
# Testing (units, functionality, ...) targets
#=================================================

.PHONY: test
test: ## Run unit tests
	$(ZIG) build test -Dabi=$(ABI) $(SECCOMP_FLAG)

.PHONY: test.spdx
test.spdx: ## Check first-party SPDX headers
	python3 tools/check-spdx.py

.PHONY: test.oci
test.oci: build ## Run OCI runtime tool tests
	bash tools/oci_runtime_tests.sh

.PHONY: coverage
coverage: test ## Measure unit tests and CLI help against the Thorcon executable
	$(ZIG) build cov -Dabi=$(ABI) $(SECCOMP_FLAG)

.PHONY: benchmark
benchmark: ## Run benchmark
	rm -rf $(BENCHMARK_DIR)
	sudo sh tools/benchmark_exec.sh -s default $(BENCHMARK_DIR) \
		thorcon=/usr/bin/thorcon \
		crun=/usr/bin/crun \
		runc=/usr/bin/runc \
		youki=/usr/bin/youki

#=================================================
# Linting/Formatting/Code Validation targets
#=================================================

.PHONY: pre-commit
pre-commit:   ## Run pre-commit
ifeq ($(PRE_COMMIT),)
	@echo "FATAL: pre-commit was not found, make .install.pre-commit to installing it." >&2
	@exit 2
endif
	$(PRE_COMMIT) run -a

.PHONY: fmt
fmt: ## Check formatting
	$(ZIG) build fmt

.PHONY: codespell
codespell: ## Run codespell
	@echo "running codespell"
	@codespell -S ./tests/oci-runtime-tests,./.git,./zig-out,./zig-pkg,tutorial -L 'ACCES,WRONLY'

_HLP_TGTS_RX = '^[[:print:]]+:.*?\#\# .*$$'
_HLP_TGTS_CMD = grep -E $(_HLP_TGTS_RX) $(MAKEFILE_LIST)
_HLP_TGTS_LEN = $(shell $(_HLP_TGTS_CMD) | cut -d : -f 1 | wc -L)
_HLPFMT = "%-$(_HLP_TGTS_LEN)s %s\n"
.PHONY: help
help: ## Print listing of key targets with their descriptions
	@printf $(_HLPFMT) "Target:" "Description:"
	@printf $(_HLPFMT) "--------------" "--------------------"
	@$(_HLP_TGTS_CMD) | sort | \
		awk 'BEGIN {FS = ":(.*)?## "}; \
			{printf $(_HLPFMT), $$1, $$2}'
