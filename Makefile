# MasterVPN development commands. `make` lists them.
.DEFAULT_GOAL := help
.PHONY: help build run web check package package-linux package-windows package-macos

ifeq ($(OS),Windows_NT)
HOST := windows
else ifeq ($(shell uname -s),Darwin)
HOST := macos
else
HOST := linux
endif

# nvm's lazy loading keeps node off PATH until a shell first uses it; fall back
# to the installed version that .nvmrc names.
ifeq ($(shell command -v npm 2>/dev/null),)
NODE_BIN := $(firstword $(wildcard $(HOME)/.nvm/versions/node/v$(shell cat .nvmrc 2>/dev/null)*/bin))
ifneq ($(NODE_BIN),)
export PATH := $(NODE_BIN):$(PATH)
endif
endif

help:
	@echo "make build            Build the desktop app and the controller (debug)"
	@echo "make run              Run the desktop app with live reload"
	@echo "make web              Run the browser preview at http://127.0.0.1:1420"
	@echo "make check            Run the type, test, lint and format checks"
	@echo "make package          Build the release package for this OS ($(HOST))"
	@echo "make package-linux    App + controller .deb and APT repo in target/package/linux"
	@echo "make package-windows  Signed MSI (on Windows; unverified draft)"
	@echo "make package-macos    Signed, notarized DMG (on macOS; unverified draft)"

# Installs JavaScript dependencies only when they are missing.
node_modules:
	npm ci

# target/debug/mastervpn-desktop (frontend embedded) and target/debug/mastervpn-service.
build: | node_modules
	npm run desktop:build -- --debug --no-bundle
	cargo build -p mastervpn-service --locked

run: | node_modules
	npm run desktop

web: | node_modules
	npm run dev

check: | node_modules
	npm run build
	npm run types:check
	npm test
	cargo test --workspace --locked
	cargo clippy --workspace --all-targets --locked -- -D warnings
	npm run format:check
	cargo fmt --all -- --check

# Each release script can only build for the OS it runs on.
require_host = $(if $(filter $(1),$(HOST)),,$(error $@ must run on $(1); this is $(HOST)))

package: package-$(HOST)

# target/package/linux/<codename>/mastervpn_<version>_<arch>.deb: the desktop
# app, the controller service, its polkit policy and the bundled OpenVPN
# library, plus an APT repository. The repository is signed when
# MASTERVPN_SIGNING_KEY is set, else built unsigned for local testing.
package-linux:
	$(call require_host,linux)
	rm -rf target/package/linux
	python3 scripts/linux/build_release.py target/package/linux $(if $(MASTERVPN_SIGNING_KEY),,--unsigned)
	@printf '\nPackage: %s\n' $(CURDIR)/target/package/linux/*/mastervpn_*.deb

# target/release/bundle/msi/*.msi. Needs the signing and WireGuardNT variables
# that the script's header lists.
package-windows:
	$(call require_host,windows)
	powershell -NoProfile -ExecutionPolicy Bypass -File packaging/windows/build-installer.ps1

# target/macos-release/MasterVPN.dmg. Needs the Apple signing and notarization
# variables that the script's header lists.
package-macos:
	$(call require_host,macos)
	packaging/macos/build-dmg.sh
