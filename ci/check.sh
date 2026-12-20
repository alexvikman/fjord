#!/bin/sh
# Runs Fjord's local quality and security checks (mirroring GitHub Actions CI).
#
# Usage:
#   ./ci/check.sh                     # Run all checks
#   ./ci/check.sh secrets deps        # Run selected checks only
#
# Checks: clippy, test, deps, scripts, secrets
set -eu

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT_DIR"

run_clippy() {
    echo "==> cargo clippy"
    cargo clippy --locked --workspace --all-targets -- -D warnings
}

run_test() {
    echo "==> cargo test"
    cargo test --locked --workspace --no-fail-fast
}

run_deps() {
    echo "==> cargo deny"
    cargo deny --locked check
    echo "==> cargo vet"
    cargo vet --locked
}

run_scripts() {
    echo "==> shellcheck"
    shellcheck ci/*.sh scripts/*.sh .githooks/pre-commit
}

run_secrets() {
    echo "==> gitleaks"
    gitleaks git --redact --no-banner .
}

if [ "$#" -eq 0 ]; then
    set -- clippy test deps scripts secrets
fi

for step in "$@"; do
    case "$step" in
        clippy) run_clippy ;;
        test) run_test ;;
        deps) run_deps ;;
        scripts) run_scripts ;;
        secrets) run_secrets ;;
        *)
            echo "check.sh: unknown check '$step' (expected: clippy, test, deps, scripts, secrets)" >&2
            exit 2 ;;
    esac
done

echo "==> All requested checks passed."
