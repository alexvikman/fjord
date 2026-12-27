#!/bin/sh
# Runs Fjord's local quality and security checks (mirroring GitHub Actions CI).
#
# Usage:
#   ./ci/check.sh                     # Run all checks
#   ./ci/check.sh secrets deps        # Run selected checks only
#
# Checks: clippy, test, probe, deps, scripts, secrets
set -eu

ROOT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")/.." && pwd)
cd "$ROOT_DIR"

EXTRA_FEATURES=""
if [ "$(uname -s)" = "Darwin" ] && ! xcrun -sdk macosx metal -v >/dev/null 2>&1; then
    echo "==> Metal Toolchain CLI not available; enabling fjord-app/runtime-shaders"
    EXTRA_FEATURES="fjord-app/runtime-shaders"
fi

run_clippy() {
    echo "==> cargo clippy (default release features)"
    if [ -n "$EXTRA_FEATURES" ]; then
        cargo clippy --locked --workspace --all-targets --features "$EXTRA_FEATURES" -- -D warnings
    else
        cargo clippy --locked --workspace --all-targets -- -D warnings
    fi
    echo "==> cargo clippy (with probe feature)"
    if [ -n "$EXTRA_FEATURES" ]; then
        cargo clippy --locked --workspace --all-targets --features "${EXTRA_FEATURES},fjord-app/probe" -- -D warnings
    else
        cargo clippy --locked --workspace --all-targets --features fjord-app/probe -- -D warnings
    fi
}

run_test() {
    echo "==> cargo test"
    if [ -n "$EXTRA_FEATURES" ]; then
        cargo test --locked --workspace --features "${EXTRA_FEATURES},fjord-app/probe" --no-fail-fast
    else
        cargo test --locked --workspace --features fjord-app/probe --no-fail-fast
    fi
}

run_probe() {
    echo "==> fjord-app --probe --self-check"
    if [ -n "$EXTRA_FEATURES" ]; then
        cargo run --locked -p fjord-app --features "${EXTRA_FEATURES},fjord-app/probe" -- --probe --self-check
    else
        cargo run --locked -p fjord-app --features fjord-app/probe -- --probe --self-check
    fi
}

run_deps() {
    echo "==> cargo deny"
    cargo deny --locked check
    echo "==> cargo vet"
    cargo vet --locked
}

run_scripts() {
    echo "==> shellcheck"
    shellcheck ci/*.sh ci/docker-probe/*.sh scripts/*.sh .githooks/pre-commit
}

run_secrets() {
    echo "==> gitleaks"
    gitleaks git --redact --no-banner .
}

if [ "$#" -eq 0 ]; then
    set -- clippy test probe deps scripts secrets
fi

for step in "$@"; do
    case "$step" in
        clippy) run_clippy ;;
        test) run_test ;;
        probe) run_probe ;;
        deps) run_deps ;;
        scripts) run_scripts ;;
        secrets) run_secrets ;;
        *)
            echo "check.sh: unknown check '$step' (expected: clippy, test, probe, deps, scripts, secrets)" >&2
            exit 2 ;;
    esac
done

echo "==> All requested checks passed."
