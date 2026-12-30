#!/usr/bin/env bash
set -euo pipefail

if [ -d "${HOME:-}/.cargo/bin" ]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi

if [ -n "${CARGO_TARGET_DIR:-}" ] && [[ "${CARGO_TARGET_DIR}" != /* ]]; then
  export CARGO_TARGET_DIR="${PWD}/${CARGO_TARGET_DIR}"
fi

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

for forbidden in ".github" "action.yml" "action.yaml" "scripts/action-entrypoint.sh"; do
  if [ -e "${ROOT}/${forbidden}" ] || [ -L "${ROOT}/${forbidden}" ]; then
    echo "ERROR: ${forbidden} must not exist (local CLI and scripts/verify.sh only)" >&2
    exit 1
  fi
done

MSRV_TOOLCHAIN="${MSRV_TOOLCHAIN:-1.98.0}"
STABLE_TOOLCHAIN="${STABLE_TOOLCHAIN:-stable}"

echo "==> rustfmt check (${STABLE_TOOLCHAIN})"
cargo "+${STABLE_TOOLCHAIN}" fmt --all -- --check

echo "==> clippy & tests on MSRV (${MSRV_TOOLCHAIN})"
cargo "+${MSRV_TOOLCHAIN}" clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo "+${MSRV_TOOLCHAIN}" test --locked --workspace --all-targets --all-features
cargo "+${MSRV_TOOLCHAIN}" test --locked --workspace --doc --all-features

echo "==> clippy, tests & release build on stable (${STABLE_TOOLCHAIN})"
cargo "+${STABLE_TOOLCHAIN}" clippy --locked --workspace --all-targets --all-features -- -D warnings
cargo "+${STABLE_TOOLCHAIN}" test --locked --workspace --all-targets --all-features
cargo "+${STABLE_TOOLCHAIN}" test --locked --workspace --doc --all-features
cargo "+${STABLE_TOOLCHAIN}" build --locked --workspace --release --all-features

echo "==> CPython argument-binding oracle (3.12 and 3.13, interpreters provided by uv)"
for py in 3.12 3.13; do
  export UV_PYTHON="${py}"
  uv python install --quiet "${py}" >/dev/null 2>&1 || true
  interp="$(uv python find "${py}")"
  echo "    ${interp}: $("${interp}" -c 'import sys; print(sys.version.split()[0])')"
  SPG_ORACLE_PYTHON="${interp}" cargo "+${STABLE_TOOLCHAIN}" test --locked --test oracle_bind --quiet
done

echo "==> Consumer oracle (pinned type checkers on fixture consumers)"
"${ROOT}/scripts/oracle.sh"

echo "verify.sh: ALL CHECKS PASSED"
