#!/usr/bin/env bash
set -euo pipefail

if [ -d "${HOME:-}/.cargo/bin" ]; then
  export PATH="${HOME}/.cargo/bin:${PATH}"
fi
if [ -d "${HOME:-}/.local/bin" ]; then
  export PATH="${HOME}/.local/bin:${PATH}"
fi

if [ -n "${CARGO_TARGET_DIR:-}" ] && [[ "${CARGO_TARGET_DIR}" != /* ]]; then
  export CARGO_TARGET_DIR="${PWD}/${CARGO_TARGET_DIR}"
fi

ROOT="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CDPATH='' cd "${ROOT}"

for forbidden in ".github" "action.yml" "action.yaml" "scripts/action-entrypoint.sh"; do
  if [ -e "${ROOT}/${forbidden}" ] || [ -L "${ROOT}/${forbidden}" ]; then
    echo "ERROR: ${forbidden} must not exist (local CLI and scripts/verify.sh only)" >&2
    exit 1
  fi
done

MSRV_TOOLCHAIN="${MSRV_TOOLCHAIN:-1.98.0}"
STABLE_TOOLCHAIN="${STABLE_TOOLCHAIN:-stable}"
SPG_OFFLINE="${SPG_OFFLINE:-1}"
SPG_NETWORK_ORACLES="${SPG_NETWORK_ORACLES:-0}"
TARGET_DIR="${CARGO_TARGET_DIR:-${ROOT}/target}"

CARGO_LOCK_FLAGS=(--locked)
if [ "${SPG_OFFLINE}" = "1" ]; then
  CARGO_LOCK_FLAGS=(--locked --offline)
fi

TMP="$(mktemp -d "${TMPDIR:-/tmp}/spg-verify.XXXXXX")"
trap 'rm -rf "${TMP}"' EXIT

echo "==> rustfmt check (${STABLE_TOOLCHAIN})"
cargo "+${STABLE_TOOLCHAIN}" fmt --all -- --check

echo "==> clippy & tests on MSRV (${MSRV_TOOLCHAIN})"
cargo "+${MSRV_TOOLCHAIN}" clippy "${CARGO_LOCK_FLAGS[@]}" --workspace --all-targets --all-features -- -D warnings
cargo "+${MSRV_TOOLCHAIN}" test "${CARGO_LOCK_FLAGS[@]}" --workspace --all-targets --all-features
cargo "+${MSRV_TOOLCHAIN}" test "${CARGO_LOCK_FLAGS[@]}" --workspace --doc --all-features

echo "==> clippy, tests & release build on stable (${STABLE_TOOLCHAIN})"
cargo "+${STABLE_TOOLCHAIN}" clippy "${CARGO_LOCK_FLAGS[@]}" --workspace --all-targets --all-features -- -D warnings
cargo "+${STABLE_TOOLCHAIN}" test "${CARGO_LOCK_FLAGS[@]}" --workspace --all-targets --all-features
cargo "+${STABLE_TOOLCHAIN}" test "${CARGO_LOCK_FLAGS[@]}" --workspace --doc --all-features
cargo "+${STABLE_TOOLCHAIN}" build "${CARGO_LOCK_FLAGS[@]}" --workspace --release --all-features --bins --examples

echo "==> CPython argument-binding oracle (3.12 and 3.13)"
find_python() {
  local ver="$1"
  local found=""
  if command -v uv >/dev/null 2>&1; then
    if [ "${SPG_OFFLINE}" = "1" ]; then
      found="$(uv python find --offline "${ver}" 2>/dev/null || true)"
    else
      found="$(uv python find "${ver}" 2>/dev/null || true)"
      if [ -z "${found}" ]; then
        uv python install --quiet "${ver}" >/dev/null 2>&1 || true
        found="$(uv python find "${ver}" 2>/dev/null || true)"
      fi
    fi
  fi
  if [ -z "${found}" ]; then
    found="$(command -v "python${ver}" 2>/dev/null || true)"
  fi
  printf '%s' "${found}"
}

for py in 3.12 3.13; do
  interp="$(find_python "${py}")"
  if [ -z "${interp}" ] || [ ! -x "${interp}" ]; then
    echo "ERROR: Python ${py} interpreter not found (SPG_OFFLINE=${SPG_OFFLINE}); both 3.12 and 3.13 are required" >&2
    exit 1
  fi
  py_ver="$("${interp}" -I -B -c 'import sys; print(sys.version.split()[0])')"
  echo "    ${interp}: ${py_ver}"
  SPG_ORACLE_PYTHON="${interp}" cargo "+${STABLE_TOOLCHAIN}" test "${CARGO_LOCK_FLAGS[@]}" --test oracle_bind --quiet
done

echo "==> docs/rules.md drift check"
"${TARGET_DIR}/release/semver-poly-guard" rules --format markdown > "${TMP}/rules.md"
diff -u docs/rules.md "${TMP}/rules.md"

echo "==> deterministic release benchmark smoke gate"
"${TARGET_DIR}/release/examples/solver_bench" --json > "${TMP}/bench.json"
python3 -I -B - "${TMP}/bench.json" <<'PY'
import json, pathlib, sys
d = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))
if "diamonds" not in d or len(d["diamonds"]) < 5:
    raise SystemExit("ERROR: missing diamond scaling rows in solver_bench JSON")
for row in d["diamonds"]:
    depth = row["depth"]
    conflicts = row["conflicts"]
    decisions = row["decisions"]
    if conflicts > 4 * depth:
        raise SystemExit(f"ERROR: depth-{depth} diamond took {conflicts} conflicts (> 4*D)")
    if decisions > depth * (depth + 1):
        raise SystemExit(f"ERROR: depth-{depth} diamond took {decisions} decisions (> D*(D+1))")
if "range_ops_per_sec" not in d or d["range_ops_per_sec"] <= 0:
    raise SystemExit("ERROR: invalid range_ops_per_sec in solver_bench JSON")
if "fixtures" not in d or len(d["fixtures"]) < 5:
    raise SystemExit("ERROR: missing fixture rows in solver_bench JSON")
print(
    "    solver_bench ok:",
    len(d["diamonds"]),
    "diamond depths,",
    round(d["range_ops_per_sec"]),
    "range ops/s",
)
PY

echo "==> Consumer oracle (pinned type checkers on fixture consumers)"
if [ "${SPG_NETWORK_ORACLES}" = "1" ] || {
  [ -f "${ROOT}/.toolchain/oracle/pyright/.integrity" ] &&
  [ -f "${ROOT}/.toolchain/oracle/typescript-5.0.4/.integrity" ] &&
  [ -f "${ROOT}/.toolchain/oracle/typescript-5.9.3/.integrity" ];
}; then
  "${ROOT}/scripts/oracle.sh"
else
  echo "    skipped offline (pinned .toolchain/oracle cache not present; set SPG_NETWORK_ORACLES=1 to fetch and run)"
fi

echo "verify.sh: ALL CHECKS PASSED"
