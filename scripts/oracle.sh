#!/usr/bin/env bash
# Differential oracle: compile/type-check consumer fixtures against OLD and NEW fixture packages with pinned,
# integrity-checked checkers, and compare with each fixture's `expect:` header.
#   expect: old-ok new-error   -> the change breaks this consumer (the tool must report a finding)
#   expect: ok                 -> the change is compatible for this consumer
set -euo pipefail

ROOT="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CDPATH='' cd "${ROOT}"
TOOLS="${ROOT}/.toolchain/oracle"
mkdir -p "${TOOLS}"

PYRIGHT_VERSION="1.1.414"
TS_OLD_VERSION="5.0.4"
TS_OLD_INTEGRITY="sha512-cW9T5W9xY37cc+jfEnaUvX91foxtHkza3Nw3wkoF4sSlKn0MONdkdEndig/qPBWXNkmplh3NzayQzCiHM4/hqw=="
TS_NEW_VERSION="5.9.3"
TS_NEW_INTEGRITY="sha512-jl1vZzPDinLr9eUt3J/t7V6FgNEw9QjvBPdysz9KfQDD41fQrC2Y4vKQdiaUpFT4bXlb1RHhLpp8wtm6M5TgSw=="
PYRIGHT_INTEGRITY="sha512-FPZZb51jepDX4eP7TEYDeNFtmE3WgwkkEcJpvH3/QmUSsj0EAy3LXu+xB4T/FWDejtsXlCfFr/rbWFjwuwuXww=="

fetch_npm() {
  # fetch_npm <name> <version> <integrity> <dest-dir>
  local name="$1" version="$2" integrity="$3" dest="$4"
  if [ -f "${dest}/.integrity" ] && [ "$(cat "${dest}/.integrity")" = "${integrity}" ]; then
    return 0
  fi
  local tmp
  tmp="$(mktemp -d)"
  local base="${name##*/}"
  curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "${tmp}/pkg.tgz" \
    "https://registry.npmjs.org/${name}/-/${base}-${version}.tgz"
  local got
  got="sha512-$(python3 -I -B -c 'import base64,hashlib,pathlib,sys; print(base64.b64encode(hashlib.sha512(pathlib.Path(sys.argv[1]).read_bytes()).digest()).decode())' "${tmp}/pkg.tgz")"
  if [ "${got}" != "${integrity}" ]; then
    echo "integrity mismatch for ${name}@${version}" >&2
    rm -rf "${tmp}"
    return 1
  fi
  rm -rf "${dest}"
  mkdir -p "${dest}"
  tar -xzf "${tmp}/pkg.tgz" -C "${dest}" --strip-components=1
  printf '%s\n' "${integrity}" > "${dest}/.integrity"
  rm -rf "${tmp}"
}

node_rc=0
command -v node >/dev/null 2>&1 || node_rc=$?
if [ "${node_rc}" -ne 0 ]; then
  echo "oracle.sh: node is required" >&2
  exit 1
fi

fail=0
check_expect() {
  # check_expect <label> <expect> <old-errors> <new-errors>
  local label="$1" expect="$2" o="$3" n="$4" ok=1
  case "${expect}" in
    "old-ok new-error")
      if [ "${o}" -ne 0 ] || [ "${n}" -le 0 ]; then
        ok=0
      fi
      ;;
    "ok")
      if [ "${o}" -ne 0 ] || [ "${n}" -ne 0 ]; then
        ok=0
      fi
      ;;
    *)
      echo "    ${label}: unknown expectation '${expect}'"
      ok=0
      ;;
  esac
  if [ "${ok}" -eq 1 ]; then
    printf '    ok    %-40s old=%s new=%s (%s)\n' "${label}" "${o}" "${n}" "${expect}"
  else
    printf '    FAIL  %-40s old=%s new=%s (expected %s)\n' "${label}" "${o}" "${n}" "${expect}"
    fail=1
  fi
}

echo "==> pyright ${PYRIGHT_VERSION} on Python typing fixtures"
fetch_npm pyright "${PYRIGHT_VERSION}" "${PYRIGHT_INTEGRITY}" "${TOOLS}/pyright"
pyright_counts() {
  # pyright_counts <fixture-side-dir> <consumer-dir>: prints "<file> <errors>" per consumer, failing closed on crash.
  local side="$1" consumers="$2" work rc py_rc
  work="$(mktemp -d)"
  cp "${consumers}"/*.py "${work}/"
  printf '{"extraPaths": ["%s"], "pythonVersion": "3.12", "typeCheckingMode": "standard"}\n' "${side}" > "${work}/pyrightconfig.json"
  rc=0
  (
    CDPATH='' cd -- "${work}"
    node "${TOOLS}/pyright/index.js" --outputjson -p pyrightconfig.json > "${work}/pyright.json" 2> "${work}/pyright.err"
  ) || rc=$?
  # Pyright exit codes: 0 = no errors, 1 = type errors reported, >=2 = crash / config / fatal error.
  if [ "${rc}" -ne 0 ] && [ "${rc}" -ne 1 ]; then
    echo "    pyright fatal exit code ${rc} on ${side}" >&2
    if [ -s "${work}/pyright.err" ]; then
      sed 's/^/    pyright stderr: /' "${work}/pyright.err" >&2
    fi
    rm -rf "${work}"
    return 1
  fi
  py_rc=0
  python3 -I -B - "${work}/pyright.json" "${work}" <<'PY' || py_rc=$?
import json, os, pathlib, sys
json_path = pathlib.Path(sys.argv[1])
work_dir = pathlib.Path(sys.argv[2])
try:
    d = json.loads(json_path.read_text(encoding="utf-8"))
except Exception as exc:
    raise SystemExit(f"pyright produced malformed JSON: {exc}")
if not isinstance(d, dict) or "generalDiagnostics" not in d or "summary" not in d:
    raise SystemExit("pyright JSON missing required generalDiagnostics or summary keys")
expected_files = {f for f in os.listdir(work_dir) if f.endswith(".py")}
counts = {}
for x in d["generalDiagnostics"]:
    if x.get("severity") == "error":
        fname = os.path.basename(x.get("file", ""))
        if fname not in expected_files:
            raise SystemExit(f"stray pyright error outside consumer files: {x}")
        stem = fname[:-3]
        counts[stem] = counts.get(stem, 0) + 1
for f in sorted(expected_files):
    stem = f[:-3]
    print(stem, counts.get(stem, 0))
PY
  rm -rf "${work}"
  if [ "${py_rc}" -ne 0 ]; then
    return 1
  fi
}
for fixture in tests/fixtures/py-*/; do
  if [ ! -d "${fixture}consumers" ]; then
    continue
  fi
  old_counts="$(pyright_counts "${ROOT}/${fixture}old" "${ROOT}/${fixture}consumers")"
  new_counts="$(pyright_counts "${ROOT}/${fixture}new" "${ROOT}/${fixture}consumers")"
  for consumer in "${fixture}"consumers/*.py; do
    b="$(basename "${consumer}" .py)"
    expect="$(sed -n 's/^# expect: //p' "${consumer}" | head -n 1)"
    o="$(printf '%s\n' "${old_counts}" | awk -v f="${b}" '$1 == f { print $2 }')"
    n="$(printf '%s\n' "${new_counts}" | awk -v f="${b}" '$1 == f { print $2 }')"
    check_expect "$(basename "${fixture}")/${b}.py" "${expect}" "${o}" "${n}"
  done
done

echo "==> typescript ${TS_OLD_VERSION} and ${TS_NEW_VERSION} (strict; bundler, node16 ESM and CommonJS, node10) on TypeScript fixtures"
fetch_npm typescript "${TS_OLD_VERSION}" "${TS_OLD_INTEGRITY}" "${TOOLS}/typescript-${TS_OLD_VERSION}"
fetch_npm typescript "${TS_NEW_VERSION}" "${TS_NEW_INTEGRITY}" "${TOOLS}/typescript-${TS_NEW_VERSION}"
tsc_counts() {
  # tsc_counts <ts-version> <scenario> <package-dir> <consumer-dir>: prints "<file> <errors>" per consumer.
  # All consumers of a fixture compile in one project; errors are attributed by file name.
  local version="$1" scenario="$2" pkg="$3" consumers="$4" work name ext module resolution files out stray status has_err
  work="$(mktemp -d)"
  name="$(python3 -I -B -c 'import json,pathlib,sys; print(json.loads(pathlib.Path(sys.argv[1]).read_text(encoding="utf-8"))["name"])' "${pkg}/package.json")"
  mkdir -p "${work}/node_modules/${name}"
  cp -R "${pkg}/." "${work}/node_modules/${name}/"
  case "${scenario}" in
    node16) ext="mts"; module="node16"; resolution="node16" ;;
    node16-cjs) ext="cts"; module="node16"; resolution="node16" ;;
    node10) ext="ts"; module="commonjs"; resolution="node10" ;;
    *) ext="ts"; module="esnext"; resolution="bundler" ;;
  esac
  files=""
  for c in "${consumers}"/*.ts; do
    b="$(basename "${c}" .ts)"
    cp "${c}" "${work}/${b}.${ext}"
    files="${files}${files:+,}\"${b}.${ext}\""
  done
  printf '{"compilerOptions":{"strict":true,"noEmit":true,"target":"es2020","lib":["es2020"],"types":[],"module":"%s","moduleResolution":"%s"},"files":[%s]}\n' \
    "${module}" "${resolution}" "${files}" > "${work}/tsconfig.json"
  status=0
  out="$(CDPATH='' cd -- "${work}" && node "${TOOLS}/typescript-${version}/bin/tsc" -p tsconfig.json --pretty false 2>&1)" || status=$?
  # A failing compiler run without any diagnostic (a crash, a startup failure) invalidates the run too.
  has_err=0
  if grep -q "error TS" <<<"${out}"; then
    has_err=1
  fi
  if [ "${status}" -ne 0 ] && [ "${has_err}" -eq 0 ]; then
    printf '%s\n' "${out}" | tail -n 5 | sed 's/^/    tsc /' >&2
    printf '__stray__ 1\n'
  fi
  # Errors outside the consumer files (configuration, or the fixture's own declarations) invalidate the run.
  stray="$(printf '%s\n' "${out}" | grep "error TS" | grep -v -E "^[A-Za-z0-9_]+\.${ext}\(" || true)"
  if [ -n "${stray}" ]; then
    printf '%s\n' "${stray}" | sed 's/^/    stray /' >&2
    printf '__stray__ 1\n'
  fi
  for c in "${consumers}"/*.ts; do
    b="$(basename "${c}" .ts)"
    printf '%s %s\n' "${b}" "$(printf '%s\n' "${out}" | grep -c "^${b}\.${ext}(.*error TS" || true)"
  done
  rm -rf "${work}"
}
for fixture in tests/fixtures/ts-*/; do
  if [ ! -d "${fixture}consumers" ]; then
    continue
  fi
  for version in "${TS_OLD_VERSION}" "${TS_NEW_VERSION}"; do
    for scenario in bundler node16 node16-cjs node10; do
      old_counts="$(tsc_counts "${version}" "${scenario}" "${ROOT}/${fixture}old" "${ROOT}/${fixture}consumers")"
      new_counts="$(tsc_counts "${version}" "${scenario}" "${ROOT}/${fixture}new" "${ROOT}/${fixture}consumers")"
      if grep -q '^__stray__' <<<"${old_counts}
${new_counts}"; then
        echo "    FAIL  $(basename "${fixture}") tsc ${version} ${scenario}: errors outside consumer files" >&2
        fail=1
      fi
      for consumer in "${fixture}"consumers/*.ts; do
        b="$(basename "${consumer}" .ts)"
        expect="$(sed -n 's|^// expect: ||p' "${consumer}" | head -n 1)"
        only="$(sed -n 's|^// scenarios: ||p' "${consumer}" | head -n 1)"
        if [ -n "${only}" ]; then
          scen_match=0
          if grep -q " ${scenario} " <<<" ${only} "; then
            scen_match=1
          fi
          if [ "${scen_match}" -eq 0 ]; then
            continue
          fi
        fi
        o="$(printf '%s\n' "${old_counts}" | awk -v f="${b}" '$1 == f { print $2 }')"
        n="$(printf '%s\n' "${new_counts}" | awk -v f="${b}" '$1 == f { print $2 }')"
        check_expect "$(basename "${fixture}")/${b}.ts tsc ${version} ${scenario}" "${expect}" "${o}" "${n}"
      done
    done
  done
done

if [ "${fail}" -ne 0 ]; then
  echo "oracle.sh: FAILED" >&2
  exit 1
fi
echo "oracle.sh: ALL CONSUMER EXPECTATIONS HOLD"
