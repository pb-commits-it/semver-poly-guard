#!/usr/bin/env bash
# Differential oracle: compile/type-check consumer fixtures against OLD and NEW fixture packages with pinned,
# integrity-checked checkers, and compare with each fixture's `expect:` header.
#   expect: old-ok new-error   -> the change breaks this consumer (the tool must report a finding)
#   expect: ok                 -> the change is compatible for this consumer
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"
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
  got="sha512-$(python3 -c 'import base64,hashlib,sys; print(base64.b64encode(hashlib.sha512(open(sys.argv[1],"rb").read()).digest()).decode())' "${tmp}/pkg.tgz")"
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

command -v node >/dev/null || { echo "oracle.sh: node is required" >&2; exit 1; }

fail=0
check_expect() {
  # check_expect <label> <expect> <old-errors> <new-errors>
  local label="$1" expect="$2" o="$3" n="$4" ok=1
  case "${expect}" in
    "old-ok new-error") [ "${o}" -eq 0 ] && [ "${n}" -gt 0 ] || ok=0 ;;
    "ok") [ "${o}" -eq 0 ] && [ "${n}" -eq 0 ] || ok=0 ;;
    *) echo "    ${label}: unknown expectation '${expect}'"; ok=0 ;;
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
  # pyright_counts <fixture-side-dir> <consumer-dir>: prints "<file> <errors>" per consumer, one pyright run.
  local side="$1" consumers="$2" work
  work="$(mktemp -d)"
  cp "${consumers}"/*.py "${work}/"
  printf '{"extraPaths": ["%s"], "pythonVersion": "3.12", "typeCheckingMode": "standard"}\n' "${side}" > "${work}/pyrightconfig.json"
  (cd "${work}" && node "${TOOLS}/pyright/index.js" --outputjson -p pyrightconfig.json 2>/dev/null || true) \
    | python3 -c '
import json, os, sys
d = json.load(sys.stdin)
counts = {}
for x in d.get("generalDiagnostics", []):
    if x.get("severity") == "error":
        n = os.path.basename(x["file"])[:-3]
        counts[n] = counts.get(n, 0) + 1
for f in sorted(os.listdir(sys.argv[1])):
    if f.endswith(".py"):
        print(f[:-3], counts.get(f[:-3], 0))
' "${work}"
  rm -rf "${work}"
}
for fixture in tests/fixtures/py-*/; do
  [ -d "${fixture}consumers" ] || continue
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
  local version="$1" scenario="$2" pkg="$3" consumers="$4" work name ext module resolution files out stray status
  work="$(mktemp -d)"
  name="$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1]))["name"])' "${pkg}/package.json")"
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
  out="$(cd "${work}" && node "${TOOLS}/typescript-${version}/bin/tsc" -p tsconfig.json --pretty false 2>&1)" || status=$?
  # A failing compiler run without any diagnostic (a crash, a startup failure) invalidates the run too.
  if [ "${status}" -ne 0 ] && ! grep -q "error TS" <<<"${out}"; then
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
  [ -d "${fixture}consumers" ] || continue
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
        if [ -n "${only}" ] && ! grep -q " ${scenario} " <<<" ${only} "; then
          continue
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
