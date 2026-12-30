#!/usr/bin/env bash
# Regenerates the tiny ELF extension-module fixtures. Not run by the tests; outputs are committed with their sha256.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
tmp="$(mktemp -d)"
trap 'rm -rf "${tmp}"' EXIT
printf 'void *PyInit__ext(void) { return 0; }\nint ext_api_a(void) { return 1; }\nint ext_api_b(void) { return 2; }\nstatic int hidden(void) { return 3; }\nint use_hidden(void) { return hidden(); }\n' > "${tmp}/v1.c"
printf 'void *PyInit__other(void) { return 0; }\nint ext_api_a(void) { return 1; }\n' > "${tmp}/v2.c"
for v in v1 v2; do
  gcc -shared -fPIC -Os -nostdlib -Wl,--build-id=none -Wl,--hash-style=gnu -o "elf-x86_64-${v}.so" "${tmp}/${v}.c"
  strip --strip-all --remove-section=.comment "elf-x86_64-${v}.so"
  chmod 644 "elf-x86_64-${v}.so"
done
sha256sum elf-x86_64-v1.so elf-x86_64-v2.so
