# Binary fixtures

| File | Origin | sha256 |
|---|---|---|
| `elf-x86_64-v1.so`, `elf-x86_64-v2.so` | Built by `build-elf.sh` from the C snippets in that script (`gcc -shared -nostdlib`) | see below |
| `macho-arm64-speedups.so` | `simplejson/_speedups.cpython-312-darwin.so` from `simplejson-3.19.3-cp312-cp312-macosx_11_0_arm64.whl` (PyPI, wheel sha256 `42e5acf80d4d971238d4df97811286a044d720693092b20a56d5e56b7dcc5d09`) | see below |
| `pe-amd64-speedups.pyd` | `simplejson/_speedups.cp312-win_amd64.pyd` from `simplejson-3.19.3-cp312-cp312-win_amd64.whl` (PyPI, wheel sha256 `1e662336db50ad665777e6548b5076329a94a0c3d4a0472971c588b3ef27de3a`) | see below |

simplejson is distributed under the MIT License or the Academic Free License 2.1, at the user's choice (this
repository elects the MIT License); the two compiled modules are included unmodified as test inputs for the
export-table readers. See [THIRD_PARTY_NOTICES.md](../../../THIRD_PARTY_NOTICES.md) for the verbatim `simplejson`
copyright notice and MIT License text (plus the dual AFL-2.1 note).

Checksums:

```
0d4f9197a8ea2f4bcdcd758b8a5cce1b6c79e837a52ae66e8d9cf7c2ff7591ea  elf-x86_64-v1.so
54b60e603b1098008a732fd508e5efc05bbbad2a39d2ee151fa98c868b69b6be  elf-x86_64-v2.so
7edeb64e1762b689fc314f22629edd985163708efb295cc24bdcdb4615cd55f9  macho-arm64-speedups.so
db2647f6ea4b820d8090ca5279159ef9d119b5960b90979be0d645640e7ed8c5  pe-amd64-speedups.pyd
```
