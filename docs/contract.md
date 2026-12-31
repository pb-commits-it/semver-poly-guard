# What a finding means

semver-poly-guard compares two versions of a package without importing, building or running either of them. Every
finding names the **consumer surface** it concerns, a **severity**, and usually a **witness**: a call, import, read,
assignment or object literal that worked against OLD and fails (or changes meaning) against NEW.

## Consumer surfaces

| Surface | Consumer model | Read from |
|---|---|---|
| `py-runtime` | CPython 3.9-3.14 on linux, darwin and win32 importing the package and calling it (`import pkg.sub`, `from pkg import X`, `from pkg import *`, attribute access, calls by position and by keyword) | `.py` files and extension modules; stubs are ignored |
| `py-typing` | A type checker that follows the Python typing specification (stubs shadow sources, PEP 561) | `.pyi` when present for a module, else `.py` annotations |
| `py-binary` | Importing extension modules from a wheel for the same platform (CPython looks up only the `PyInit_*` initialiser) | ELF, Mach-O (every slice) and PE export tables of the wheels each environment installs |
| `py-packaging` | `pip`/`uv` choosing an artifact for CPython 3.8-3.14 on manylinux/musllinux (x86_64, aarch64), macOS (x86_64, arm64) and Windows | wheel tags and `Requires-Python` across a release directory |
| `ts-types` | `tsc` 5.0.4 and 5.9.3 with `strict: true`, under `moduleResolution` `node10`, `node16` (ESM and CommonJS importers) and `bundler` | `.d.ts`/`.d.mts`/`.d.cts` files reachable from `package.json` |

Interpreters, compilers and modes outside this table are out of contract.

## Public surface rules

- **Python modules**: importable modules and packages (including PEP 420 namespace packages) with no `_`-prefixed
  path component, excluding test packages (`tests`, `test`, `test_*`, `conftest`).
- **Python names**: names a module binds by definition; names in a static `__all__`; names imported from the same
  distribution into a package `__init__`. Following PEP 8, a name only *imported* into another module, or left out of
  that module's `__all__`, is an implementation detail: its removal is a review finding. Names imported from outside
  the distribution are review findings too, unless re-exported with `import x as x` / `from m import y as y`.
- **Python typing**: PEP 484 stub re-export rules in `.pyi` files.
- **Conditional definitions** are evaluated for every supported interpreter and platform (`sys.version_info`,
  `sys.platform`, `os.name`, `TYPE_CHECKING`); a name removed only where it was always bound is breaking, with the
  configurations in the message. Names bound only on some code paths give review findings.
- **TypeScript**: every `package.json` entry point under every scenario (`exports` with conditions, subpath patterns
  and `null` exclusions, `typesVersions`, `types`/`typings`, `main`), the declaration graph behind it (re-exports, star
  and namespace exports, `export =`, merging, namespaces, ambient modules), with value, type and namespace meanings
  tracked separately.

## Severities

| Severity | Meaning | Fails by default |
|---|---|---|
| `breaking` | A witness exists and every step of the decision was definite | yes |
| `semantic` | Every OLD use still compiles or binds, but some use now means something else (a positional reorder, an enum value change) | yes |
| `review` | A plausible break the analysis cannot decide (unknown decorator, module `__getattr__`, base class from another package, undecidable assignability) | no |
| `additive` | New public API; requires at least a minor release | only in a patch release |

`--fail-on breaking|semantic|review|never` moves the threshold.

## Calls

Python calls are compared exactly: for every number of positional arguments, the keyword sets a signature accepts form
an interval, and OLD's calls are included in NEW's if and only if every interval is. Each failure comes with the
smallest failing call. The binder and the inclusion verdict are checked against real CPython calls on 1,500 generated
signature pairs (`tests/oracle_bind.rs`). TypeScript calls are compared by argument counts per overload, then by
TypeScript's overload selection with OLD's argument types (the first overload that accepts every argument; unions are
not split). Python overloads follow the typing specification's evaluation, including union expansion.

## Types

Assignability is three-valued: `yes`, `no`, `unknown`. Only `no` produces a breaking finding. Parameters are
contravariant, returns and readable attributes covariant, writable attributes invariant. TypeScript object types are
structural (method parameters bivariant, as `strictFunctionTypes` treats methods); Python classes are nominal within
the distribution. Exported declarations are diffed where they are declared and reported once; declarations that are
not exported are resolved structurally at every use. Conditional, mapped, template-literal and indexed-access types
are compared only when identical, otherwise `unknown`.

TypeScript generic expansion is bounded before allocation (`MAX_NAMED_DEPTH = 32`, `MAX_TYPE_ARG_NODES = 1,024`,
`MAX_EXPAND_NODES = 4,096`, `PER_CHECK_STEP_BUDGET = 50,000`) and shares a whole-comparison assignability budget
(`DEFAULT_MAX_TOTAL_ASSIGN_STEPS = 1,000,000`); exhausting the whole-comparison budget keeps every finding already
discovered, reports remaining checks as `review`, and marks the report incomplete. Python alias lowering detects recursive alias re-entry as a nominal `Ty::Named` reference and bounds per-annotation
lowering (`depth <= 24`, `MAX_LOWER_NODES = 4,096`) independently of other declarations in the package, using linear
Tarjan SCC memoised FIPS 180-4 SHA-256 content-fingerprinted truncation markers: identical truncated fingerprints
compare equal with zero findings and no incompleteness (including benign changes alongside an identical truncated
component), while an assignability check whose `unknown` result depended on a truncated leaf without an equal
counterpart reports `review` and marks the report incomplete at diff time.

## Versions, ranges, policy governance, and exit codes

Versions come from wheel/sdist metadata, `pyproject.toml` or `package.json`, or `--old-version`/`--new-version`.
Python versions follow PEP 440 ordering and npm/TypeScript versions enforce strict SemVer 2.0.0 BNF (rejecting leading
zeros, malformed pre-release or build metadata, and double `v` prefixes; numeric identifiers are bounded to `u64`).
Build metadata is ignored for SemVer precedence (`same_precedence` / `cmp_full`). Before 1.0, `--pre1 minor-is-major`
(default, the Cargo convention: `0.y` acts as major, every `0.0.z` bump is major) or `--pre1 anything-goes` applies.
Minimal monotonic next-version recommendations (`recommended_version`) never downgrade and never automatically cross
`1.0.0` from `0.x`.

Version range operations (`semver-poly-guard range`) separate `semver` (node-semver), `cargo`, and `pep440`
(`packaging` 25.0 conformance, including whole-`base_version` exclusions on `<`/`>` and `!=` pre-release exclusion;
prefix wildcards on pre-release and post-release specifiers such as `==1.0rc1.*` and `==1.0.post1.*` are accepted per
the PEP 440 specification text while `dev` and local wildcards are rejected), with anti-DoS byte/clause/interval caps. Polyglot dependency resolution (`semver-poly-guard resolve`) runs inside the
bounded worker, produces heuristic-independent lexicographic-max SAT assignments derived from fixed choices (forcing
unreached packages inactive), and extracts sound selector-literal 1-minimal UNSAT cores (MUS) on conflicts.

Policy-as-code configurations (`--config`, validated offline via `semver-poly-guard policy validate`) enforce stricter-wins
merging between CLI flags and config files. Blanket `rule = "*"` and bare `symbol = "*"` ignores are rejected with exit
`2`, `severity = "additive"` overrides are forbidden, critical rules (`PY-MODULE-RAISES-ON-IMPORT`,
`WHL-EXT-INIT-MISSING`, `WHL-EXT-MODULE-MISSING`, `WHL-PLATFORM-DROPPED`, `TS-REMOVED-ENTRY`) are non-waivable,
`mode = "demote"` requires both `expires` and `ticket` and emits SARIF `suppressions`, and policy violations, incomplete
analysis, and worker failures are never waivable. SARIF 2.1.0 declares both `SRCROOT` (NEW side) and `OLDROOT` (OLD
side, `--sarif-old-root` defaulting to `--sarif-root`), emits `relatedLocations` for OLD declarations, and populates
`runs[0].properties.policy`.

The first matching row decides for `check`:

| Condition | Exit |
|---|---|
| usage/config error, duplicate key, unreadable input, tamper-pin or package-filter mismatch, unrelated packages, downgrade, epoch change, invalid `--as-of` | 2 |
| a worker failure (nothing was compared; never waivable) | 3 |
| a finding at or above `--fail-on` not covered by a major release (or any such finding when versions are unknown), additions in a patch/same-version release, or any `[policy]` violation | 1 |
| analysis incomplete (unparsable file, limit reached, differing truncated annotation, a part of the input not analysed) without failing findings or policy violations | 3 (0 only with `--allow-incomplete` and `!policy.require_complete`) |
| otherwise | 0 |

A definite failing finding or policy violation is reported as `1` even when other parts of the input could not be
analysed; the report's `complete` field and notes say so.

## Inputs and limits

Inputs: a directory, a `.whl`, a `.tar.gz`/`.tgz` (sdist or npm package), a directory of a release's artifacts, an
integrity-checked `.spg.json` API surface snapshot (`snapshot:<PATH>[#sha256=<64-hex>]`, capped at 32 MiB with duplicate
JSON key rejection; embedded `sha256` catches accidental corruption — intentionally excluding the informational `tool`
field for cross-version forward compatibility — while out-of-band `#sha256=` or `--expect-old-sha256` /
`--expect-new-sha256` provides CI tamper rejection), or `git:<rev>[:<subdir>]` (read with `git`
plumbing, an empty environment, no system or global configuration, hooks and fsmonitor disabled, every transport
forbidden). A tree with a root `package.json` and declaration files and no Python packaging metadata (`pyproject.toml`,
`setup.py`, `setup.cfg`, `PKG-INFO`, `*.dist-info/METADATA`) is a TypeScript package; Python files in it are not
analysed; a note says so, and the result is incomplete, since any Python file may be importable (namespace
packages need no `__init__.py`). Definite TypeScript findings still fail the check. A tree with both is analysed as Python and
reported incomplete. In a release directory, each environment compares the wheel an installer would choose
(`Requires-Python`, then the tag order of `packaging.tags`); when several wheels tie, a difference that depends on
the choice makes the result incomplete. Archives are read in memory with limits on archive size (512 MiB),
entries (100,000 archive entries, 50,000 files), per-file size (64 MiB) and retained content (1 GiB of relevant
files); a `.tar.gz` stream is decompressed at most to 4 GiB. Traversal, absolute and duplicate paths are rejected.
Links in archives and revisions are skipped and make the result incomplete (their target may be a directory of
modules); in directory inputs, links to directories or relevant files do.
Directory inputs are read without following symbolic links (the last path component is opened with `O_NOFOLLOW`
and checked on the open descriptor); a directory that is modified while it is read is outside the contract. Sources nested deeper than 256 levels are not parsed. The comparison runs in a worker
process with CPU (60 s), address-space (4 GiB) and wall-clock (120 s, `--worker-timeout`) limits and a cap on its
output; a worker that fails yields an incomplete result, never a hang.

## Known limits

- Behaviour changes that leave signatures and types alone are invisible (a function that starts returning `None`
  without an annotation saying so).
- Unknown decorators, external base classes, module `__getattr__` and index signatures turn would-be definite findings
  into review findings.
- TypeScript type predicates (`x is T`) are compared as `boolean`; conditional and mapped types only for identity.
- Wheels for different platforms are not compared with each other; single wheels cannot show a dropped platform.
