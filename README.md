# semver-poly-guard

A static SemVer checker for Python packages, Python wheels and TypeScript declaration packages. You give it two
versions of a package. It reports what breaks for consumers, which release bump that requires, and whether the version
number you chose is enough. It never imports, builds or runs the code it reads.

```console
$ semver-poly-guard check old new
semver-poly-guard 0.1.0  python
  old  old  (mylib 1.4.0)  2 modules, 1 names
  new  new  (mylib 1.4.1)  2 modules, 1 names

  BREAKING  PY-PARAM-REMOVED  mylib.client.Client.fetch  py-runtime
            parameter `timeout` was removed
            witness  <mylib.client.Client instance>.fetch(<url>, <timeout>)
            old      mylib/client.py:2:9
            new      mylib/client.py:2:9

  1 breaking · 0 semantic · 0 review · 0 additive    analysis complete
  release  needs major, is patch
  FAIL (exit 1): 1 finding(s) at or above the `semantic` threshold need a major release; this is a patch release
```

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/backtest-dark.svg">
  <img alt="Backtest results: 43 of 54 development cases and 4 of 20 holdout cases caught, with per-pair wall times" src="assets/backtest-light.svg">
</picture>

## What it checks

| Surface | Examples of what it finds |
|---|---|
| Python runtime | Removed modules and names. Parameters removed, renamed, reordered or made required. `*args`/`**kwargs` removed. Changes to or from `async`. Class members and bases removed. Attributes that became read-only. Enum members removed. Names that are no longer defined on some Python versions or platforms. |
| Python typing | Parameter types narrowed and return types widened (with overload selection). `Protocol` members added. Changes to `TypedDict` keys, `Final` and generics. `.pyi` stubs take precedence over sources. |
| Wheels | Extension modules removed, or no longer exporting their `PyInit_*` initialiser (ELF, Mach-O including every slice of universal binaries, PE), in every wheel of a release. Symbols removed from bundled shared libraries (review). Platforms, platform versions and Python versions dropped across a release's wheels. `Requires-Python` tightened. |
| TypeScript | Entry points removed under `node10`, `node16` (ESM and CommonJS) or `bundler` resolution. Exports removed, or no longer usable as a value, type or namespace. Call arity. Parameter and return types (assignability with variance). Properties that went from optional to required. Enum members. Class constructors and members. |

Every finding has:

- a rule id (`semver-poly-guard rules`, `semver-poly-guard explain RULE`);
- a severity;
- the consumer surface it applies to;
- for most rules, a **witness**: a call, import or assignment that works against the old version and fails against
  the new one.

The full rule catalogue is in [docs/rules.md](docs/rules.md). [docs/contract.md](docs/contract.md) defines what a
finding promises, and for which interpreters and compiler settings.

Severities:

- `breaking`: a definite break.
- `semantic`: the code still compiles or binds but means something else, for example a positional argument that now
  lands in a different parameter.
- `review`: a plausible break that cannot be decided statically.
- `additive`: new API, which needs at least a minor release.

## Install

```console
cargo install --locked --path .
```

This needs Rust 1.98 or later. The result is one binary with no runtime dependencies.

## Usage

```console
semver-poly-guard check OLD NEW [--format text|json|sarif|markdown] [--fail-on breaking|semantic|review|never]
```

`OLD` and `NEW` can each be:

- a directory (a source tree or an unpacked package);
- a `.whl`;
- a `.tar.gz`/`.tgz` (an sdist or npm package);
- a directory with all artifacts of a release (wheels across platforms);
- `git:<rev>[:<subdir>]`, a revision of the repository in the current directory (or the one given with `--repo DIR`).

```console
# a branch against the last release tag
semver-poly-guard check git:v2.3.0 .

# two published npm tarballs
semver-poly-guard check zod-4.6.6.tgz zod-4.6.7.tgz --format json

# every wheel of two releases (platform and Python-version coverage, extension exports)
semver-poly-guard check dist-2.3.0/ dist-2.4.0/
```

Exit codes:

| Code | Meaning |
|---|---|
| `0` | pass |
| `1` | failing findings, or additions in a patch release |
| `2` | usage or input error |
| `3` | incomplete analysis (an unparsable file, a limit reached) and no failing finding |

A definite failing finding gives `1` even when the analysis is incomplete; the report says it is incomplete.
`--allow-incomplete` turns `3` into `0` when nothing else fails. It has no effect when the analysis worker itself
failed.

Versions come from package metadata, or from `--old-version`/`--new-version`. For versions below 1.0, the default
treats `0.y` as the major version (`--pre1 minor-is-major`, the Cargo convention). `--pre1 anything-goes` follows
SemVer item 4 instead.

### Configuration

`semver-poly-guard.toml` (passed with `--config`) holds defaults and reviewed exceptions. Each exception needs a
reason. Ignored findings are still listed in the report, as ignored.

```toml
fail_on = "semantic"
pre1 = "minor-is-major"

[[ignore]]
rule = "PY-REMOVED-EXPORT"
symbol = "mylib.compat.*"
reason = "compat shims announced for removal in 2.2"
```

### Continuous integration

There are three machine-readable report formats:

- JSON, which is stable for scripting.
- SARIF, for upload to code scanning. Set `--sarif-root` to the package's directory inside the repository.
- Markdown, for a pull-request comment.

```console
semver-poly-guard check git:"$(git describe --tags --abbrev=0)" . --format sarif --sarif-root python/ > spg.sarif
```

Run the standalone CLI directly in your local environment or CI runner; for full repository verification, run
`scripts/verify.sh`.

## How it works

Both sides are read into memory:

- Archives are read under limits on size, number of entries and paths.
- `git` revisions are read through plumbing commands, with an empty environment and no configuration, hooks or
  transports.

Python sources are parsed with [ruff](https://github.com/astral-sh/ruff)'s parser and evaluated for every supported
interpreter version and platform. TypeScript declarations are parsed with [oxc](https://github.com/oxc-project/oxc)
and resolved through the package's `exports`, `typesVersions`, `types` and `main` for each resolution mode. The two
surfaces are then compared:

- **Calls** are compared exactly. For each number of positional arguments, the keyword sets a Python signature
  accepts form an interval. That makes it possible to decide precisely whether every call the old version accepted
  is still accepted. The smallest call that fails is the witness. The binder is checked against real CPython calls on
  1,500 generated signature pairs.
- **Types** use three-valued assignability (yes, no, unknown) with variance. Parameters are contravariant, returns
  and readable attributes are covariant, and writable attributes are invariant. Only "no" produces a breaking finding;
  "unknown" produces a review finding.
- **Wheels** are matched by tag for each environment, and the export tables of extension modules are read from
  the ELF, Mach-O and PE files.

The comparison runs in a worker process with limits on CPU, memory, wall-clock time and output size. A hostile or
pathological input ends in an incomplete result, never a hang or a crash of the caller.

## Results

All numbers below come from `scripts/backtest.py` on the release build, with five runs per pair. The host was an AMD
Ryzen 7 9700X (16 logical CPUs) shared with other work; the 1-minute load average was 15 to 19 and the NVMe drive was at 75 to 80 °C, sampled before and after each
set.
[corpus/results](corpus/results) has the JSON files with every case, finding and timing.

### Development corpus

[corpus/cases.toml](corpus/cases.toml) holds 54 real minor or patch releases of 26 PyPI and npm packages. Each has a
breaking change verified in the published artifacts. An independent reviewer re-checked every label against the
artifacts and agreed with all 54 ([corpus/adjudication-dev.md](corpus/adjudication-dev.md)). The rules were developed
while looking at these cases, so this is a **non-blind** backtest.

| | caught | flagged for review | missed | recall (Wilson 95 %) |
|---|---|---|---|---|
| first run, before fixes | 22 | 11 | 17 (+4 indeterminate) | 0.41 [0.29, 0.54] |
| final | 43 | 10 | 1 | 0.80 [0.67, 0.88] |

### Holdout

[corpus/holdout.toml](corpus/holdout.toml) holds 20 cases (10 PyPI, 10 npm). They were gathered under a protocol
frozen in advance ([corpus/PROTOCOL.md](corpus/PROTOCOL.md)), from a frozen package list, *after* the rules were
frozen (baseline snapshot in [corpus/results/holdout-rules-frozen.json](corpus/results/holdout-rules-frozen.json)).
An independent review of the labels agreed with 19 and was unsure about 1 (mongoose); see
[corpus/adjudication-holdout.md](corpus/adjudication-holdout.md). The holdout was not used to tune any rule.

| | caught | flagged for review | indeterminate | missed | recall (Wilson 95 %) |
|---|---|---|---|---|---|
| pre-holdout baseline | 4 | 5 | 4 | 7 | 0.20 [0.08, 0.42] |
| release build | 4 | 6 | 0 | 10 | 0.20 [0.08, 0.42] |

The gap between the two sets is the honest measure of how far the rules generalise. On releases nobody looked at
while writing the rules, the checker catches 1 in 5 and flags another 3 in 10. Two things changed between the
pre-holdout baseline and the release build:

- The four indeterminate runs became complete, but none of them was caught. One was a mongoose comparison that ran
  out of time and now finishes in under a second.
- One miss (cattrs) became a review finding.

The misses fall into a few groups:

- changes to behaviour or to undocumented internals (networkx, pytest's private `_pytest` package);
- classes whose base comes from another distribution (pandas), whose removals are review findings at most;
- TypeScript type predicates, which are compared as `boolean` (graphql);
- deep generic, conditional or mapped types that the assignability check answers with "unknown" (mongoose,
  @reduxjs/toolkit, vue, chart.js, @octokit/rest);
- a narrowed Python parameter type behind an unknown type (marshmallow).

### Controls

[corpus/controls.toml](corpus/controls.toml) holds 17 pairs of consecutive patch releases of popular packages, chosen
mechanically by `scripts/controls.py`. One breaking finding remains, and it is real: rich 14.3.4 removed
`rich.segment.log`, a module-level logger. date-fns also fails, correctly: 4.2.0 was published without its
declaration files, so 4.2.1 adds 1,480 declarations in a patch release. The controls also exposed two classes of false positive, both now fixed;
see [corpus/controls-triage.md](corpus/controls-triage.md).

### Speed

Wall time from archive bytes to verdict, as the median of five runs per pair:

| set | pairs | p50 | p95 | max |
|---|---|---|---|---|
| development | 54 | 52 ms | 3.3 s | 3.8 s |
| holdout | 20 | 26 ms | 645 ms | 2.3 s |
| controls | 17 | 20 ms | 1.1 s | 1.1 s |

Most packages take well under a second, but the goal of a p95 below 500 ms is **not met**. Very large wheels and
declaration packages (numpy, scipy, matplotlib, pandas, zod) take seconds. Timings depend heavily on host load: on
the development set, earlier builds of this release measured a p95 of 930 ms at a load of 13 and 12 s at a load of
25 to 48 (drive temperature not recorded). GPU time was not measured; the tool does not use a GPU.

## Limitations

- Changes in behaviour that leave signatures and annotations alone are invisible.
- Unknown decorators, base classes from other distributions, module `__getattr__` and TypeScript index signatures
  turn findings that would otherwise be definite into review findings.
- TypeScript type predicates (`x is T`) are compared as `boolean`. Conditional, mapped and template-literal types are
  compared only for identity.
- `Protocol` constructors are not compared, so code that calls a `type[SomeProtocol]` is not protected.
- Wheels for different platforms are not compared with each other, and a single wheel cannot show a dropped platform.
- Interpreters, compilers and resolution modes outside [the contract](docs/contract.md) are out of scope.

## Prior art

- [cargo-semver-checks](https://github.com/obi1kenobi/cargo-semver-checks) does this for Rust. Its rule ids,
  required-bump verdict and `explain` text are the model for this tool.
- [griffe](https://mkdocstrings.github.io/griffe/) (`griffe check`) finds removed objects and parameter changes in
  Python statically. It compares annotations as text and does not read wheels or TypeScript.
- [AexPy](https://github.com/StardustDL/aexpy) classifies Python API changes, partly by importing the package.
- [API Extractor](https://api-extractor.com/) produces a TypeScript API report for people to review.
- [Are the types wrong?](https://github.com/arethetypeswrong/arethetypeswrong.github.io) checks that a package's
  types resolve, for one version.
- [apidiff](https://pkg.go.dev/golang.org/x/exp/apidiff) (Go), japicmp and Revapi (Java) and libabigail (ELF) check
  version-to-version compatibility in their ecosystems.
- `auditwheel`, `abi3audit` and `pyright --verifytypes` check a single Python artifact.

## Development

```console
scripts/verify.sh     # fmt, clippy -D warnings and tests on the MSRV and stable, release build, oracles
scripts/security.sh   # gitleaks, cargo-audit, cargo-deny
scripts/oracle.sh     # consumer fixtures type-checked with pyright and tsc (5.0.4, 5.9.3; bundler, node16 ESM and CommonJS, node10)
scripts/backtest.py corpus/cases.toml out.json --bin target/release/semver-poly-guard --bench 5
```

Each fixture pair under `tests/fixtures` comes with consumer files that state whether they compile against the old
and new versions. `scripts/oracle.sh` checks those expectations with the real type checkers, so every typed rule is
tied to what pyright and tsc actually do. The node16 CommonJS scenario compiles the same consumers as `.cts` files;
there are no consumers written specifically for `require` resolution yet. Any compiler error outside the consumer
files, or a compiler run that fails without diagnostics, fails the oracle. `tests/oracle_bind.rs` does the same for Python call binding with CPython
3.12 and 3.13.

## License

First-party code is licensed under the MIT License; see [LICENSE](LICENSE). Third-party binary test fixtures under
`tests/fixtures/binaries/` (`simplejson`) and bundled fonts under `assets/fonts/` (IBM Plex Mono, Inter Tight,
licensed under the SIL Open Font License 1.1) are documented with checksums and full notices in
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
