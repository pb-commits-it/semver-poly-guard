# Control triage

17 control pairs (`controls.toml`), chosen mechanically by `scripts/controls.py`. attrs, idna and packaging had no
pair of consecutive patch releases (their versions have two components), so 7 PyPI and 10 npm pairs remain.

## Findings at `breaking` or `semantic`, checked by hand against the artifacts

| Pair | Finding | Verdict |
|---|---|---|
| rich 14.3.3 → 14.3.4 | `PY-REMOVED-EXPORT rich.segment.log` | True under the contract: `rich/segment.py` 14.3.3 line 32 binds `log = getLogger("rich")`; 14.3.4 has no `log`, so `from rich.segment import log` raises ImportError. Low impact: an incidental logger variable. |

No other control produced a breaking or semantic finding. One more control fails, correctly: date-fns 4.2.0 was
published without its declaration files (its only `.d.ts` is `docs/config.d.ts`), so the comparison reports OLD as
incomplete (no entry point resolves) and the 1,480 declarations of 4.2.1 as additions in a patch release (exit 1). Review findings (94 in total, 50 of them in zod) are not
claims of breakage and were not adjudicated one by one.

## False positives found during triage, and fixed

The first control run (before the fixes) reported two classes of findings that the artifacts showed to be wrong:

- **anyio 4.15.0 → 4.15.1, `mkdtemp`/`mkstemp`** (Python overloads with optional parameters) and **axios 1.21.0 →
  1.21.1, `AxiosHeaders.get*`** (TypeScript overloads with optional parameters). The declarations were identical in
  both versions. A call shape such as "no arguments" belongs to the first overload that accepts it, but the check
  compared it against a later overload's return type. Fixed: a call shape is only checked for the overload that
  OLD itself selects for it. Regression tests: `tests/cli_regressions.rs`.
- **pygments 2.19.1 → 2.19.2, `pygments.lexers.sql.KEYWORDS` and others**, and 21 similar names in rich: names
  imported into a non-`__init__` module from elsewhere in the package, and (for pygments) left out of that module's
  `__all__`. PEP 8 treats such imported names as implementation details, so their removal is now a review finding
  rather than a breaking one.

## Spot checks of pairs with no findings

The public `.py` and `.d.ts` files of five finding-free pairs were diffed by hand:

- chalk 6.0.0 → 6.0.1 and dayjs 1.11.22 → 1.11.23: declaration files identical.
- nanoid 6.0.1 → 6.0.2: `index.d.ts` differs only in a documentation example.
- tqdm 4.70.0 → 4.70.1: function bodies only (`yield from`, a `default=` in `min`).
- jsonschema 4.25.0 → 4.25.1: `create()` gained a return annotation (no finding expected), and the `Validator`
  protocol's `__init__` changed: `registry` became keyword-only and a deprecated `resolver` now takes the second
  position. Code calling a `type[Validator]` with the registry by position now passes it as `resolver`. This was
  not reported, for two reasons. First, a parameter that became keyword-only while its position was reused was not
  recognised as a reorder; that is fixed (`tests/cli_regressions.rs`), and concrete classes now get a semantic
  finding. Second, protocol constructors are not compared at all, so this pair still reports nothing. That gap is
  listed in the README.
