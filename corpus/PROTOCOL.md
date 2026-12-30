# Evaluation protocol

This protocol was frozen during development before any backtest was run.

## 1. Development corpus (`cases.toml`), a non-blind backtest

- **What it is:** real minor or patch releases of PyPI and npm packages (at version 1.0 or later, same major
  version) whose published artifacts show a change that breaks consumers.
- **How it was assembled:** a research pass started from a list of leads written by the tool's author, plus its own
  discovery in release notes, changelogs and registry artifacts. Each case was then verified against the downloaded
  artifacts: the old line was found in OLD and confirmed gone or changed in NEW. URLs are pinned with sha256, checked
  against the registry digests. Dropped leads and the reason for each are in `rejected.md`. The tool was not run
  while the corpus was assembled.
- **Why it is not blind:** the author wrote the leads and can see the labels while building the rules. Results on
  this set are reported as a *non-blind backtest*.
- **Labels:** `kind` and `symbol` come from the research pass. A second, independent reviewer
  re-checked every label against the artifacts; its verdicts and any disagreements are reported with the
  results.
- **Scoring:** a case counts as *caught* when the tool reports a `breaking` or `semantic` finding whose symbol
  matches the labelled symbol (the same name, or a member or parameter of it) and whose rule fits the labelled
  kind. A `review` finding on the right symbol counts as *flagged*, not caught. A missing or failed run counts as
  *missed*. Indeterminate (incomplete) runs are reported separately and count as not caught in the recall
  denominator.

## 2. Holdout (gathered after the rules are frozen)

- **When:** after freezing the rules at the end of the TypeScript-types slice. The first run of that pre-holdout
  baseline build on the holdout is recorded in `corpus/results/holdout-rules-frozen.json`; any later fix is
  reported separately as the release build.
- **Who:** a labelling pass that did not build the rules. An independent reviewer adjudicates its
  labels, and disagreements are recorded.
- **Frozen package lists, scanned in this order (none of them is in the development corpus):**
  - PyPI: aiohttp, attrs, cattrs, celery, marshmallow, more-itertools, networkx, pandas, pillow, pyparsing, pytest,
    sphinx, sqlalchemy, tenacity, tornado.
  - npm: @octokit/rest, @reduxjs/toolkit, @types/jest, @types/lodash, ajv, chart.js, graphql, mobx, mongoose, pino,
    prettier, rxjs, vue, yargs.
- **Eligibility:** both versions at 1.0 or later with the same major; the new version is a minor or patch bump of
  the release just before it; released between 2019-01-01 and 2026-12-01; the release notes or changelog say that
  public API was removed, renamed or had its signature or types changed; the change is visible in the published
  artifacts (Python `.py`/`.pyi`/extension modules in the wheel; npm `.d.ts` reachable from `package.json`).
- **Order and ties:** packages are taken in the listed order and releases in ascending version order. The first
  eligible release of each package gives at most one case (if that release has several changes, the first one
  listed in its notes is used). Scanning stops when 10 PyPI and 10 npm cases are found, or when a list runs out.
- **Logged:** packages scanned, releases scanned, eligible releases found, and every exclusion with its reason.
- **Scoring:** as in section 1. Recall is reported per case with a package-cluster bootstrap 95 % interval, and per
  package, where a package counts as caught only if all of its cases are caught.

## 3. Controls

- **Frozen list:** PyPI: anyio, attrs, idna, jsonschema, packaging, pydantic, pygments, requests, rich, tqdm. npm:
  axios, chalk, commander, date-fns, dayjs, immer, nanoid, redux, socket.io, zod.
- **Pair rule:** for each package, the latest pair of consecutive patch releases (same major and minor, at 1.0 or
  later) published before 2026-12-01. These pairs are chosen mechanically by a script, not by hand.
- **Adjudication:** every finding on a control pair is checked by hand against the artifacts and written to
  `controls-triage.md`. Five pairs with no findings are spot-checked by diffing their public files. Patch releases are
  not assumed to be non-breaking: a real break found in a control is reported as a real break.

## 4. Latency

- **One timed run** is one process run, from argv to a JSON report written to `/dev/null`, using the release build.
  Runs are sequential, after one discarded warm-up run.
- **Per pair:** the median of 5 runs. **Across pairs:** p50, p95 (nearest rank) and maximum, with artifact sizes.
- **Host:** CPU, cores, OS and kernel are recorded, and the 1-minute load before and after. Runs are made only when
  the load is below half the logical cores; otherwise that is noted.
