#!/usr/bin/env python3
"""Backtest: download pinned artifacts, run the checker on every pair, score against the labels.

Usage:
  scripts/backtest.py CASES.toml OUT.json [--bin PATH] [--cache DIR] [--bench N] [--controls]

Every download is checked against the sha256 recorded in the corpus file before use; nothing downloaded is executed.
Scoring follows corpus/PROTOCOL.md: a case is *caught* when a breaking or semantic finding names the labelled symbol
(or a member/parameter of it) with a rule that fits the labelled kind; a review finding on it is *flagged*; an
incomplete run without a catch is *indeterminate*; anything else is *missed*.
"""

import argparse
import hashlib
import json
import math
import os
import platform
import random
import statistics
import subprocess
import sys
import time
import tomllib
import urllib.request
from pathlib import Path

# Rule families that fit each labelled kind.
FITS = {
    "removed-export": ["REMOVED-EXPORT", "REMOVED-MODULE", "MEANING-REMOVED", "EXT-MODULE-MISSING", "MODULE-RAISES"],
    "removed-submodule": ["REMOVED-MODULE", "EXT-MODULE-MISSING", "REMOVED-ENTRY", "MODULE-RAISES", "REMOVED-EXPORT"],
    "c-extension-removed": ["EXT-MODULE-MISSING", "REMOVED-MODULE", "EXT-INIT-MISSING", "MODULE-RAISES"],
    "removed-method": ["MEMBER-REMOVED", "REMOVED-MEMBER", "REMOVED-EXPORT", "KIND-CHANGED"],
    "removed-static-member": ["MEMBER-REMOVED", "REMOVED-MEMBER"],
    "removed-property": ["MEMBER-REMOVED", "REMOVED-MEMBER", "PROP-OPTIONAL-CHANGED", "TYPEDDICT-KEY"],
    "removed-interface-member": ["MEMBER-REMOVED", "REMOVED-MEMBER"],
    "property-renamed": ["MEMBER-REMOVED", "REMOVED-MEMBER", "PROP-REQUIRED-ADDED"],
    "removed-enum-member": ["ENUM-MEMBER-REMOVED", "MEMBER-REMOVED"],
    "removed-parameter": ["PARAM-REMOVED", "PARAM-RENAMED", "VARKW-REMOVED", "VARARGS-REMOVED", "OVERLOAD-NOT-ACCEPTED", "PARAM-KIND-CHANGED", "PARAM-TYPE-NARROWED"],
    "new-required-parameter": ["PARAM-REQUIRED-ADDED", "PARAM-DEFAULT-REMOVED", "PARAM-REORDERED", "OVERLOAD-NOT-ACCEPTED"],
    "positional-parameter-inserted": ["PARAM-REQUIRED-ADDED", "PARAM-REORDERED", "PARAM-TYPE-NARROWED", "PARAM-REMOVED"],
    "positional-reorder": ["PARAM-REORDERED", "PARAM-TYPE-NARROWED"],
    "positional-to-keyword-only": ["PARAM-KIND-CHANGED", "PARAM-REMOVED"],
    "parameter-type-narrowed": ["PARAM-TYPE-NARROWED", "OVERLOAD-NOT-ACCEPTED", "ALIAS-TYPE-CHANGED", "PROP-TYPE-CHANGED"],
    "return-type-widened": ["RETURN-TYPE-WIDENED", "VALUE-TYPE-CHANGED", "ALIAS-TYPE-CHANGED", "PROP-TYPE-CHANGED"],
    "interface-required-property-added": ["PROP-REQUIRED-ADDED", "PROP-OPTIONAL-CHANGED", "PROTOCOL-MEMBER-ADDED", "TYPEDDICT-KEY-REQUIRED-ADDED", "TYPEDDICT-KEY-NOW-REQUIRED"],
    "generic-argument-changed": ["TYPEPARAM", "ALIAS-TYPE-CHANGED", "PARAM-TYPE-NARROWED", "RETURN-TYPE-WIDENED", "PROP-TYPE-CHANGED"],
}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def fetch(url: str, digest: str, cache: Path) -> Path:
    name = url.rsplit("/", 1)[-1]
    dest = cache / digest[:16] / name
    if dest.exists() and sha256(dest) == digest:
        return dest
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_suffix(dest.suffix + ".part")
    with urllib.request.urlopen(url, timeout=120) as r, open(tmp, "wb") as f:
        while True:
            b = r.read(1 << 20)
            if not b:
                break
            f.write(b)
    got = sha256(tmp)
    if got != digest:
        tmp.unlink()
        raise SystemExit(f"sha256 mismatch for {url}: {got} != {digest}")
    tmp.rename(dest)
    return dest


def norm_symbol(s: str) -> str:
    # `pkg [node16-import]#Name` -> `pkg#Name`
    if " [" in s:
        head, rest = s.split(" [", 1)
        s = head + rest[rest.index("]") + 1 :]
    return s


def nvme_temp_c():
    """Temperature of the first NVMe drive in degrees Celsius (Linux hwmon), or None where unavailable."""
    base = Path("/sys/class/hwmon")
    if not base.is_dir():
        return None
    try:
        entries = sorted(base.iterdir())
    except OSError:
        return None
    for h in entries:
        try:
            if (h / "name").read_text().strip() == "nvme":
                return int((h / "temp1_input").read_text().strip()) // 1000
        except (OSError, ValueError):
            continue
    return None


def matches(case_symbol: str, finding_symbol: str) -> bool:
    a, b = norm_symbol(case_symbol), norm_symbol(finding_symbol)
    # Constructors are reported on the class: `pkg.Cls.__init__` / `pkg#Cls.constructor` -> `pkg.Cls`.
    for suffix in (".__init__", ".__new__", ".constructor"):
        if a.endswith(suffix):
            a = a[: -len(suffix)]
    candidates = [a]
    # `@types/node/dns#X`: consumers import the ambient module "dns", which is how it is reported.
    if a.startswith("@types/") and a.count("/") >= 2:
        candidates.append(a.split("/", 2)[2])
    for c in candidates:
        if b == c or any(b.startswith(c + sep) for sep in (".", "#")):
            return True
    return False


def score(case: dict, report: dict) -> tuple[str, list]:
    fits = FITS.get(case["kind"], [])
    hits = [
        f
        for f in report.get("findings", [])
        if any(matches(case["symbol"], s) for s in [f["symbol"], *f.get("aliases", [])])
    ]
    def fit(f):
        return any(x in f["rule"] for x in fits)
    caught = [f for f in hits if f["severity"] in ("breaking", "semantic") and fit(f)]
    if caught:
        return "caught", caught
    flagged = [f for f in hits if f["severity"] in ("review", "breaking", "semantic")]
    if flagged:
        return "flagged", flagged
    if not report.get("complete", True):
        return "indeterminate", []
    return "missed", []


def wilson(k: int, n: int, z: float = 1.959964) -> tuple[float, float]:
    if n == 0:
        return (0.0, 0.0)
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return (max(0.0, c - h), min(1.0, c + h))


def cluster_bootstrap(rows: list, reps: int = 10000, seed: int = 20261224) -> tuple[float, float]:
    by_pkg: dict[str, list[int]] = {}
    for r in rows:
        by_pkg.setdefault(f'{r["ecosystem"]}:{r["package"]}', []).append(1 if r["outcome"] == "caught" else 0)
    pkgs = list(by_pkg.values())
    if not pkgs:
        return (0.0, 0.0)
    rng = random.Random(seed)
    stats = []
    for _ in range(reps):
        sample = [pkgs[rng.randrange(len(pkgs))] for _ in pkgs]
        k = sum(sum(s) for s in sample)
        n = sum(len(s) for s in sample)
        stats.append(k / n)
    stats.sort()
    return (stats[int(0.025 * reps)], stats[int(0.975 * reps) - 1])


def run_check(binary: str, old: Path, new: Path) -> tuple[int, dict, float]:
    t0 = time.perf_counter()
    try:
        p = subprocess.run([binary, "check", str(old), str(new), "--format", "json"], capture_output=True, timeout=180)
    except subprocess.TimeoutExpired:
        return -1, {"findings": [], "complete": False, "error": "timed out after 180 s"}, time.perf_counter() - t0
    dt = time.perf_counter() - t0
    try:
        rep = json.loads(p.stdout)
    except json.JSONDecodeError:
        rep = {"findings": [], "complete": False, "error": p.stderr.decode(errors="replace")[:500]}
    return p.returncode, rep, dt


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("cases")
    ap.add_argument("out")
    ap.add_argument("--bin", default="target/release/semver-poly-guard")
    ap.add_argument("--cache", default=os.path.expanduser("~/.cache/semver-poly-guard-corpus"))
    ap.add_argument("--bench", type=int, default=0, help="timed runs per pair (after one warm-up)")
    ap.add_argument("--controls", action="store_true", help="score [[control]] entries (findings only)")
    a = ap.parse_args()
    cache = Path(a.cache)
    data = tomllib.loads(Path(a.cases).read_text())
    entries = data.get("control" if a.controls else "case", [])
    load_before = os.getloadavg()[0]
    temp_before = nvme_temp_c()
    rows = []
    for c in entries:
        old = fetch(c["old_url"], c["old_sha256"], cache)
        new = fetch(c["new_url"], c["new_sha256"], cache)
        code, rep, dt = run_check(a.bin, old, new)
        times = []
        if a.bench:
            for _ in range(a.bench):
                times.append(run_check(a.bin, old, new)[2])
        row = {
            "id": c["id"],
            "ecosystem": c["ecosystem"],
            "package": c["package"],
            "old": c["old"],
            "new": c["new"],
            "exit_code": code,
            "complete": rep.get("complete"),
            "counts": rep.get("counts"),
            "bytes": old.stat().st_size + new.stat().st_size,
            "seconds": dt,
            "median_seconds": statistics.median(times) if times else None,
        }
        if a.controls:
            row["findings"] = [
                {k: f.get(k) for k in ("severity", "rule", "symbol", "message")}
                for f in rep.get("findings", [])
                if f["severity"] != "additive"
            ]
        else:
            outcome, evidence = score(c, rep)
            row.update(
                kind=c["kind"],
                symbol=c["symbol"],
                outcome=outcome,
                evidence=[{k: f.get(k) for k in ("severity", "rule", "symbol", "message")} for f in evidence[:3]],
            )
        rows.append(row)
        status = row.get("outcome") or f'{(rep.get("counts") or {}).get("breaking", "?")} breaking'
        print(f'{c["id"]:<60} {status:<14} {dt * 1000:8.1f} ms', flush=True)
    summary = {
        "tool": subprocess.run([a.bin, "--version"], capture_output=True, text=True).stdout.strip(),
        "host": {
            "cpu": platform.processor() or platform.machine(),
            "logical_cpus": os.cpu_count(),
            "os": f"{platform.system()} {platform.release()}",
            "load_1min_before": round(load_before, 2),
            "load_1min_after": round(os.getloadavg()[0], 2),
            "nvme_temp_c_before": temp_before,
            "nvme_temp_c_after": nvme_temp_c(),
        },
        "rows": rows,
    }
    if not a.controls:
        n = len(rows)
        k = sum(r["outcome"] == "caught" for r in rows)
        pk: dict[str, list[str]] = {}
        for r in rows:
            pk.setdefault(f'{r["ecosystem"]}:{r["package"]}', []).append(r["outcome"])
        summary["recall"] = {
            "cases": n,
            "caught": k,
            "flagged": sum(r["outcome"] == "flagged" for r in rows),
            "indeterminate": sum(r["outcome"] == "indeterminate" for r in rows),
            "missed": sum(r["outcome"] == "missed" for r in rows),
            "rate": k / n if n else None,
            "wilson95": wilson(k, n),
            "package_cluster_bootstrap95": cluster_bootstrap(rows),
            "packages": len(pk),
            "packages_all_caught": sum(all(o == "caught" for o in v) for v in pk.values()),
        }
    if a.bench:
        med = sorted(r["median_seconds"] for r in rows)
        def nearest_rank(q: float) -> float:
            return med[max(0, math.ceil(q * len(med)) - 1)]
        summary["latency"] = {
            "runs_per_pair": a.bench,
            "p50_ms": round(nearest_rank(0.5) * 1000, 1),
            "p95_ms": round(nearest_rank(0.95) * 1000, 1),
            "max_ms": round(med[-1] * 1000, 1),
            "largest_pair_bytes": max(r["bytes"] for r in rows),
        }
    Path(a.out).write_text(json.dumps(summary, indent=2) + "\n")
    if "recall" in summary:
        r = summary["recall"]
        print(f'\ncaught {r["caught"]}/{r["cases"]}  flagged {r["flagged"]}  indeterminate {r["indeterminate"]}  missed {r["missed"]}')
    if "latency" in summary:
        print(f'latency p50 {summary["latency"]["p50_ms"]} ms, p95 {summary["latency"]["p95_ms"]} ms, max {summary["latency"]["max_ms"]} ms')


if __name__ == "__main__":
    sys.exit(main())
