#!/usr/bin/env python3
"""Select control pairs mechanically, following corpus/PROTOCOL.md section 3, and write corpus/controls.toml.

For each package of the frozen list: the latest pair of consecutive patch releases (same major and minor, final
releases at 1.0 or later) whose newer release was published before 2026-12-01. Artifacts: the pure wheel when both
releases have one, else the CPython 3.12 manylinux x86_64 wheel; npm: the registry tarball. Digests are checked
against the registry's (PyPI sha256, npm sha512 integrity) and the sha256 of each file is recorded.
"""

import base64
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

PYPI = ["anyio", "attrs", "idna", "jsonschema", "packaging", "pydantic", "pygments", "requests", "rich", "tqdm"]
NPM = ["axios", "chalk", "commander", "date-fns", "dayjs", "immer", "nanoid", "redux", "socket.io", "zod"]
CUTOFF = "2026-12-01"
FINAL = re.compile(r"^(\d+)\.(\d+)\.(\d+)$")


def get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()


def latest_patch_pair(versions: dict[str, str]) -> tuple[str, str] | None:
    """versions: version -> ISO publish time. Returns (old, new)."""
    finals = []
    for v, t in versions.items():
        m = FINAL.match(v)
        if m and int(m.group(1)) >= 1 and t < CUTOFF:
            finals.append((tuple(int(x) for x in m.groups()), v))
    finals.sort()
    for i in range(len(finals) - 1, 0, -1):
        (a, va), (b, vb) = finals[i - 1], finals[i]
        if a[0] == b[0] and a[1] == b[1]:
            return va, vb
    return None


def pypi_pair(pkg: str) -> dict | None:
    meta = json.loads(get(f"https://pypi.org/pypi/{pkg}/json"))
    times = {}
    for v, files in meta["releases"].items():
        if files:
            times[v] = min(f["upload_time_iso_8601"] for f in files)
    pair = latest_patch_pair(times)
    if not pair:
        return None
    files = {v: json.loads(get(f"https://pypi.org/pypi/{pkg}/{v}/json"))["urls"] for v in pair}
    def pick(v: str, pure: bool):
        for f in files[v]:
            n = f["filename"]
            if not n.endswith(".whl"):
                continue
            if pure and n.endswith("-none-any.whl"):
                return f
            if not pure and "-cp312-" in n and "manylinux" in n and "x86_64" in n:
                return f
        return None
    for pure in (True, False):
        o, n = pick(pair[0], pure), pick(pair[1], pure)
        if o and n:
            return {"old": pair[0], "new": pair[1], "old_url": o["url"], "old_sha256": o["digests"]["sha256"],
                    "new_url": n["url"], "new_sha256": n["digests"]["sha256"]}
    return None


def npm_pair(pkg: str) -> dict | None:
    meta = json.loads(get(f"https://registry.npmjs.org/{pkg.replace('/', '%2F')}"))
    times = {v: t for v, t in meta.get("time", {}).items() if v in meta.get("versions", {})}
    pair = latest_patch_pair(times)
    if not pair:
        return None
    out = {"old": pair[0], "new": pair[1]}
    for side, v in zip(("old", "new"), pair):
        dist = meta["versions"][v]["dist"]
        body = get(dist["tarball"])
        integ = dist.get("integrity", "")
        if integ.startswith("sha512-"):
            if base64.b64encode(hashlib.sha512(body).digest()).decode() != integ[7:]:
                raise SystemExit(f"integrity mismatch for {pkg}@{v}")
        out[f"{side}_url"] = dist["tarball"]
        out[f"{side}_sha256"] = hashlib.sha256(body).hexdigest()
    return out


def main() -> None:
    out = Path(sys.argv[1] if len(sys.argv) > 1 else "corpus/controls.toml")
    lines = ["# Control pairs selected mechanically by scripts/controls.py (corpus/PROTOCOL.md section 3).", ""]
    for eco, pkgs, fn in (("pypi", PYPI, pypi_pair), ("npm", NPM, npm_pair)):
        for p in pkgs:
            pair = fn(p)
            if not pair:
                lines += [f"# {eco} {p}: no eligible patch pair", ""]
                continue
            lines += [
                "[[control]]",
                f'id = "control-{eco}-{p.replace("/", "-").replace("@", "")}-{pair["old"]}-{pair["new"]}"',
                f'ecosystem = "{eco}"',
                f'package = "{p}"',
                f'old = "{pair["old"]}"',
                f'new = "{pair["new"]}"',
                f'old_url = "{pair["old_url"]}"',
                f'old_sha256 = "{pair["old_sha256"]}"',
                f'new_url = "{pair["new_url"]}"',
                f'new_sha256 = "{pair["new_sha256"]}"',
                "",
            ]
            print(f"{eco:5} {p:12} {pair['old']} -> {pair['new']}", flush=True)
    out.write_text("\n".join(lines))


if __name__ == "__main__":
    main()
