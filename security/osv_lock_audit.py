"""OSV audit of a tool's lock file (Cargo.lock or go.sum) for the binary-tools gate.

    python security/osv_lock_audit.py LOCKFILE [--json OUT]

Every package and version in the lock file is asked of the OSV database
(https://api.osv.dev, host needed: api.osv.dev:443, POST /v1/querybatch and GET
/v1/vulns/ID). The report lists each advisory (id, summary, whether it is withdrawn, the
fixed versions OSV names) so a person can judge it; the exit code is 0 when there is none.
Only the Python standard library is used. A Go go.sum lists the whole module graph, which
is a superset of what the binary links; a finding there is a lead to check, not proof.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import urllib.request

API = "https://api.osv.dev"


def parse_cargo_lock(text: str) -> list[tuple[str, str, str]]:
    out = []
    for block in text.split("[[package]]")[1:]:
        name = re.search(r'^name = "([^"]+)"', block, re.M)
        version = re.search(r'^version = "([^"]+)"', block, re.M)
        source = re.search(r'^source = "([^"]+)"', block, re.M)
        if name and version and source and source.group(1).startswith("registry+"):
            out.append(("crates.io", name.group(1), version.group(1)))
    return sorted(set(out))


def parse_go_sum(text: str) -> list[tuple[str, str, str]]:
    out = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 3 and not parts[1].endswith("/go.mod"):
            out.add(("Go", parts[0], parts[1]))
    return sorted(out)


def _post(path: str, body: dict) -> dict:
    req = urllib.request.Request(API + path, data=json.dumps(body).encode(),
                                 headers={"Content-Type": "application/json", "User-Agent": "axross-gate"})
    with urllib.request.urlopen(req, timeout=60) as resp:   # noqa: S310 - fixed https host
        return json.load(resp)


def _get(path: str) -> dict:
    req = urllib.request.Request(API + path, headers={"User-Agent": "axross-gate"})
    with urllib.request.urlopen(req, timeout=60) as resp:   # noqa: S310
        return json.load(resp)


def audit(packages: list[tuple[str, str, str]]) -> dict:
    findings: dict[str, dict] = {}
    for start in range(0, len(packages), 500):
        chunk = packages[start:start + 500]
        reply = _post("/v1/querybatch", {"queries": [
            {"package": {"name": n, "ecosystem": e}, "version": v} for e, n, v in chunk]})
        for (eco, name, version), result in zip(chunk, reply.get("results", [])):
            for vuln in result.get("vulns", []) or []:
                item = findings.setdefault(vuln["id"], {"id": vuln["id"], "packages": []})
                item["packages"].append(f"{name} {version}")
    for vid, item in findings.items():
        try:
            detail = _get("/v1/vulns/" + vid)
        except OSError:
            continue
        item["summary"] = detail.get("summary", "")
        item["withdrawn"] = detail.get("withdrawn", "")
        item["aliases"] = detail.get("aliases", [])
        fixed = set()
        for aff in detail.get("affected", []):
            for rng in aff.get("ranges", []):
                for ev in rng.get("events", []):
                    if "fixed" in ev:
                        fixed.add(ev["fixed"])
        item["fixed"] = sorted(fixed)
    return {"packages": len(packages), "findings": sorted(findings.values(), key=lambda f: f["id"])}


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("lock")
    parser.add_argument("--json")
    args = parser.parse_args(argv)
    text = open(args.lock, encoding="utf-8").read()
    packages = parse_go_sum(text) if args.lock.endswith("go.sum") else parse_cargo_lock(text)
    result = audit(packages)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as handle:
            json.dump(result, handle, indent=2, sort_keys=True)
    print(f"{result['packages']} packages, {len(result['findings'])} advisories")
    for f in result["findings"]:
        print(f"  {f['id']} {f.get('summary','')[:90]} withdrawn={bool(f.get('withdrawn'))} "
              f"fixed={f.get('fixed')} in: {', '.join(f['packages'])}")
    return 1 if result["findings"] else 0


if __name__ == "__main__":
    sys.exit(main())
