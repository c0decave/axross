"""Reading a big F-Droid ``index-v2.json`` without loading it.

The official index is about 80 MB. It is read as a stream: the top-level
members are decoded one by one, and inside ``packages`` one package at a
time, so memory stays near the size of the largest single package. Diffs
(RFC 7386 JSON merge patches, ``/diff/<timestamp>.json``) are applied per
package on the way out, never to a whole index.

This module reads files that came from a network: it runs in the child
process (core.fetch_app.worker), and every length is bounded.
"""

from __future__ import annotations

import json
import os
import re
from collections.abc import Iterator

from core.fetch_app.analyse.limits import clean
from core.fetch_app.model import AnalyseError

MAX_VALUE = 48 << 20        # one package, or a top-level member
MAX_DIFF_LOAD = 128 << 20
MAX_PACKAGES = 200_000
_WS = " \t\r\n"
_DECODER = json.JSONDecoder()


class _Stream:
    def __init__(self, handle) -> None:
        self.f = handle
        self.buf = ""
        self.pos = 0
        self.eof = False

    def _refill(self, want: int = 1 << 20) -> bool:
        if self.eof:
            return False
        chunk = self.f.read(max(want, 1 << 20))
        if not chunk:
            self.eof = True
            return False
        if self.pos > (4 << 20):
            self.buf = self.buf[self.pos:]
            self.pos = 0
        self.buf += chunk
        return True

    def skip_ws(self) -> str:
        while True:
            while self.pos < len(self.buf) and self.buf[self.pos] in _WS:
                self.pos += 1
            if self.pos < len(self.buf):
                return self.buf[self.pos]
            if not self._refill():
                return ""

    def expect(self, ch: str) -> None:
        if self.skip_ws() != ch:
            raise AnalyseError(f"the index is malformed (expected {ch!r})")
        self.pos += 1

    def value(self):
        if not self.skip_ws():
            raise AnalyseError("the index is malformed or cut short")
        while True:
            try:
                value, end = _DECODER.raw_decode(self.buf, self.pos)
                self.pos = end
                return value
            except json.JSONDecodeError:
                have = len(self.buf) - self.pos
                if have > MAX_VALUE:
                    raise AnalyseError("an entry of the index is larger than allowed") from None
                if not self._refill(have):
                    raise AnalyseError("the index is malformed or cut short") from None
            except RecursionError:
                raise AnalyseError("the index is nested too deeply") from None


def iter_index(path) -> Iterator[tuple[str, str, object]]:
    """("top", key, value) for every top-level member except ``packages``
    and ("pkg", id, value) for each package, in file order."""
    with open(path, encoding="utf-8", errors="strict") as handle:
        s = _Stream(handle)
        try:
            s.expect("{")
            count = 0
            while True:
                ch = s.skip_ws()
                if ch == "}":
                    return
                key = s.value()
                if not isinstance(key, str):
                    raise AnalyseError("the index is malformed (a key is no string)")
                s.expect(":")
                if key == "packages":
                    s.expect("{")
                    while True:
                        ch = s.skip_ws()
                        if ch == "}":
                            s.pos += 1
                            break
                        pid = s.value()
                        if not isinstance(pid, str):
                            raise AnalyseError("the index is malformed (a package id)")
                        s.expect(":")
                        count += 1
                        if count > MAX_PACKAGES:
                            raise AnalyseError("the index lists too many packages")
                        yield "pkg", pid, s.value()
                        if s.skip_ws() == ",":
                            s.pos += 1
                else:
                    yield "top", key, s.value()
                if s.skip_ws() == ",":
                    s.pos += 1
        except UnicodeDecodeError:
            raise AnalyseError("the index is no UTF-8 text") from None


def merge_patch(target, patch):
    """RFC 7386."""
    if not isinstance(patch, dict):
        return patch
    if not isinstance(target, dict):
        target = {}
    for key, value in patch.items():
        if value is None:
            target.pop(key, None)
        else:
            target[key] = merge_patch(target.get(key), value)
    return target


def load_diffs(paths: list[str]) -> list[dict]:
    diffs = []
    for path in paths:
        try:
            if os.path.getsize(path) > MAX_DIFF_LOAD:
                raise AnalyseError("a diff is larger than allowed")
            with open(path, encoding="utf-8") as handle:
                data = json.load(handle)
        except (OSError, ValueError, RecursionError) as exc:
            raise AnalyseError(f"a diff cannot be read: {exc}") from None
        packages = data.get("packages") if isinstance(data, dict) else None
        diffs.append(packages if isinstance(packages, dict) else {})
    return diffs


def iter_packages(base: str, diffs: list[str]) -> Iterator[tuple[str, dict]]:
    """Every package of the index at *base* with the *diffs* applied in
    order (a package a diff deletes is left out, one a diff adds comes last)."""
    patches = load_diffs(diffs)
    seen: set[str] = set()
    for kind, key, value in iter_index(base):
        if kind != "pkg":
            continue
        seen.add(key)
        current = value if isinstance(value, dict) else None
        for patch in patches:
            if key in patch:
                current = merge_patch(current, patch[key]) if patch[key] is not None else None
        if isinstance(current, dict):
            yield key, current
    added: dict[str, dict | None] = {}
    for patch in patches:
        for key, value in patch.items():
            if key in seen:
                continue
            if value is None:
                added[key] = None
            else:
                added[key] = merge_patch(added.get(key), value) \
                    if isinstance(added.get(key), dict) else merge_patch(None, value)
    for key, value in added.items():
        if isinstance(value, dict):
            yield key, value


def localized(value, prefer=("en-US", "en", "en-GB")) -> str:
    """A localized-text field ({"en-US": "..."}) as one string, with control
    characters replaced (a repository's text is never trusted on a terminal)."""
    if isinstance(value, str):
        return clean(value, 1000)
    if not isinstance(value, dict):
        return ""
    for key in prefer:
        if isinstance(value.get(key), str):
            return clean(value[key], 1000)
    for item in value.values():
        if isinstance(item, str):
            return clean(item, 1000)
    return ""


_ABI = re.compile(r"^[A-Za-z0-9_-]{1,32}$")


def versions_of(package_id: str, package: dict, repo_url: str, limit: int = 200) -> list[dict]:
    """The versions of *package* as plain dicts (newest versionCode first)."""
    out = []
    versions = package.get("versions")
    if not isinstance(versions, dict):
        return out
    for key, version in versions.items():
        if not isinstance(version, dict):
            continue
        file_ = version.get("file") if isinstance(version.get("file"), dict) else {}
        manifest = version.get("manifest") if isinstance(version.get("manifest"), dict) else {}
        uses = manifest.get("usesSdk") if isinstance(manifest.get("usesSdk"), dict) else {}
        signer = manifest.get("signer") if isinstance(manifest.get("signer"), dict) else {}
        name = file_.get("name")
        code = manifest.get("versionCode")
        if not isinstance(name, str) or not isinstance(code, int) or isinstance(code, bool):
            continue
        sha = file_.get("sha256")
        size = file_.get("size")
        abis = [a for a in (manifest.get("nativecode") or []) if isinstance(a, str)
                and _ABI.fullmatch(a)] if isinstance(manifest.get("nativecode"), list) else []
        signers = [s.lower() for s in (signer.get("sha256") or []) if isinstance(s, str)] \
            if isinstance(signer.get("sha256"), list) else []
        out.append({
            "version_name": clean(manifest.get("versionName") or code, 100),
            "version_code": code,
            "file_name": clean(name, 300),
            "sha256": sha.lower() if isinstance(sha, str) else "",
            "size": size if isinstance(size, int) and not isinstance(size, bool) else 0,
            "signers": signers,
            "abis": abis,
            "min_sdk": uses.get("minSdkVersion") if isinstance(uses.get("minSdkVersion"), int) else 0,
            "target_sdk": uses.get("targetSdkVersion")
            if isinstance(uses.get("targetSdkVersion"), int) else 0,
            "anti_features": sorted(version["antiFeatures"])[:20]
            if isinstance(version.get("antiFeatures"), dict) else [],
            "apk_url": repo_url.rstrip("/") + name,
        })
        if len(out) >= limit * 4:
            break
    out.sort(key=lambda v: -v["version_code"])
    return out[:limit]


def search(base: str, diffs: list[str], query: str, repo_url: str,
           limit: int = 50) -> list[dict]:
    """Packages whose id, name or summary contains *query* (case-insensitive),
    best matches first; an exact id first of all."""
    needle = query.strip().lower()
    if not needle:
        return []
    scored: list[tuple[int, str, dict]] = []
    for pid, package in iter_packages(base, diffs):
        meta = package.get("metadata") if isinstance(package.get("metadata"), dict) else {}
        name = localized(meta.get("name"))
        summary = localized(meta.get("summary"))
        pl, nl = pid.lower(), name.lower()
        if pl == needle:
            score = 0
        elif nl == needle:
            score = 1
        elif nl.startswith(needle) or pl.startswith(needle):
            score = 2
        elif needle in nl or needle in pl:
            score = 3
        elif needle in summary.lower():
            score = 4
        else:
            continue
        scored.append((score, pl, {"package": pid, "name": name[:200], "summary": summary[:300],
                                   "repo": repo_url}))
    scored.sort(key=lambda t: (t[0], t[1]))
    return [item for _s, _p, item in scored[:limit]]


def package(base: str, diffs: list[str], package_id: str, repo_url: str) -> dict | None:
    """One package with its versions, or None."""
    for pid, value in iter_packages(base, diffs):
        if pid == package_id:
            meta = value.get("metadata") if isinstance(value.get("metadata"), dict) else {}
            return {"package": pid, "name": localized(meta.get("name"))[:200],
                    "summary": localized(meta.get("summary"))[:300], "repo": repo_url,
                    "versions": versions_of(pid, value, repo_url)}
    return None
