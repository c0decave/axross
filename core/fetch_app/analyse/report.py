"""The analysis dict as JSON text and as Markdown.

Everything in the dict came from an untrusted file and was cleaned by the
analysers (control and bidi characters replaced, lengths cut); the Markdown
renderer additionally escapes what Markdown or HTML would act on, so a
manifest string never becomes a link, a heading or a tag in the export.
"""

from __future__ import annotations

import json
import re

SCHEMA = 1
_ESCAPE = re.compile(r"([\\`*_\[\]<>|~])")


def md(value, limit: int = 300) -> str:
    """*value* as inline Markdown text (escaped, one line)."""
    text = "" if value is None else str(value)
    text = text.replace("\r", " ").replace("\n", " ")
    if len(text) > limit:
        text = text[:limit] + "..."
    return _ESCAPE.sub(r"\\\1", text)


def to_json(report: dict) -> str:
    return json.dumps({"schema": SCHEMA, **report}, indent=2, sort_keys=False, ensure_ascii=True)


def _table(rows: list[list], header: list[str]) -> list[str]:
    if not rows:
        return []
    out = ["| " + " | ".join(header) + " |", "|" + "|".join("---" for _ in header) + "|"]
    for row in rows:
        out.append("| " + " | ".join(md(c, 160) for c in row) + " |")
    out.append("")
    return out


def _findings(report: dict) -> list[str]:
    out = []
    if report.get("findings"):
        out += ["## Findings", ""]
        for f in report["findings"]:
            out.append(f"- **{md(f['level'])}**: {md(f['text'], 400)}")
        out.append("")
    return out


def _common_tail(report: dict) -> list[str]:
    out: list[str] = []
    net = report.get("network") or {}
    if report.get("trackers"):
        out += [f"## Trackers (list: {md(report.get('tracker_list'))})", ""]
        out += _table([[t["name"], t["category"], ", ".join(t["evidence"])] for t in report["trackers"]],
                      ["Tracker", "Category", "Evidence"])
    if net.get("urls"):
        out += [f"## URLs ({len(net['urls'])})", ""]
        out += _table([[u["url"], u["found_in"]] for u in net["urls"][:400]], ["URL", "Found in"])
        if len(net["urls"]) > 400:
            out += [f"... {len(net['urls']) - 400} more in the JSON export.", ""]
    if net.get("ip_addresses"):
        out += ["## IP addresses", ""]
        out += _table([[i["ip"], i["found_in"]] for i in net["ip_addresses"]], ["Address", "Found in"])
    if net.get("secrets"):
        out += ["## Secret-like strings (masked)", ""]
        out += _table([[s["kind"], s["value"], s["found_in"]] for s in net["secrets"]],
                      ["Kind", "Value", "Found in"])
    if report.get("warnings"):
        out += ["## Warnings", ""] + [f"- {md(w, 400)}" for w in report["warnings"]] + [""]
    if report.get("limits"):
        out += ["Limits reached (the report is incomplete): " + ", ".join(md(x) for x in report["limits"]), ""]
    return out


def to_markdown(report: dict) -> str:
    kind = report.get("kind")
    s = report.get("summary", {})
    out = [f"# Analysis of {md(report.get('file', {}).get('name') or 'the app')}", ""]
    out += _findings(report)
    if kind == "apk":
        app = report["application"]
        out += ["## Summary", "",
                f"- Package: `{md(s.get('package'))}`",
                f"- Version: {md(s.get('version_name'))} (code {md(s.get('version_code'))})",
                f"- SDK: min {md(s.get('min_sdk'))}, target {md(s.get('target_sdk'))}, "
                f"compile {md(s.get('compile_sdk'))}",
                f"- Debuggable: {app['debuggable']}; allowBackup: {app['allow_backup']}; "
                f"cleartext traffic: {md(app['uses_cleartext_traffic'])}", ""]
        sig = report.get("signature", {})
        out += ["## Signature", ""]
        if sig.get("verified"):
            schemes = ", ".join(f"v{k}: {md(v, 80)}" for k, v in sorted(sig["schemes"].items()))
            out.append(f"- Schemes: {schemes}")
            c = sig.get("certificate", {})
            out += [f"- Certificate SHA-256: `{md(c.get('sha256'))}`", f"- Subject: {md(c.get('subject'))}",
                    f"- Issuer: {md(c.get('issuer'))}",
                    f"- Valid: {md(c.get('not_before'))} to {md(c.get('not_after'))}",
                    f"- Key: {md(c.get('key'))}; signature hash: {md(c.get('signature_hash'))}"]
            out += [f"- Warning: {md(w)}" for w in sig.get("warnings", [])]
        else:
            out.append(f"- **Not verified**: {md(sig.get('error'))}")
        out.append("")
        perms = report.get("permissions", [])
        out += [f"## Permissions ({len(perms)})", ""]
        out += _table([[p["name"], p["class"]] for p in perms], ["Permission", "Class"])
        comps = report.get("components", [])
        out += [f"## Components ({len(comps)})", ""]
        out += _table([[c["type"], c["name"], "exported" if c["exported_effective"] else "private",
                        c["permission"] or "-"] for c in comps[:500]],
                      ["Type", "Name", "Exposure", "Permission"])
        if report.get("deep_links"):
            out += ["## Deep links", ""]
            out += _table([[d["component"], d.get("scheme", ""), d.get("host", ""),
                            d.get("path") or d.get("pathPrefix") or d.get("pathPattern") or ""]
                           for d in report["deep_links"]], ["Component", "Scheme", "Host", "Path"])
        nsc = report.get("network_security_config")
        if nsc:
            out += ["## Network security config", "",
                    f"- Base cleartext: {md(nsc.get('base_cleartext'))}; trust anchors: "
                    f"{md(', '.join(nsc.get('base_trust_anchors', [])))}",
                    f"- Domain rules: {len(nsc.get('domains', []))}; debug overrides: "
                    f"{nsc.get('debug_overrides')}", ""]
        nl = report.get("native_libraries", {})
        if nl.get("files"):
            out += [f"## Native libraries (ABIs: {md(', '.join(nl['abis']))})", ""]
            out += _table([[f["abi"], f["name"], f["size"], (f.get("sha256") or "")[:16]]
                           for f in nl["files"][:300]], ["ABI", "Library", "Size", "SHA-256 (start)"])
        dex = report.get("dex", {})
        if dex.get("files"):
            out += ["## DEX", ""]
            out += _table([[d["name"], d["version"], d["classes"], d["strings"]] for d in dex["files"]],
                          ["File", "Version", "Classes", "Strings"])
            out += _table([[p["prefix"], p["classes"]] for p in dex.get("top_packages", [])[:15]],
                          ["Top package prefix", "Classes"])
    elif kind == "ipa":
        out += ["## Summary", "",
                f"- Bundle id: `{md(s.get('bundle_id'))}`", f"- Name: {md(s.get('name'))}",
                f"- Version: {md(s.get('version'))} (build {md(s.get('build'))})",
                f"- Minimum OS: {md(s.get('minimum_os'))}; devices: {md(', '.join(s.get('device_family', [])))}",
                ""]
        fp = report.get("fairplay", {})
        out += ["## FairPlay", "", f"- {md(fp.get('note'))}",
                f"- Encrypted executables: {len(fp.get('encrypted_binaries', []))}", ""]
        sg = report.get("signing")
        if sg:
            out += ["## Code signature", "", f"- Identifier: {md(sg.get('identifier'))}",
                    f"- Team id: {md(sg.get('team_id'))}; hash: {md(sg.get('hash_type'))}; "
                    f"ad hoc: {sg.get('adhoc')}", f"- cdhash: `{md(sg.get('cdhash'))}`"]
            for c in sg.get("certificates", []):
                out.append(f"- Certificate: {md(c.get('subject'))} (SHA-256 `{md(c.get('sha256'))}`)")
            out += [f"- {md(sg.get('note'))}", ""]
        ents = report.get("entitlements")
        if isinstance(ents, dict):
            out += ["## Entitlements", ""]
            out += _table([[k, json.dumps(v)[:120]] for k, v in sorted(ents.items())], ["Key", "Value"])
        pp = report.get("provisioning_profile")
        if pp:
            out += ["## Provisioning profile", "", f"- {md(pp.get('name'))}: {md(pp.get('kind'))}, "
                    f"expires {md(pp.get('expiration'))}, devices {md(pp.get('provisioned_devices'))}", ""]
        ats = report.get("ats", {})
        out += ["## App Transport Security", "",
                f"- Configured: {ats.get('configured')}; arbitrary loads: {ats.get('arbitrary_loads')}", ""]
        out += _table([[e["domain"], e["allows_insecure_http"], e["minimum_tls"]]
                       for e in ats.get("exceptions", [])], ["Domain", "Insecure HTTP", "Min TLS"])
        perms = s.get("permission_strings", {})
        if perms:
            out += ["## Permission texts", ""]
            out += _table([[k, v] for k, v in sorted(perms.items())], ["Key", "Text"])
        if s.get("url_schemes"):
            out += ["## URL schemes", "", ", ".join(md(x) for x in s["url_schemes"]), ""]
        bins = report.get("binaries", [])
        out += [f"## Executables ({len(bins)})", ""]
        rows = []
        for b in bins:
            for a in b.get("archs", []):
                rows.append([b["path"], b["role"], a["cpu"], "encrypted" if a["encrypted"] else "plain",
                             (a.get("signature") or {}).get("code_directory", {}).get("team_id", "")
                             if isinstance((a.get("signature") or {}).get("code_directory"), dict) else ""])
            if b.get("error"):
                rows.append([b["path"], b["role"], "-", b["error"], ""])
        out += _table(rows[:400], ["Path", "Role", "CPU", "State", "Team"])
        fw = report.get("frameworks", [])
        if fw:
            out += [f"## Frameworks ({len(fw)})", ""]
            out += _table([[f["name"], f.get("bundle_id", ""), f.get("version", ""),
                            "yes" if f.get("privacy_manifest") else ""] for f in fw[:300]],
                          ["Framework", "Bundle id", "Version", "Privacy manifest"])
        pm = report.get("privacy_manifests", [])
        if pm:
            out += ["## Privacy manifests", ""]
            out += _table([[p["path"], p.get("tracking"), ", ".join(p.get("tracking_domains", [])),
                            len(p.get("collected_data", []))] for p in pm],
                          ["File", "Tracking", "Tracking domains", "Data types"])
    else:
        out += ["The report has no known kind.", ""]
    out += _common_tail(report)
    return "\n".join(out).rstrip() + "\n"
