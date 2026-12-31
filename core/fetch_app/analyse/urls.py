"""URLs, hosts, IP addresses and secret-looking strings in text.

Bounded: at most :data:`MAX_FOUND` distinct URLs and :data:`MAX_SECRETS`
secret-like strings are kept, every string is cut before it is searched,
and a value that looks like a secret is stored masked (first characters
and the length) - the report never carries a working key.
"""

from __future__ import annotations

import re
from collections.abc import Iterable
from urllib.parse import urlsplit

from core.fetch_app.analyse.limits import clean

MAX_FOUND = 3000
MAX_SECRETS = 100
MAX_SEARCH_CHARS = 2048

URL = re.compile(r"(?i)\b(?:https?|wss?|ftp|sftp|ssh|tcp|udp|mqtt|rtsp|rtmp)://[^\s\"'<>\\^`{}|\x00-\x1f\x7f]{3,512}")
IPV4 = re.compile(r"(?<![\d.])(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)(?![\d.])")

SECRET_PATTERNS: tuple[tuple[str, re.Pattern], ...] = (
    ("Google API key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("AWS access key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("Private key block", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")),
    ("Slack token", re.compile(r"\bxox[abprs]-[0-9A-Za-z-]{10,}\b")),
    ("GitHub token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[0-9A-Za-z]{30,}\b")),
    ("Stripe live key", re.compile(r"\b[sr]k_live_[0-9A-Za-z]{16,}\b")),
    ("JSON web token", re.compile(r"\beyJ[0-9A-Za-z_-]{8,}\.eyJ[0-9A-Za-z_-]{8,}\.[0-9A-Za-z_-]{8,}\b")),
    ("Firebase database URL", re.compile(r"\bhttps://[a-z0-9-]+\.firebaseio\.com\b")),
)


def mask(value: str) -> str:
    return f"{value[:4]}... ({len(value)} characters)"


class Collector:
    """Gathers URLs and secret-like strings from many strings, with their origin."""

    def __init__(self) -> None:
        self.urls: dict[str, str] = {}          # url -> first origin
        self.ips: dict[str, str] = {}
        self.secrets: dict[tuple[str, str], str] = {}
        self.truncated = False

    def add_all(self, strings: Iterable[str], origin: str) -> None:
        for text in strings:
            self.add(text, origin)

    def add(self, text: str, origin: str) -> None:
        if not text or len(text) < 4:
            return
        text = text[:MAX_SEARCH_CHARS]
        low = text.lower()
        if "://" in low:
            for m in URL.finditer(text):
                url = m.group(0).rstrip(".,;)")
                if url not in self.urls:
                    if len(self.urls) >= MAX_FOUND:
                        self.truncated = True
                        break
                    self.urls[url] = origin
        if text[0].isdigit() or "." in text:
            for m in IPV4.finditer(text):
                ip = m.group(0)
                if ip not in self.ips and not ip.startswith(("0.", "127.")) and \
                        ip not in ("255.255.255.255",) and len(self.ips) < 500:
                    self.ips[ip] = origin
        if len(self.secrets) < MAX_SECRETS:
            for label, pattern in SECRET_PATTERNS:
                m = pattern.search(text)
                if m:
                    key = (label, mask(m.group(0)))
                    self.secrets.setdefault(key, origin)

    def hosts(self) -> list[str]:
        seen: dict[str, None] = {}
        for url in self.urls:
            try:
                host = urlsplit(url).hostname
            except ValueError:
                continue
            if host:
                seen[host.lower()] = None
        return list(seen)

    def report(self) -> dict:
        return {
            "urls": [{"url": clean(u, 300), "found_in": clean(o, 120)}
                     for u, o in sorted(self.urls.items())],
            "hosts": [clean(h, 200) for h in sorted(self.hosts())],
            "ip_addresses": [{"ip": ip, "found_in": clean(o, 120)} for ip, o in sorted(self.ips.items())],
            "secrets": [{"kind": k, "value": v, "found_in": clean(o, 120)}
                        for (k, v), o in sorted(self.secrets.items())],
            "truncated": self.truncated,
        }
