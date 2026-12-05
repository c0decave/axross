"""A local fake of the three GitHub hosts the self-update talks to.

One ``http.server`` on loopback answers for every host and tells them apart
by the ``Host`` header, the way the real chain looks (measured 2026-10-25):

* ``api.github.com``  ``/repos/c0decave/axross/releases/latest`` - the JSON
  (``/repos/<repo>/releases``, the listing, when :attr:`FakeGitHub.listing`
  is set: the companion updates of core.messages_companion_update)
* ``github.com``      ``/c0decave/axross/releases/download/vX/<name>`` -
  302 to the asset host
* ``release-assets.githubusercontent.com`` - the bytes

:class:`FakeHttpsHandler` makes urllib's ``https://`` requests reach this
server in plain HTTP, Host header unchanged, so the code under test keeps
its real https URLs, host checks and redirect handling. ``tls=`` serves the
same routes over real TLS (for the proxy test, through a CONNECT proxy).

Every release carries ``SHA256SUMS.sig``, an Ed25519 signature of its
``SHA256SUMS`` made with :data:`TEST_SIGNING_KEY` - a key generated per test
run, never the real release key. A test makes the code under test trust it
with :func:`trust_test_key` (``monkeypatch``) or :func:`trusted_test_key`
(a context manager).
"""

from __future__ import annotations

import base64
import contextlib
import hashlib
import http.client
import http.server
import json
import ssl
import threading
import time
import urllib.parse
import urllib.request
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

API_HOST = "api.github.com"
WEB_HOST = "github.com"
ASSET_HOST = "release-assets.githubusercontent.com"
REPO = "c0decave/axross"
SUMS = "SHA256SUMS"
SIG = "SHA256SUMS.sig"

#: The signing key of every fake release (generated per test run).
TEST_SIGNING_KEY = Ed25519PrivateKey.generate()


def public_key_b64(private_key: Ed25519PrivateKey) -> str:
    """The raw 32-byte public key of *private_key* in base64 - the form
    core.self_update.TRUSTED_KEYS pins."""
    raw = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode("ascii")


TEST_PUBLIC_KEY = public_key_b64(TEST_SIGNING_KEY)


def trust_test_key(monkeypatch, *extra: str) -> None:
    """Make core.self_update trust :data:`TEST_SIGNING_KEY` (and *extra*)."""
    from core import self_update as SU

    monkeypatch.setattr(SU, "TRUSTED_KEYS", (TEST_PUBLIC_KEY, *extra))


@contextlib.contextmanager
def trusted_test_key():
    """:func:`trust_test_key` for code without a monkeypatch fixture."""
    from core import self_update as SU

    saved = SU.TRUSTED_KEYS
    SU.TRUSTED_KEYS = (TEST_PUBLIC_KEY,)
    try:
        yield
    finally:
        SU.TRUSTED_KEYS = saved


@dataclass
class FakeRelease:
    version: str
    files: dict[str, bytes] = field(default_factory=dict)
    prerelease: bool = False
    draft: bool = False
    notes: str = "## What is new\n\n- faster\n"
    #: name -> the SHA256SUMS line's hash (None: computed); a name mapped to
    #: "" is left out of SHA256SUMS.
    sums_override: dict[str, str] = field(default_factory=dict)
    #: Leave the SHA256SUMS asset out of the release.
    without_sums: bool = False
    #: name -> the API's "digest" ("" leaves it out; None: computed).
    digest_override: dict[str, str] = field(default_factory=dict)
    #: name -> the size the API states (None: the real size).
    size_override: dict[str, int] = field(default_factory=dict)
    #: The key SHA256SUMS.sig is made with.
    signing_key: Ed25519PrivateKey = field(default_factory=lambda: TEST_SIGNING_KEY)
    #: Leave the SHA256SUMS.sig asset out of the release.
    without_sig: bool = False
    #: Bytes of SHA256SUMS.sig instead of the signature (a broken one).
    sig_override: bytes | None = None
    #: The bytes the signature covers instead of the SHA256SUMS served (a
    #: release whose SHA256SUMS was rewritten after it was signed).
    signed_sums: bytes | None = None
    #: The "# axross-release" line SHA256SUMS starts with (None: this
    #: release's version; "": no such line - an old or replayed SHA256SUMS).
    release_line: str | None = None
    #: The repository the release belongs to, and the prefix of its version
    #: line (axross-android-companion's: "# axross-android-companion ").
    repo: str = REPO
    line_prefix: str = "# axross-release "
    #: Lines put into SHA256SUMS after the version line, as they are.
    extra_lines: list[str] = field(default_factory=list)

    @property
    def tag(self) -> str:
        return f"v{self.version}"

    def sums_text(self) -> str:
        named = self.version if self.release_line is None else self.release_line
        lines = ([f"{self.line_prefix}{named}"] if named else []) + list(self.extra_lines)
        for name, data in self.files.items():
            digest = self.sums_override.get(name)
            if digest == "":
                continue
            lines.append(f"{digest or hashlib.sha256(data).hexdigest()}  {name}")
        return "\n".join(lines) + "\n"

    def signature(self) -> bytes:
        if self.sig_override is not None:
            return self.sig_override
        signed = self.signed_sums if self.signed_sums is not None else self.sums_text().encode()
        return self.signing_key.sign(signed)

    def all_files(self) -> dict[str, bytes]:
        files = dict(self.files)
        if not self.without_sums:
            files[SUMS] = self.sums_text().encode()
        if not self.without_sig:
            files[SIG] = self.signature()
        return files

    def json(self) -> dict:
        assets = []
        for name, data in self.all_files().items():
            digest = self.digest_override.get(name)
            entry = {
                "name": name,
                "size": self.size_override.get(name, len(data)),
                "browser_download_url":
                    f"https://{WEB_HOST}/{self.repo}/releases/download/{self.tag}/{name}",
                "content_type": "application/octet-stream",
            }
            if digest != "":
                entry["digest"] = f"sha256:{digest or hashlib.sha256(data).hexdigest()}"
            assets.append(entry)
        return {
            "tag_name": self.tag,
            "name": f"axross {self.version}",
            "html_url": f"https://{WEB_HOST}/{self.repo}/releases/tag/{self.tag}",
            "draft": self.draft,
            "prerelease": self.prerelease,
            "body": self.notes,
            "assets": assets,
        }


class _QuietServer(http.server.ThreadingHTTPServer):
    def handle_error(self, request, client_address):
        """A client that hangs up early (a refused oversized answer, a
        cancel) is what several tests do on purpose: no traceback."""
        import sys

        if not isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
            super().handle_error(request, client_address)


class FakeGitHub:
    """The server. ``release`` is what releases/latest answers; the other
    attributes change how it answers (status, raw body, redirects, ...)."""

    def __init__(self, release: FakeRelease | None = None, *,
                 tls: tuple[str, str] | None = None, repo: str = REPO) -> None:
        self.release = release
        self.repo = repo
        #: The answer of ``/repos/<repo>/releases`` (the listing, newest
        #: first as GitHub sends it); None: that path is not served.
        self.listing: list[FakeRelease] | None = None
        self.requests: list[tuple[str, str]] = []  # (host, path) in order
        self.api_status = 200
        self.api_headers: dict[str, str] = {}
        self.api_body: bytes | None = None  # raw body instead of the JSON
        self.api_delay = 0.0
        self.redirect_to = f"https://{ASSET_HOST}"  # where github.com sends a download
        self.redirect_loop = False
        self.asset_status = 200
        #: name -> bytes served instead of the real file (wrong content).
        self.served_override: dict[str, bytes] = {}
        #: name -> stop after this many bytes and close (a cut connection).
        self.cut_after: dict[str, int] = {}
        #: Called with the byte count as an asset is served (for cancel tests).
        self.on_chunk = None
        self._lock = threading.Lock()
        handler = self._handler_class()
        self.server = _QuietServer(("127.0.0.1", 0), handler)
        self.server.daemon_threads = True
        if tls is not None:
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.load_cert_chain(*tls)
            self.server.socket = ctx.wrap_socket(self.server.socket, server_side=True)
        self.port = self.server.server_address[1]
        self._thread = threading.Thread(target=self.server.serve_forever,
                                        kwargs={"poll_interval": 0.02}, daemon=True)
        self._thread.start()

    def close(self) -> None:
        self.server.shutdown()
        self.server.server_close()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.close()

    def by_tag(self, tag: str) -> FakeRelease | None:
        """The release of *tag* (the listing's, else ``release``)."""
        for release in (self.listing or []) + ([self.release] if self.release else []):
            if release.tag == tag:
                return release
        return None

    def hosts(self) -> list[str]:
        with self._lock:
            return [h for h, _ in self.requests]

    def api_requests(self) -> int:
        return self.hosts().count(API_HOST)

    # -- serving -------------------------------------------------------------
    def _handler_class(self):
        fake = self

        class Handler(http.server.BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *args):  # noqa: D401 - silence
                pass

            def do_GET(self):  # noqa: N802 - http.server API
                host = (self.headers.get("Host") or "").split(":")[0]
                with fake._lock:
                    fake.requests.append((host, self.path))
                path = urllib.parse.urlsplit(self.path).path
                if host == API_HOST:
                    return self._api(path)
                if host == WEB_HOST:
                    return self._web(path)
                if host in (ASSET_HOST, "objects.githubusercontent.com"):
                    return self._asset(path)
                self._send(404, b"unknown host")

            def _send(self, status, body=b"", headers=None, ctype="application/octet-stream"):
                self.send_response(status)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                for k, v in (headers or {}).items():
                    self.send_header(k, v)
                self.end_headers()
                if body:
                    self.wfile.write(body)

            def _api(self, path):
                if fake.api_delay:
                    time.sleep(fake.api_delay)
                if fake.listing is not None and path == f"/repos/{fake.repo}/releases":
                    if fake.api_status != 200:
                        return self._send(fake.api_status,
                                          b'{"message": "API rate limit exceeded"}',
                                          fake.api_headers, "application/json")
                    body = fake.api_body if fake.api_body is not None else \
                        json.dumps([r.json() for r in fake.listing]).encode()
                    return self._send(200, body, fake.api_headers,
                                      "application/json; charset=utf-8")
                if path != f"/repos/{fake.repo}/releases/latest":
                    return self._send(404, b'{"message": "Not Found"}')
                if fake.api_status != 200:
                    return self._send(fake.api_status, b'{"message": "API rate limit exceeded"}',
                                      fake.api_headers, "application/json")
                if fake.api_body is not None:
                    body = fake.api_body
                elif fake.release is None:
                    return self._send(404, b'{"message": "Not Found"}')
                else:
                    body = json.dumps(fake.release.json()).encode()
                self._send(200, body, fake.api_headers, "application/json; charset=utf-8")

            def _web(self, path):
                prefix = f"/{fake.repo}/releases/download/"
                if not path.startswith(prefix):
                    return self._send(404)
                tag, _, name = path[len(prefix):].partition("/")
                release = fake.by_tag(tag)
                if release is None or name not in release.all_files():
                    return self._send(404)
                if fake.redirect_loop:
                    location = f"https://{WEB_HOST}{path}"
                elif fake.listing is not None:
                    location = (f"{fake.redirect_to}/github-production-release-asset/1/{tag}/"
                                f"{name}?sig=abc&rscd=attachment%3B+filename%3D{name}")
                else:
                    location = (f"{fake.redirect_to}/github-production-release-asset/1/{name}"
                                f"?sig=abc&rscd=attachment%3B+filename%3D{name}")
                self._send(302, b"", {"Location": location})

            def _asset(self, path):
                name = path.rsplit("/", 1)[-1]
                if fake.listing is not None:
                    release = fake.by_tag(path.rsplit("/", 2)[-2])
                else:
                    release = fake.release
                files = release.all_files() if release else {}
                if fake.asset_status != 200:
                    return self._send(fake.asset_status)
                if name not in files:
                    return self._send(404)
                data = fake.served_override.get(name, files[name])
                cut = fake.cut_after.get(name)
                self.send_response(200)
                self.send_header("Content-Type", "application/octet-stream")
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                sent = 0
                step = 65536
                while sent < len(data):
                    end = min(len(data), sent + step)
                    if cut is not None and end > cut:
                        self.wfile.write(data[sent:cut])
                        self.wfile.flush()
                        self.close_connection = True
                        return
                    self.wfile.write(data[sent:end])
                    sent = end
                    if fake.on_chunk is not None:
                        fake.on_chunk(sent)

        return Handler


class FakeHttpsHandler(urllib.request.HTTPSHandler):
    """urllib's https handler, but every https request goes to the fake in
    plain HTTP. The URL, and with it the Host header, stays the real one."""

    def __init__(self, port: int) -> None:
        super().__init__()
        self._port = port

    def https_open(self, req):
        port = self._port

        def connect(host, timeout=None, **_kwargs):
            return http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)

        return self.do_open(connect, req)


def newer_than(version: str, step: int = 1) -> str:
    major, minor, patch = (int(p) for p in version.split("."))
    return f"{major}.{minor}.{patch + step}"


def older_than(version: str) -> str:
    major, minor, patch = (int(p) for p in version.split("."))
    if patch:
        return f"{major}.{minor}.{patch - 1}"
    return f"{major}.{minor - 1}.0" if minor else f"{major - 1}.0.0"
