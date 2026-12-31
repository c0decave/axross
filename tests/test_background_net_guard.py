"""No new code path connects by itself past the gate (core.background_net).

Two guards: the program's real start with every socket recorded, and a list of
the places that can open a connection. A new place fails here: decide whether
the user starts it (list it as that) or axross does (then it goes through
core.background_app.gate().request, or is noted as the user's own unattended).
"""

from __future__ import annotations

import ast
import collections
import os
import subprocess
import sys
import textwrap
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

DRIVER = textwrap.dedent('''
    import json, os, socket, sys
    seen = []
    LOCAL = ("127.", "::1", "localhost")

    def outside(host):
        return isinstance(host, str) and not host.startswith(LOCAL)

    real_connect, real_connect_ex = socket.socket.connect, socket.socket.connect_ex
    real_sendto, real_getaddrinfo = socket.socket.sendto, socket.getaddrinfo

    def check(address):
        if isinstance(address, tuple) and outside(address[0]):
            seen.append(address[0])
            raise OSError("the guard: no connection")

    def connect(self, address):
        check(address)
        return real_connect(self, address)

    def connect_ex(self, address):
        check(address)
        return real_connect_ex(self, address)

    def sendto(self, data, *args):
        check(args[-1])
        return real_sendto(self, data, *args)

    def getaddrinfo(host, *args, **kwargs):
        if outside(host):
            seen.append(host)
            raise socket.gaierror("the guard: no lookup")
        return real_getaddrinfo(host, *args, **kwargs)

    socket.socket.connect, socket.socket.connect_ex = connect, connect_ex
    socket.socket.sendto, socket.getaddrinfo = sendto, getaddrinfo
    socket.gethostbyname = lambda host: getaddrinfo(host, None)[0][4][0]

    sys.path.insert(0, os.environ["AXROSS_ROOT"])
    import main
    from PyQt6.QtCore import QTimer
    from ui import main_window, update_ui

    update_ui.START_CHECK_DELAY_MS = 100
    real_show = main_window.MainWindow.show

    def show(window):
        real_show(window)

        def look():
            from ui import background_net_ui

            cards = [c.pid for c in window.findChildren(background_net_ui.Card)]
            window.show_background_connections()
            print("RESULT " + json.dumps({"seen": seen, "cards": cards}), flush=True)
            os._exit(0)

        QTimer.singleShot(int(os.environ["LOOK_MS"]), look)

    main_window.MainWindow.show = show
    sys.argv = ["axross"]
    raise SystemExit(main.main())
''')


def _start(tmp_path, settings: str | None = None):
    import json

    home = tmp_path / "home"
    (home / ".config" / "axross").mkdir(parents=True)
    if settings is not None:
        (home / ".config" / "axross" / "settings.json").write_text(settings)
    driver = tmp_path / "drive.py"
    driver.write_text(DRIVER)
    env = {"PATH": os.environ.get("PATH", ""), "HOME": str(home), "TMPDIR": str(tmp_path),
           "QT_QPA_PLATFORM": "offscreen", "LANG": "C.UTF-8", "AXROSS_ROOT": str(ROOT), "LOOK_MS": "4000",
           "PYTHONPATH": os.pathsep.join(p for p in sys.path if p and "site-packages" in p)}
    done = subprocess.run([sys.executable, str(driver)], env=env, cwd=tmp_path, capture_output=True,
                          text=True, timeout=120)
    lines = [line for line in done.stdout.splitlines() if line.startswith("RESULT ")]
    assert lines, done.stdout[-2000:] + done.stderr[-4000:]
    return json.loads(lines[0][7:])


def test_the_start_of_the_window_connects_nowhere(tmp_path):
    result = _start(tmp_path)
    assert result["seen"] == []
    assert result["cards"] == ["update_check"]  # (the check at start was reached, and asks)


def test_the_guard_sees_an_allowed_check(tmp_path):
    result = _start(tmp_path, '{"background_connections": {"update_check": "allow"}}')
    assert "api.github.com" in result["seen"] and result["cards"] == []


# -- the places that can open a connection -----------------------------------------------------

_NAMES = {"urlopen", "build_opener", "create_connection", "HTTPSConnection", "HTTPConnection",
          "check_reissued", "urlretrieve", "QNetworkAccessManager", "open_connection",
          # mail, FTP, SSH, SMB, LDAP and chat clients (their subclasses here too)
          "SMTP", "SMTP_SSL", "_SMTP", "IMAP4", "IMAP4_SSL", "_IMAP4", "_IMAP4_SSL", "_ProxyIMAP4",
          "_ProxyIMAP4_SSL", "POP3", "POP3_SSL", "_ProxyPOP3", "_ProxyPOP3_SSL", "FTP", "FTP_TLS",
          "_FTP", "_FTP_TLS", "_ProxyFTP", "_ProxyFTP_TLS", "SSHClient", "register_session", "AsyncClient"}
_FULL = ("requests.get", "requests.post", "requests.put", "requests.head", "requests.request",
         "requests.Session", "opener.open", "socket.socket", "SU.check", "CU.check", "MU.check",
         "SU.update", "SU.fetch", "self_update.fetch", "webbrowser.open",
         "sock.connect", "s.connect", "_sock.connect", "paramiko.Transport", "ldap3.Connection",
         "boto3.session.Session")

#: Through the gate: asked for before axross does it by itself.
GATED = "gate"
#: The user starts it (or set it up: then its unattended run is noted).
USER = "user"
#: Stays on this computer, or listens, or only builds what one of the above uses.
LOCAL = "local"

PLACES = {
    "core/adb_server.py": (1, LOCAL), "core/adb_wire.py": (1, USER), "core/agent.py": (1, USER),
    "core/agent_net.py": (4, USER), "core/analysis_sandbox.py": (5, USER), "core/chat.py": (2, USER),
    "core/chat_matrix.py": (1, USER), "core/chat_servers.py": (1, USER), "core/chat_xmpp.py": (1, USER),
    "core/cred_attack.py": (4, USER), "core/desktop_open.py": (1, USER), "core/fetch_app/net.py": (4, USER),
    "core/ftp_client.py": (7, USER), "core/gdrive_client.py": (1, USER), "core/gopher_client.py": (1, USER),
    "core/imap_client.py": (4, USER), "core/mail_send.py": (1, USER), "core/markdown_cli.py": (1, USER),
    "core/markdown_update.py": (2, GATED), "core/mcp_catalog.py": (1, USER), "core/mcp_client.py": (1, USER),
    "core/mcp_egress.py": (3, USER), "core/mcp_http.py": (1, USER), "core/mcp_install.py": (1, USER),
    "core/messages_companion.py": (1, USER), "core/messages_companion_update.py": (4, GATED),
    "core/net_helpers.py": (8, USER), "core/nfs3_rpc.py": (2, USER), "core/nntp_lib.py": (1, USER),
    "core/onedrive_client.py": (1, USER), "core/pac.py": (2, LOCAL), "core/packs.py": (2, GATED),
    "core/pjl_client.py": (1, USER), "core/pop3_client.py": (4, USER), "core/proxy.py": (7, USER),
    "core/proxy_http.py": (3, USER), "core/proxy_settings.py": (1, USER), "core/remote_sweep.py": (1, USER),
    "core/reverse_serve.py": (1, LOCAL), "core/s3_client.py": (1, USER), "core/scp_client.py": (1, USER),
    "core/scripting.py": (1, USER), "core/self_update.py": (4, GATED), "core/slp_lib.py": (2, USER),
    "core/smb_client.py": (1, USER), "core/ssh_client.py": (1, USER), "core/system_info.py": (1, LOCAL),
    "core/telnet_client.py": (3, USER), "core/tour_videos.py": (2, USER), "core/vm/access.py": (2, USER),
    "core/watermark/online.py": (2, USER), "core/webdav_client.py": (1, USER),
    "ui/features_dialog.py": (1, GATED), "ui/markdown_update_ui.py": (2, GATED),
    "ui/messages_window.py": (1, GATED), "ui/update_ui.py": (2, GATED),
}


def _dotted(node) -> str:
    parts = []
    while isinstance(node, ast.Attribute):
        parts.append(node.attr)
        node = node.value
    if isinstance(node, ast.Name):
        parts.append(node.id)
    return ".".join(reversed(parts))


def _calls(source: str) -> int:
    count = 0
    for node in ast.walk(ast.parse(source)):
        if isinstance(node, ast.Call):
            name = _dotted(node.func)
            if name.split(".")[-1] in _NAMES or any(name == f or name.endswith("." + f) for f in _FULL):
                count += 1
    return count


def test_every_place_that_can_connect_is_listed():
    found = collections.Counter()
    files = [p for d in ("core", "ui", "models", "resources") for p in (ROOT / d).rglob("*.py")]
    for path in [*files, ROOT / "main.py"]:
        count = _calls(path.read_text(encoding="utf-8"))
        if count:
            found[path.relative_to(ROOT).as_posix()] = count
    listed = {name: count for name, (count, _who) in PLACES.items()}
    assert dict(found) == listed, "a place that can connect is new or gone: see this file's top"


def test_the_gated_places_use_the_gate():
    for name, (_count, who) in PLACES.items():
        if who != GATED or name in ("core/self_update.py", "core/packs.py", "core/markdown_update.py"):
            continue
        text = (ROOT / name).read_text(encoding="utf-8")
        assert "background_app" in text or "background_gate" in text, name


# Not counted: programs axross runs that connect themselves (git, pip, rsync, ssh, adb) and clients
# built by a library call with another name - a new one of those is for the review to see.
def test_a_new_urlopen_would_be_counted():
    assert _calls("import urllib.request\nurllib.request.urlopen('https://x')\nsock.create_connection(a)") == 2
