#!/usr/bin/env python3
"""A stand-in for ipatool 2.8 (tests only; no store is ever contacted).

It insists on a terminal on stdin (the real tool reads its prompts there),
prints the real tool's prompts to stderr and reads the answers like it does,
keeps an "account" in $XDG_STATE_HOME/ipatool (as the real one keeps the
password in its keychain file) and logs JSON lines to stdout. Behaviour from
``<this file>.json``; what it saw: ``<this file>.log`` (argv, env), and
``<this file>.stdin`` (the answers it read).
Modes: ok, 2fa, bad_password, bad_code, licence, notfound, hang, expired.
"""
import json
import os
import shutil
import sys
import termios
import time
import tty

HERE = os.path.realpath(__file__)
scenario = json.load(open(HERE + ".json"))
argv = sys.argv[1:]
with open(HERE + ".log", "a") as log:
    log.write(json.dumps({"argv": argv, "env": dict(os.environ), "tty": os.isatty(0)}) + "\n")
if not os.isatty(0):
    print(json.dumps({"level": "error", "error": "stdin is not a terminal", "success": False}))
    sys.exit(1)
if argv[:2] == ["--format", "json"]:
    argv = argv[2:]
state = os.path.join(os.environ["XDG_STATE_HOME"], "ipatool")
os.makedirs(state, exist_ok=True)
keychain = os.path.join(state, "keychain.json")
mode = scenario.get("mode", "ok")


def read_prompt(prompt, masked=False):
    # like ipatool's readPrompt: the terminal goes raw first (without flushing what is queued),
    # then the prompt is written - an answer typed as soon as the prompt shows is never lost
    old = termios.tcgetattr(0)
    if masked:
        tty.setraw(0, termios.TCSANOW)
    sys.stderr.write(prompt)
    sys.stderr.flush()
    data = b""
    try:
        while True:
            ch = os.read(0, 1)
            if not ch or ch in (b"\n", b"\r"):
                break
            data += ch
    finally:
        if masked:
            termios.tcsetattr(0, termios.TCSADRAIN, old)
            sys.stderr.write("\r\n")
    text = data.decode()
    with open(HERE + ".stdin", "a") as f:
        f.write(text + "\n")
    return text


def out(**kw):
    kw.setdefault("level", "info")
    print(json.dumps(kw), flush=True)


def fail(msg):
    out(level="error", error=msg, success=False)
    sys.exit(1)


def unlock():
    if os.path.exists(keychain):
        saved = json.load(open(keychain))
        got = read_prompt("enter passphrase to unlock %s (this is separate from your Apple ID password): "
                          % keychain, True)
        if got != saved["passphrase"]:
            fail("keychain passphrase is wrong")
        return saved
    return None


cmd = argv[0:2] if argv[0] == "auth" else argv[0:1]
if mode == "hang":
    pid = os.fork()
    if pid == 0:
        with open(HERE + ".child", "w") as f:
            f.write(str(os.getpid()))
        time.sleep(600)
        sys.exit(0)
    time.sleep(600)
    sys.exit(0)

if cmd == ["auth", "login"]:
    email = read_prompt("enter Apple ID (email address or phone number): ")
    password = read_prompt("enter password: ", True)
    if mode == "bad_password":
        fail("invalid credentials")
    if mode in ("2fa", "bad_code"):
        code = read_prompt("enter 2FA code: ")
        tries = 0
        while code != "123456" or mode == "bad_code":
            tries += 1
            if tries >= 3:
                fail("invalid credentials")
            code = read_prompt("invalid 2FA code, please try again: ")
    # like the real tool: the passphrase is asked when the keychain file is written
    passphrase = read_prompt("enter passphrase to unlock %s (this is separate from your Apple ID password): "
                             % keychain, True)
    json.dump({"email": email, "password": password, "passphrase": passphrase}, open(keychain, "w"))
    os.chmod(keychain, 0o600)
    out(name="Planted Name", email=email, success=True)
    sys.exit(0)

saved = unlock()
if saved is None:
    fail("not logged in")
if mode == "expired":
    fail("password token is expired")
if cmd == ["auth", "revoke"]:
    os.unlink(keychain)
    out(success=True)
elif cmd == ["search"]:
    out(count=len(scenario["apps"]), apps=scenario["apps"])
elif cmd == ["purchase"]:
    open(os.path.join(state, "licence"), "w").write("1")
    out(success=True)
elif cmd == ["download"]:
    if mode == "notfound":
        fail("app not found")
    if mode == "licence" and not os.path.exists(os.path.join(state, "licence")):
        fail("license is required")
    dest = argv[argv.index("-o") + 1]
    for name, path in scenario.get("ipas", {}).items():
        shutil.copy(path, os.path.join(dest, name))
    out(output=dest, purchased=False, success=True)
else:
    fail("unknown command")
