#!/usr/bin/env python3
"""A stand-in for apkeep (tests only; no store is ever contacted).

Its behaviour comes from ``<this file>.json`` (written by the test), what it
saw goes to ``<this file>.log`` (argv and the environment's names and values;
never stdin) and ``<this file>.stdin`` (the lines read from stdin).
Modes: ok, invalid, login_fail, tos, hang, junk, evil_name, evil_link, extra_file,
leak (puts the token in an error message), oauth_bad, token_then_hang.
"""
import json
import os
import shutil
import sys
import time

HERE = os.path.realpath(__file__)
scenario = json.load(open(HERE + ".json"))
argv = sys.argv[1:]
with open(HERE + ".log", "a") as log:
    log.write(json.dumps({"argv": argv, "env": dict(os.environ), "cwd": os.getcwd()}) + "\n")


def opt(name):
    return argv[argv.index(name) + 1] if name in argv else None


mode = scenario.get("mode", "ok")
if mode == "hang":
    pid = os.fork()
    if pid == 0:
        with open(HERE + ".child", "w") as f:
            f.write(str(os.getpid()))
        time.sleep(600)
        sys.exit(0)
    time.sleep(600)
    sys.exit(0)

if "--oauth-token" in argv:
    if mode == "token_then_hang":          # prints the token, then does not end (a real tool may linger)
        print("AAS token:", flush=True)
        print(scenario["aas_token"], flush=True)
        if os.fork() == 0:
            with open(HERE + ".child", "w") as f:
                f.write(str(os.getpid()))
            time.sleep(600)
            sys.exit(0)
        time.sleep(600)
        sys.exit(0)
    if mode == "oauth_bad":
        print("Could not request an AAS token")
        sys.exit(1)
    print("AAS token:")
    print(scenario["aas_token"])
    sys.exit(0)

lines = []
if "-e" not in argv and "--email" not in argv:
    lines.append(sys.stdin.readline().rstrip("\n"))
if "-t" not in argv and "--aas-token" not in argv:
    lines.append(sys.stdin.readline().rstrip("\n"))
with open(HERE + ".stdin", "w") as f:
    f.write("\n".join(lines))

package = opt("-a")
outdir = argv[-1]
options = dict(p.split("=", 1) for p in (opt("-o") or "").split(",") if "=" in p)
if mode == "login_fail":
    print("Could not log in to Google Play.  Please check your credentials and try again later. bad token",
          file=sys.stderr)
    sys.exit(1)
if mode == "leak":
    print("Could not log in to Google Play. token was %s for %s" % (lines[1], lines[0]), file=sys.stderr)
    sys.exit(1)
if mode == "tos":
    print("Google Play Terms of Service must be accepted.\nPlease read the ToS here: "
          "https://play.google.com/about/play-terms/index.html\nIf you accept, please pass the "
          "--accept-tos flag.")
    sys.exit(1)
print("Downloading %s from Google Play..." % package)
if mode in ("invalid", "paid"):
    print("Invalid app response for %s. Skipping..." % package)
    sys.exit(0)
if mode == "junk":
    print("lorem ipsum")
    sys.exit(0)
apks = scenario["apks"]            # name -> file path of a prepared APK
split = options.get("split_apk") == "true" and len(apks) > 1
target = os.path.join(outdir, package) if (split or scenario.get("always_dir")) else outdir
os.makedirs(target, exist_ok=True)
for name, path in apks.items():
    if name == "base":
        shutil.copy(path, os.path.join(target, package + ".apk"))
    elif split:
        shutil.copy(path, os.path.join(target, "%s.%s.apk" % (package, name)))
if mode == "evil_name":
    with open(os.path.join(target, "run.sh"), "w") as f:
        f.write("#!/bin/sh\n")
if mode == "evil_link":
    os.symlink("/etc/passwd", os.path.join(target, package + ".config.evil.apk"))
if mode == "extra_file":
    with open(os.path.join(target, "main.5.%s.obb" % package), "w") as f:
        f.write("obb")
if "include_additional_files" in options and mode != "extra_file":
    with open(os.path.join(target, "main.1.%s.obb" % package), "w") as f:
        f.write("obb")
print("%s downloaded successfully!" % package)
