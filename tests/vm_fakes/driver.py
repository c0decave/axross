#!/usr/bin/env python3
"""Stand-ins for VBoxManage, vmrun, virsh and powershell.exe that replay recorded outputs.

Run as ``driver.py TOOL ARGS...``. The scenario is in $AXROSS_FAKE_DIR/scenario.json
(``{"vbox": "vbox70", ...}``: which recorded behaviour each tool has), the state a tool changes
(port forwards, shared folders, snapshots, started services) in state.json, and every call
(argv, the environment, stdin, the secret file's mode and content) is appended to calls.jsonl so
a test can assert that no secret was in argv or in the environment.

The "guest" is this computer: commands the guest channel sends run here with sh, so the tests
exercise the real command scripts and parsers. Guest paths are paths under the test's tmp dir.
"""
import base64
import json
import os
import re
import stat
import subprocess
import sys
import time

DIR = os.environ["AXROSS_FAKE_DIR"]
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import outputs  # noqa: E402


def load(name, default):
    try:
        with open(os.path.join(DIR, name), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def save_state(state):
    path = os.path.join(DIR, "state.json")
    # Replaced in one step: a test polls the file while a fake tool writes it.
    with open(f"{path}.{os.getpid()}", "w", encoding="utf-8") as fh:
        json.dump(state, fh)
    os.replace(f"{path}.{os.getpid()}", path)


SCEN = load("scenario.json", {})
STATE = load("state.json", {"natpf": [], "shares": [], "snapshots": [], "hostfwd": [], "procs": {}, "services": []})


def journal_now():
    path = os.environ.get("AXROSS_FAKE_JOURNAL")
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError, TypeError):
        return None


def log_call(tool, argv, stdin, extra=None):
    rec = {"tool": tool, "argv": argv, "env": dict(os.environ), "stdin": base64.b64encode(stdin).decode(),
           "journal": journal_now()}
    rec.update(extra or {})
    with open(os.path.join(DIR, "calls.jsonl"), "a", encoding="utf-8") as fh:
        fh.write(json.dumps(rec) + "\n")


def out(text="", rc=0, err=""):
    sys.stdout.write(text)
    sys.stdout.flush()
    sys.stderr.write(err)
    sys.stderr.flush()
    save_state(STATE)
    sys.exit(rc)


def guest_run(args, stdin=b""):
    """Run a guest command here; returns (rc, stdout, stderr) as bytes."""
    env = {"PATH": os.path.join(DIR, "guestbin") + ":/usr/bin:/bin", "AXROSS_FAKE_DIR": DIR, "HOME": SCEN.get("guest_home", "/tmp"),
           "LC_ALL": "C", "USER": SCEN.get("guest_user", "tester")}
    res = subprocess.run(args, input=stdin, capture_output=True, env=env, timeout=60)
    return res.returncode, res.stdout, res.stderr


def check_password(user, password):
    want = SCEN.get("guest_password", "s3cret")
    wuser = SCEN.get("guest_user", "tester")
    return user == wuser and password == want


def hang_if(mode):
    if mode == "hang":
        time.sleep(120)
        sys.exit(1)


# ---------------------------------------------------------------------------- VBoxManage
def vbox(argv, stdin):
    mode = SCEN.get("vbox", "vbox70")
    hang_if(mode)
    if mode == "error":
        out("", 1, "VBoxManage: error: Failed to create the VirtualBox object!\n"
            "VBoxManage: error: Code NS_ERROR_SOCKET_FAIL (0xC1F30100) - IPC daemon not running\n")
    if not argv:
        out("", 1, "Usage: VBoxManage\n")
    cmd = argv[0]
    if cmd != "guestcontrol":
        log_call("VBoxManage", argv, stdin)
    vms = outputs.VBOX[mode]
    if cmd == "list" and argv[1:] == ["runningvms"]:
        out(vms["list"])
    if cmd == "showvminfo":
        uuid = argv[1]
        info = vms["info"].get(uuid)
        if info is None:
            out("", 1, "VBoxManage: error: Could not find a registered machine named '%s'\n" % uuid)
        out(info)
    if cmd == "guestproperty" and argv[1] == "enumerate":
        out(vms["props"].get(argv[2], ""))
    if cmd == "controlvm":
        what = argv[2]
        if what.startswith("natpf"):
            if SCEN.get("fail_natpf"):
                out("", 1, "VBoxManage: error: Code E_FAIL (0x80004005) - Operation failed\n")
            spec = argv[3:]
            if SCEN.get("vbox_powered_off"):
                out("", 1, "VBoxManage: error: Machine is not currently running\n")
            if spec[0] == "delete":
                STATE["natpf"] = [r for r in STATE["natpf"] if r["name"] != spec[1]]
                out()
            rule = spec[0].split(",")
            STATE["natpf"].append({"name": rule[0], "proto": rule[1], "hostip": rule[2], "hostport": int(rule[3]),
                                   "guestport": int(rule[5]), "nic": what})
            out()
    if cmd == "modifyvm" and argv[2].startswith("--natpf") and argv[3] == "delete":
        STATE["natpf"] = [r for r in STATE["natpf"] if r["name"] != argv[4]]
        out()
    if cmd == "sharedfolder":
        if argv[1] == "add":
            name = argv[argv.index("--name") + 1]
            path = argv[argv.index("--hostpath") + 1]
            STATE["shares"].append({"name": name, "path": path, "transient": "--transient" in argv})
            out()
        if argv[1] == "remove":
            name = argv[argv.index("--name") + 1]
            STATE["shares"] = [s for s in STATE["shares"] if s["name"] != name]
            out()
    if cmd == "snapshot":
        STATE["snapshots"].append(argv[3] if len(argv) > 3 else "?")
        out("Snapshot taken. UUID: 11111111-2222-3333-4444-555555555555\n")
    if cmd == "guestcontrol":
        return vbox_guestcontrol(argv, stdin)
    out("", 1, "VBoxManage: error: unknown command\n")


def opt(argv, name):
    return argv[argv.index(name) + 1] if name in argv else None


def vbox_guestcontrol(argv, stdin):
    sub = argv[2]
    user = opt(argv, "--username")
    pwfile = opt(argv, "--passwordfile")
    password = None
    extra = {}
    if pwfile:
        try:
            with open(pwfile, "rb") as fh:
                password = fh.read().decode()
            extra = {"secret_file_mode": stat.S_IMODE(os.stat(pwfile).st_mode), "secret_file": password}
        except OSError:
            out("", 1, "VBoxManage: error: Could not open password file\n")
    elif "--password" in argv:
        password = opt(argv, "--password")
    log_call("VBoxManage", argv, stdin, extra)
    if SCEN.get("vbox_no_additions"):
        out("", 1, "VBoxManage: error: The guest execution service is not ready (yet)\n")
    if not check_password(user, (password or "").rstrip("\n")):
        out("", 1, "VBoxManage: error: The specified user was not able to logon on guest, or the specified user "
            "does not exist\n")
    if sub == "run":
        rest = argv[argv.index("--") + 1:]
        rc, o, e = guest_run(rest, stdin)
        sys.stdout.buffer.write(o)
        sys.stderr.buffer.write(e)
        sys.stdout.flush()
        save_state(STATE)
        sys.exit(rc)
    if sub in ("copyfrom", "copyto"):
        target = opt(argv, "--target-directory")
        srcs = [a for a in argv[3:] if not a.startswith("-") and a not in (user, pwfile, target)]
        src = srcs[-1]
        rc, o, e = guest_run(["cp", "--", src, target + "/"])
        if SCEN.get("vbox_short_copy") == sub and rc == 0:
            os.truncate(os.path.join(target, os.path.basename(src)), 1)
        out("", rc, e.decode())
    out("", 1, "VBoxManage: error: unsupported guestcontrol subcommand\n")


# ---------------------------------------------------------------------------- vmrun
def vmrun(argv, stdin):
    mode = SCEN.get("vmrun", "ws17")
    hang_if(mode)
    log_call("vmrun", argv, stdin)
    if mode == "error":
        out("", 255, "Error: Cannot open VM: The virtual machine cannot be found\n")
    args = list(argv)
    kind = "ws"
    gu = gp = None
    while args and args[0].startswith("-"):
        if args[0] == "-T":
            kind = args[1]
            args = args[2:]
        elif args[0] == "-gu":
            gu = args[1]
            args = args[2:]
        elif args[0] == "-gp":
            gp = args[1]
            args = args[2:]
        elif args[0] in ("-vp", "-vp"):
            args = args[2:]
        else:
            args = args[1:]
    if not args:
        out("", 1, "Usage: vmrun\n")
    cmd = args[0]
    data = json.loads(json.dumps(outputs.VMRUN[mode]).replace("@ROOT@", SCEN.get("root", "")))
    if kind not in data["types"]:
        out("Error: Unable to connect to host.\nError: The specified product type is not available\n", 255)
    if cmd == "list":
        out(data["list"])
    vmx = args[1] if len(args) > 1 else ""
    if cmd == "getGuestIPAddress":
        ip = data["ips"].get(vmx)
        if ip is None:
            out("Error: Unable to get the IP address\n", 255)
        out(ip + "\n")
    if cmd == "checkToolsState":
        out(data["tools"].get(vmx, "unknown") + "\n")
    needs_auth = cmd in ("runProgramInGuest", "CopyFileFromGuestToHost", "CopyFileFromHostToGuest",
                         "listDirectoryInGuest", "createDirectoryInGuest", "deleteFileInGuest")
    if needs_auth and not check_password(gu, gp or ""):
        out("Error: Invalid user name or password for the guest OS\n", 255)
    if cmd == "runProgramInGuest":
        rest = [a for a in args[2:] if a not in ("-noWait", "-activeWindow", "-interactive")]
        rc, o, e = guest_run(rest, stdin)
        out("", 0 if rc == 0 else 255, e.decode())   # vmrun gives no program output
    if cmd == "CopyFileFromGuestToHost" and SCEN.get("vmrun_fail_copy_back") and args[2].endswith(".out"):
        out("Error: Insufficient permissions in the host operating system\n", 255)
    if cmd in ("CopyFileFromGuestToHost", "CopyFileFromHostToGuest"):
        rc, o, e = guest_run(["cp", "--", args[2], args[3]])
        out("", 0 if rc == 0 else 255, e.decode())
    if cmd == "deleteFileInGuest":
        rc, o, e = guest_run(["rm", "-f", "--", args[2]])
        out("", 0 if rc == 0 else 255, e.decode())
    if cmd == "addSharedFolder":
        STATE["shares"].append({"name": args[2], "path": args[3], "transient": True})
        out()
    if cmd == "removeSharedFolder" and SCEN.get("vmrun_fail_unshare"):
        out("Error: The operation failed\n", 255)
    if cmd == "removeSharedFolder":
        STATE["shares"] = [s for s in STATE["shares"] if s["name"] != args[2]]
        out()
    if cmd == "enableSharedFolders":
        out()
    if cmd == "snapshot":
        STATE["snapshots"].append(args[2])
        out()
    out("", 1, "Error: unknown command\n")


# ---------------------------------------------------------------------------- virsh
def virsh(argv, stdin):
    mode = SCEN.get("virsh", "libvirt10")
    hang_if(mode)
    args = list(argv)
    uri = "qemu:///session"
    if args[:1] == ["-c"]:
        uri = args[1]
        args = args[2:]
    log_call("virsh", argv, stdin)
    if mode == "error":
        out("", 1, "error: failed to connect to the hypervisor\nerror: Failed to connect socket to "
            "'/var/run/libvirt/libvirt-sock': Permission denied\n")
    data = outputs.VIRSH[mode]
    cmd = args[0]
    if uri not in data["domains"]:
        out("", 1, "error: failed to connect to the hypervisor\n")
    doms = data["domains"][uri]
    if cmd == "list":
        out("\n".join(d["uuid"] for d in doms) + "\n\n")
    uuid = args[1] if len(args) > 1 else ""
    dom = next((d for d in doms if d["uuid"] == uuid), None)
    if cmd in ("dominfo", "dumpxml", "domifaddr", "qemu-agent-command", "qemu-monitor-command",
               "snapshot-create-as") and dom is None:
        out("", 1, "error: failed to get domain '%s'\n" % uuid)
    if cmd == "dominfo":
        out(outputs.DOMINFO % {"name": dom["name"], "uuid": dom["uuid"]})
    if cmd == "dumpxml":
        out(dom["xml"])
    if cmd == "domifaddr":
        src = opt(args, "--source")
        out(dom["ifaddr"].get(src, ""), 0 if dom["ifaddr"].get(src) is not None else 1,
            "" if dom["ifaddr"].get(src) is not None else "error: Failed to query for interfaces addresses\n")
    if cmd == "snapshot-create-as":
        STATE["snapshots"].append(args[args.index("--name") + 1] if "--name" in args else args[2])
        out("Domain snapshot taken\n")
    if cmd == "qemu-monitor-command":
        hmp = args[-1]
        m = re.match(r"hostfwd_(add|remove) (?:\S+ )?tcp:(\S*):(\d+)-(\S*):(\d+)$", hmp) or \
            re.match(r"hostfwd_(remove) (?:\S+ )?tcp:(\S*):(\d+)$", hmp)
        if SCEN.get("fail_hostfwd") or not m:
            out("", 1, "error: unsupported\n")
        if m.group(1) == "add":
            STATE["hostfwd"].append({"hostport": int(m.group(3)), "guestport": int(m.group(5))})
        else:
            STATE["hostfwd"] = [r for r in STATE["hostfwd"] if r["hostport"] != int(m.group(3))]
        out("\r\n")
    if cmd == "qemu-agent-command":
        return virsh_agent(dom, json.loads(args[-1]))
    out("", 1, "error: unknown command\n")


def virsh_agent(dom, req):
    if not dom.get("agent"):
        out("", 1, "error: Guest agent is not responding: QEMU guest agent is not connected\n")
    ex = req["execute"]
    a = req.get("arguments", {})
    ret = {}
    if ex == "guest-ping":
        ret = {}
    elif ex == "guest-get-osinfo":
        ret = dom["osinfo"]
    elif ex == "guest-exec":
        rc, o, e = guest_run([a["path"], *a.get("arg", [])], base64.b64decode(a["input-data"]) if "input-data" in a else b"")
        pid = len(STATE["procs"]) + 100
        STATE["procs"][str(pid)] = {"rc": rc, "out": base64.b64encode(o).decode(), "err": base64.b64encode(e).decode()}
        ret = {"pid": pid}
    elif ex == "guest-exec-status":
        p = STATE["procs"][str(a["pid"])]
        ret = {"exited": True, "exitcode": p["rc"], "out-data": p["out"], "err-data": p["err"]}
        if SCEN.get("agent_truncated"):
            ret["out-truncated"] = True
    elif ex == "guest-file-open":
        h = len(STATE.setdefault("files", {})) + 1
        STATE["files"][str(h)] = {"path": a["path"], "mode": a.get("mode", "r"), "pos": 0}
        if "w" in a.get("mode", "r") or "a" in a.get("mode", "r"):
            if "a" not in a.get("mode", ""):
                open(a["path"], "wb").close()
        elif not os.path.exists(a["path"]):
            out("", 1, "error: Guest agent command failed, error was 'Failed to open file: No such file'\n")
        ret = h
    elif ex == "guest-file-write":
        f = STATE["files"][str(a["handle"])]
        data = base64.b64decode(a["buf-b64"])
        if SCEN.get("agent_short_write"):
            data = data[:1]
        with open(f["path"], "ab") as fh:
            fh.write(data)
        ret = {"count": len(data), "eof": False}
    elif ex == "guest-file-read":
        f = STATE["files"][str(a["handle"])]
        with open(f["path"], "rb") as fh:
            fh.seek(f["pos"])
            data = fh.read(a.get("count", 4096))
        f["pos"] += len(data)
        ret = {"count": len(data), "buf-b64": base64.b64encode(data).decode(), "eof": len(data) == 0}
    elif ex == "guest-file-close":
        if SCEN.get("agent_close_fails") and "w" in STATE["files"][str(a["handle"])]["mode"]:
            out("", 1, "error: Guest agent command failed, error was 'No space left on device'\n")
        ret = {}
    else:
        out("", 1, "error: Guest agent command failed, error was 'The command %s has not been found'\n" % ex)
    out(json.dumps({"return": ret}) + "\n")


# ---------------------------------------------------------------------------- powershell.exe
def powershell(argv, stdin):
    mode = SCEN.get("powershell", "hyperv")
    hang_if(mode)
    script = ""
    if "-EncodedCommand" in argv:
        script = base64.b64decode(argv[argv.index("-EncodedCommand") + 1]).decode("utf-16-le")
    secret = stdin.decode(errors="replace").strip()
    log_call("powershell", argv, stdin, {"script": script, "stdin_text": secret})
    if mode == "error":
        out("", 1, "Get-VM : You do not have the required permission to complete this task.\n")
    if mode == "nohyperv":
        out("", 1, "Get-VM : The term 'Get-VM' is not recognized as the name of a cmdlet, function, script file.\n")
    if "Get-VM " in script or "Get-VM|" in script.replace(" ", ""):
        out(outputs.HYPERV[mode])
    m = re.search(r"# axross-op:(\w+)", script)
    if m:
        canned = SCEN.get("hv_ops", {}).get(m.group(1))
        if canned is None:
            out("", 1, "unknown op\n")
        out(canned.get("out", ""), canned.get("rc", 0), canned.get("err", ""))
    out("", 1, "unsupported script\n")


def main():
    tool, argv = sys.argv[1], sys.argv[2:]
    stdin = b"" if sys.stdin is None or sys.stdin.isatty() else sys.stdin.buffer.read()
    if tool in ("VBoxManage", "virsh"):
        pass
    {"VBoxManage": vbox, "vmrun": vmrun, "virsh": virsh, "powershell": powershell}[tool](argv, stdin)


if __name__ == "__main__":
    main()
