"""``axross --analyse-app``, ``--fetch-app``, ``--fetch-list``, ``--fetch-search``.

Command-line modes without a window (main.py runs :func:`run` first). They
print to stdout, say what failed on stderr and return an exit code (0 ok, 1
failed, 2 usage).
"""

from __future__ import annotations

import argparse
import sys
import threading

from core.fetch_app import cli_stores, service, settings
from core.i18n import tr
from core.fetch_app.analyse.limits import clean
from core.fetch_app.model import Cancelled, FetchError


def add_arguments(parser: argparse.ArgumentParser) -> None:
    group = parser.add_argument_group("Fetch app")
    group.add_argument("--analyse-app", metavar="FILE", default=None,
                       help=tr("Analyse a local APK or IPA (read in a child process with limits) and "
                       "print the report; no window"))
    group.add_argument("--fetch-search", metavar="TEXT", default=None,
                       help=tr("Search the F-Droid repository for an app name or package"))
    group.add_argument("--fetch-list", metavar="SOURCE", default=None,
                       help=tr("List the versions: fdroid:PACKAGE, github:OWNER/REPO or gitlab:GROUP/PROJECT"))
    group.add_argument("--fetch-app", metavar="SOURCE[@VERSION]", default=None,
                       help=tr("Fetch an app and verify it: fdroid:PACKAGE[@VERSIONCODE or "
                       "@VERSIONNAME; an unknown version is an error, never the latest], "
                       "github:OWNER/REPO[@TAG], gitlab:GROUP/PROJECT[@TAG] (or a github.com / "
                       "gitlab.com address). Writes <output>/<source>/PKG-VERSION/"))
    group.add_argument("--fetch-output", metavar="DIR", default=None,
                       help=tr("Destination folder of --fetch-app (default: the one in Settings, "
                       "~/Downloads/axross-fetch)"))
    group.add_argument("--fetch-abi", metavar="ABI", default="",
                       help=tr("Prefer this ABI (arm64-v8a, armeabi-v7a, x86_64, x86)"))
    group.add_argument("--fetch-repo", metavar="URL", default="",
                       help=tr("Use this F-Droid repository (https) instead of the official one; "
                       "needs --fetch-fingerprint"))
    group.add_argument("--fetch-fingerprint", metavar="SHA256", default="",
                       help=tr("The SHA-256 fingerprint of the signing certificate of --fetch-repo"))
    group.add_argument("--fetch-analyse", action="store_true",
                       help=tr("Analyse the app after --fetch-app and write analysis.json / analysis.md"))
    group.add_argument("--fetch-accept-signer-change", action="store_true",
                       help=tr("Accept that a GitHub / GitLab project is now signed with another "
                       "certificate than the pinned one"))
    group.add_argument("--fetch-trust-signer", metavar="SHA256", default="",
                       help=tr("First fetch from a GitHub / GitLab project: pin the signer with exactly "
                       "this SHA-256 fingerprint (a first fetch without it shows the fingerprint "
                       "and asks on a terminal, else is refused)"))
    group.add_argument("--fetch-forget-pin", metavar="SOURCE", default=None,
                       help=tr("Forget the pinned signer of github:OWNER/REPO, gitlab:GROUP/PROJECT "
                       "(or a repository address) or google-play:PACKAGE; the next fetch is a "
                       "first use again and asks you to accept the signer shown. For a project "
                       "that was renamed or moved"))
    group.add_argument("--app-format", choices=("text", "json", "markdown"), default="text",
                       help=tr("Format of --analyse-app / --fetch-list / --fetch-search output"))
    cli_stores.add_arguments(parser)


def arm_account() -> None:
    """main.py calls this on the GUI and Fetch command line paths only (never for --script or
    the MCP server): the account module answers nothing until then (account.arm)."""
    from core.fetch_app import account

    account.arm()


def requested(args) -> bool:
    return cli_stores.requested(args) or any(
        getattr(args, name, None) for name in ("analyse_app", "fetch_search", "fetch_list", "fetch_app", "fetch_forget_pin"))


def _safe(value, limit: int = 300) -> str:
    """*value* for a terminal line: control characters (escape sequences,
    CR, tab, newline) replaced - a remote string never drives the terminal."""
    return clean(value, limit).replace("\t", " ").replace("\n", " ").replace("\r", " ")


def _progress(out):
    last = [0]

    def show(done: int, total: int) -> None:
        if out.isatty() and done - last[0] >= 1 << 20:
            last[0] = done
            shown = (tr("{done} of {total} MiB").format(done=done >> 20, total=total >> 20) if total
                     else tr("{done} MiB").format(done=done >> 20))
            print("\r" + shown, end="", file=out)

    return show


def run(args, *, opener=None, out=None, err=None) -> int:
    out = out or sys.stdout
    err = err or sys.stderr
    cancel = threading.Event()
    try:
        return _run(args, opener, out, err, cancel)
    except Cancelled:
        print(tr("axross: cancelled"), file=err)
        return 1
    except FetchError as exc:
        print(f"axross: {_safe(exc, 1000)}", file=err)
        return 1
    except EOFError:                    # (Ctrl-D at a prompt: a clean abort, nothing accepted)
        cancel.set()
        print("\n" + tr("axross: aborted (end of input); nothing was accepted"), file=err)
        return 1
    except KeyboardInterrupt:
        cancel.set()
        print(tr("axross: interrupted"), file=err)
        return 1


def _repo(args, cfg):
    if args.fetch_repo:
        if not args.fetch_fingerprint:
            raise FetchError("--fetch-repo needs --fetch-fingerprint (the SHA-256 of the "
                             "repository's signing certificate)")
        return settings.Repo("custom", settings.check_repo_url(args.fetch_repo),
                             settings.normalize_fingerprint(args.fetch_fingerprint))
    return settings.OFFICIAL


def _run(args, opener, out, err, cancel) -> int:
    from core.fetch_app.analyse import report as R

    done = cli_stores.run(args, out=out, err=err, cancel=cancel, opener=opener)
    if done is not None:
        return done
    cfg = settings.load()
    if getattr(args, "fetch_forget_pin", None):
        key, existed = service.forget_pin(args.fetch_forget_pin, cfg)
        if existed:
            print(tr("forgot the pin of {key}; the next fetch asks to accept the signer again")
                  .format(key=_safe(key)), file=err)
        else:
            print(tr("there was no pin for {key}").format(key=_safe(key)), file=err)
        return 0
    if args.analyse_app:
        data = service.analyse(args.analyse_app, cancel=cancel)
        print(R.to_json(data) if args.app_format == "json" else R.to_markdown(data), file=out)
        return 0
    if args.fetch_search:
        results = service.search_fdroid(args.fetch_search, _repo(args, cfg), opener=opener, cancel=cancel)
        if args.app_format == "json":
            import json
            print(json.dumps([r.as_dict() for r in results], indent=2), file=out)
        else:
            for r in results:
                print(f"{_safe(r.package)}\t{_safe(r.name)}\t{_safe(r.summary)}", file=out)
        return 0
    spec = args.fetch_list or args.fetch_app
    source, ident, version = service.parse_source(spec)
    output = args.fetch_output or cfg.output_dir
    if source == "fdroid":
        repo = _repo(args, cfg)
        if args.fetch_list:
            app, _ts = service.fdroid_versions(ident, repo, opener=opener, cancel=cancel)
            _print_versions(app, args, out)
            return 0
        folder = _fetch_fdroid(ident, version, output, repo, args, opener, cancel, err)
    else:
        text = f"{source}:{ident}"
        if args.fetch_list:
            app = service.release_versions(text, opener=opener, cancel=cancel)
            _print_versions(app, args, out)
            return 0
        folder = _fetch_release(text, version, output, cfg, args, opener, cancel, err)
    print(_safe(folder, 1000), file=out)
    print(_safe(service.describe_fetch(folder), 1500), file=err)
    if args.fetch_analyse:
        data = service.analyse(folder / "base.apk", cancel=cancel)
        service.write_report(data, folder)
        print(tr("analysis written to {path}").format(path=folder / "analysis.json"), file=err)
    return 0


def _fetch_fdroid(package, version, output, repo, args, opener, cancel, err):
    """``fdroid:PKG[@VERSION]``: VERSION is a versionCode (digits) or a versionName;
    a version the repository does not have is an error, not the latest."""
    code, name = 0, ""
    if version:
        if version.isdigit():
            code = int(version)
        else:
            name = version
    try:
        return service.fetch_fdroid(package, output, repo=repo, abi=args.fetch_abi,
                                    version_code=code, opener=opener, cancel=cancel,
                                    progress=_progress(err), version_name=name)
    except FetchError as exc:
        if code and "no version with the code" in str(exc):
            # (digits may be a versionName too: "12" - tried before giving up)
            return service.fetch_fdroid(package, output, repo=repo, abi=args.fetch_abi,
                                        version_name=version, opener=opener, cancel=cancel,
                                        progress=_progress(err))
        raise


def _fetch_release(text, tag, output, cfg, args, opener, cancel, err):
    """A GitHub / GitLab fetch; the first use of a signer is explicit: the
    fingerprint is shown and the user accepts it (``--fetch-trust-signer`` or
    a yes on a terminal)."""
    from core.fetch_app.releases import SignerUnknown

    accept = (getattr(args, "fetch_trust_signer", "") or "").strip().lower().replace(":", "")
    while True:
        try:
            return service.fetch_release(text, None, output, cfg, abi=args.fetch_abi, tag=tag,
                                         opener=opener, cancel=cancel, progress=_progress(err),
                                         accept_signer_change=args.fetch_accept_signer_change,
                                         accept_signer=accept)
        except SignerUnknown as exc:
            if accept or not (sys.stdin and sys.stdin.isatty()):
                raise FetchError(
                    f"{exc} Repeat with --fetch-trust-signer {exc.fingerprint} to pin it.") from None
            print(f"axross: {_safe(exc, 1000)}", file=err)
            print(tr("axross: verified so far: APK signature {schemes}.").format(schemes=_safe(exc.schemes)),
                  file=err)
            try:
                answer = input(tr("Pin this signer for this project? [y/N] "))
            except EOFError:                    # (Ctrl-D: a clean "no")
                print(file=err)
                answer = ""
            if answer.strip().lower() not in ("y", "yes"):
                raise FetchError("the signer was not accepted; nothing was fetched") from None
            accept = exc.fingerprint


def _print_versions(app, args, out) -> None:
    if args.app_format == "json":
        import json
        print(json.dumps(app.as_dict(), indent=2), file=out)
        return
    for v in app.versions:
        abis = ",".join(v.abis) or "any"
        print(f"{_safe(v.version_name)}\t{v.version_code or '-'}\t{_safe(abis)}\t"
              f"{_safe(v.sha256[:12]) or '-'}\t{_safe(v.variant)}", file=out)
