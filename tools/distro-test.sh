#!/bin/sh
# Install axross (and, with --markdown DIR, axross-markdown) from source into a Debian or Fedora system
# with ONLY the distribution's own packages, then run a part of the test suite offscreen and a headless
# smoke test. It is what a distribution's packager does: apt/dnf for every dependency, `pip install
# --no-deps --no-build-isolation` (the distribution's setuptools) for axross itself, nothing from PyPI.
#
# Meant for a fresh container, as root (it installs packages and writes /etc/axross):
#
#   docker run --rm -v "$PWD:/src" debian:trixie /src/tools/distro-test.sh
#   docker run --rm -v "$PWD:/src" -v "$PWD/../axross-markdown:/md" fedora:45 \
#       /src/tools/distro-test.sh --markdown /md
#
# Options:
#   --source DIR     the axross source tree (default: the tree this script is in)
#   --markdown DIR   also install and test axross-markdown from this tree
#   --profile P      core: the packages axross cannot start without, and nothing else (the optional
#                    features must be hidden or say what to install); full: every optional Python module
#                    that the distribution has (default)
#   --tests FILE     the list of test files to run (default: tools/distro-tests.txt of the source)
#   --workers N      pytest-xdist workers (default 4)
#   --test-user U    run the tests as user U, created when missing (default axross-test): as root,
#                    a folder of mode 000 is readable and rsyncd serves as "nobody", which is not how
#                    anyone runs axross; "root" runs them as root
#   --skip-tests     the install checks and the smoke test only
#   --no-install     do not install packages (the container has them already)
#
# Exit status: 0 when every step passed. Each step is announced with "== ..." so that a failure is
# found in a long log; GitHub Actions annotations are written for failures when it runs there.
set -eu

SRC=""
MARKDOWN=""
PROFILE="full"
TESTS=""
WORKERS="4"
SKIP_TESTS=0
DO_INSTALL=1
TEST_USER="axross-test"
while [ $# -gt 0 ]; do
    case "$1" in
        --source) SRC="$2"; shift 2 ;;
        --markdown) MARKDOWN="$2"; shift 2 ;;
        --profile) PROFILE="$2"; shift 2 ;;
        --tests) TESTS="$2"; shift 2 ;;
        --workers) WORKERS="$2"; shift 2 ;;
        --test-user) TEST_USER="$2"; shift 2 ;;
        --skip-tests) SKIP_TESTS=1; shift ;;
        --no-install) DO_INSTALL=0; shift ;;
        -h|--help) sed -n '2,/^set -eu/p' "$0" | sed '$d' | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) echo "unknown option: $1" >&2; exit 2 ;;
    esac
done
case "$PROFILE" in core|full) ;; *) echo "--profile is core or full" >&2; exit 2 ;; esac
case "$TEST_USER" in
    ""|-*|*[!a-z0-9_-]*) echo "--test-user is a user name (a-z, 0-9, _ and -)" >&2; exit 2 ;;
esac
if [ -z "$SRC" ]; then
    SRC="$(cd "$(dirname "$0")/.." && pwd)"
fi
[ -f "$SRC/pyproject.toml" ] || { echo "no pyproject.toml in $SRC" >&2; exit 2; }
[ -z "$MARKDOWN" ] || [ -f "$MARKDOWN/pyproject.toml" ] || { echo "no pyproject.toml in $MARKDOWN" >&2; exit 2; }
[ -n "$TESTS" ] || TESTS="$SRC/tools/distro-tests.txt"
[ "$(id -u)" = 0 ] || { echo "run as root (it installs packages and /etc/axross/no-update-check)" >&2; exit 2; }

step() { printf '\n== %s\n' "$*"; }
fail() {
    echo "FAILED: $*" >&2
    if [ -n "${GITHUB_ACTIONS:-}" ]; then echo "::error title=distro-test::$*"; fi
    exit 1
}

# -- which system -----------------------------------------------------------------------------------
# (DISTRO_TEST_OS_RELEASE: a test of this script on a machine that is neither)
# shellcheck disable=SC1090
. "${DISTRO_TEST_OS_RELEASE:-/etc/os-release}"
case "${ID:-}:${ID_LIKE:-}" in
    debian:*|ubuntu:*|*:*debian*) FAMILY=debian ;;
    fedora:*|*:*fedora*|*:*rhel*) FAMILY=fedora ;;
    *) fail "not a Debian or Fedora system: ${PRETTY_NAME:-unknown}" ;;
esac
step "system: ${PRETTY_NAME:-${ID:-unknown} ${VERSION_ID:-}} ($FAMILY), profile $PROFILE"

# -- the packages -----------------------------------------------------------------------------------
# What axross cannot start without (pyproject.toml [project].dependencies, as the distribution names them),
# the Qt libraries offscreen needs, the build tools, and the test tools.
if [ "$FAMILY" = debian ]; then
    CORE="python3 python3-pip python3-setuptools python3-wheel ca-certificates fonts-dejavu-core \
python3-pyqt6 python3-pyqt6.qtsvg python3-pyqt6.qtmultimedia python3-pyqt6.qtpdf qt6-svg-plugins \
python3-paramiko python3-socks python3-keyring python3-pil python3-pygments python3-cryptography python3-watchdog"
    TOOLS="python3-pytest python3-pytest-xdist python3-pytest-timeout python3-yaml python3-packaging rsync openssh-client \
passwd util-linux"
    # Optional Python modules (pyproject [project.optional-dependencies]) that Debian 13 has; the others
    # (smbprotocol, tftpy, adb-shell, azure-storage-*, pysnmp, manuf, ipwhois, bumble, sift-summarizer,
    # backports.zstd, vodozemac, voice packages) are not in Debian 13: those features must say so. Not
    # installed although Debian has it: python3-py7zr 0.22 - axross's 7z code needs py7zr 1.0 (it names
    # the old one and turns 7z off; tests/test_archive_py7zr_version.py), so the 7z tests skip.
    EXTRA="python3-requests python3-defusedxml python3-boto3 python3-msal python3-googleapi \
python3-google-auth-oauthlib python3-google-auth-httplib2 python3-dropbox python3-fusepy python3-winrm \
python3-impacket python3-exchangelib python3-rarfile python3-psycopg python3-redis \
python3-pymongo python3-dulwich python3-urllib3 python3-dnspython python3-puremagic python3-chardet \
python3-ldap3 python3-ntplib python3-pypdf python3-numpy python3-matrix-nio python3-slixmpp \
python3-jsonschema python3-markdown-it python3-mdit-py-plugins python3-linkify-it"
    MD_PKGS="python3-markdown-it python3-mdit-py-plugins python3-linkify-it"
    export DEBIAN_FRONTEND=noninteractive
    pm_update() { apt-get update -qq; }
    pm_install() { apt-get install -y -qq --no-install-recommends "$@"; }
else
    CORE="python3 python3-pip python3-setuptools python3-wheel ca-certificates tar dejavu-sans-fonts \
python3-pyqt6 python3-paramiko python3-pysocks python3-keyring python3-pillow python3-pygments \
python3-cryptography python3-watchdog"
    TOOLS="python3-pytest python3-pytest-xdist python3-pytest-timeout python3-pyyaml python3-packaging rsync openssh-clients \
shadow-utils util-linux"
    # Fedora 44/45 have what Debian 13 has, except exchangelib, py7zr, manuf, ipwhois, bumble, sift,
    # backports.zstd (3.14 has zstd itself), matrix-nio on 45; and in addition smbprotocol, tftpy,
    # adb-shell, azure-storage-*, pysnmp.
    EXTRA="python3-requests python3-defusedxml python3-boto3 python3-msal python3-google-api-client \
python3-google-auth-oauthlib python3-google-auth-httplib2 python3-dropbox python3-fusepy python3-winrm \
python3-impacket python3-rarfile python3-psycopg3 python3-redis python3-pymongo python3-dulwich \
python3-urllib3 python3-dns python3-puremagic python3-chardet python3-ldap3 python3-ntplib python3-pypdf \
python3-numpy python3-slixmpp python3-smbprotocol python3-tftpy python3-adb-shell python3-libusb1 \
python3-azure-storage-blob python3-azure-storage-file-share python3-pysnmp python3-jsonschema \
python3-markdown-it-py python3-mdit-py-plugins python3-linkify-it-py"
    MD_PKGS="python3-markdown-it-py python3-mdit-py-plugins python3-linkify-it-py"
    pm_update() { :; }
    pm_install() { dnf -y -q --setopt=install_weak_deps=False install "$@"; }
fi

# A package a distribution release does not have is not an error of the test: it is a finding. It is
# listed, and the step goes on with the rest (the same for 'full' where only some versions have it).
install_each() {
    # install_each PACKAGE... : all at once; when that fails, one by one, naming what is missing
    if pm_install "$@" >/tmp/distro-pm.log 2>&1; then return 0; fi
    echo "(installing all at once failed; one by one)"
    tail -n 5 /tmp/distro-pm.log || true
    for p in "$@"; do
        if pm_install "$p" >/dev/null 2>&1; then :; else echo "NOT AVAILABLE: $p" | tee -a /tmp/distro-missing.txt; fi
    done
}
: >/tmp/distro-missing.txt

if [ "$DO_INSTALL" = 1 ]; then
    step "install the distribution's packages (core + test tools)"
    pm_update
    # shellcheck disable=SC2086
    pm_install $CORE $TOOLS || fail "the core packages of $PRETTY_NAME could not be installed"
    if [ "$PROFILE" = full ]; then
        step "install the optional Python modules the distribution has"
        # shellcheck disable=SC2086
        install_each $EXTRA
    fi
    if [ -n "$MARKDOWN" ]; then
        step "install axross-markdown's libraries"
        # shellcheck disable=SC2086
        pm_install $MD_PKGS || fail "the markdown packages could not be installed"
    fi
fi

PY=python3
PYVER="$($PY -c 'import sys; print("%d.%d" % sys.version_info[:2])')"
step "python $PYVER, setuptools $($PY -c 'import setuptools; print(setuptools.__version__)'), pip $($PY -m pip --version | cut -d' ' -f2)"
SYSTEM_MODULES="$($PY -c 'import importlib.metadata as m; print(len(list(m.distributions())))')"
echo "distributions installed by the distribution: $SYSTEM_MODULES"

# -- install from source, offline, without dependencies -----------------------------------------------
pipi() {
    # pipi DIR: pip builds a local directory in place (build/, *.egg-info): so from a copy, and the tree
    # stays what it was. --break-system-packages: the container is the test, and /usr/local is where the
    # distribution's own `pip install` of a local package goes; --no-index: nothing may come from PyPI.
    copy="$(mktemp -d)"
    tar -C "$1" --exclude=.git -cf - . | tar -C "$copy" -xf -
    $PY -m pip install --no-deps --no-build-isolation --no-index --check-build-dependencies \
        --break-system-packages --disable-pip-version-check -q "$copy"
    status=$?
    rm -rf "$copy"
    return $status
}
step "pip install --no-deps (axross from $SRC)"
pipi "$SRC" || fail "axross does not install with the distribution's build tools (pyproject [build-system])"
if [ -n "$MARKDOWN" ]; then
    step "pip install --no-deps (axross-markdown from $MARKDOWN)"
    pipi "$MARKDOWN" || fail "axross-markdown does not install with the distribution's build tools"
fi

CHECK="$SRC/tools/distro_check.py"
NAMES="axross"
[ -z "$MARKDOWN" ] || NAMES="axross axross-markdown"
step "the declared dependencies are met by the distribution's versions"
# shellcheck disable=SC2086
$PY "$CHECK" requirements $NAMES || fail "a declared dependency floor is above what $PRETTY_NAME ships"
step "no package of PyPI came along: only $NAMES are outside the distribution's directories"
# shellcheck disable=SC2086
$PY "$CHECK" only-distro-packages $NAMES || fail "something other than the distribution's packages is installed"

# -- the tests (without the update marker, as a build chroot has none; the marker comes after them) -------
# They run as an unprivileged user, as people run axross (and a build chroot's tests do): as root a
# folder of mode 000 reads fine, so "could not be read" cannot be shown, and rsyncd serves a module as
# "nobody", who may not delete what root wrote. Each tree is copied to a fresh folder of this run
# first, owned by that user: the tests write next to themselves, and the checkout belongs to root.
as_tester() { "$@"; }
tester_copy() { printf '%s\n' "$1"; }
if [ "$SKIP_TESTS" = 0 ] && [ -f "$TESTS" ] && [ "$TEST_USER" != root ]; then
    step "the tests run as the user $TEST_USER"
    if ! id "$TEST_USER" >/dev/null 2>&1; then
        useradd --create-home --shell /bin/sh "$TEST_USER" || fail "the user $TEST_USER could not be created"
    fi
    TEST_HOME="$(getent passwd "$TEST_USER" | cut -d: -f6)"
    [ -n "$TEST_HOME" ] && [ -d "$TEST_HOME" ] || fail "the user $TEST_USER has no home directory"
    as_tester() {
        runuser -u "$TEST_USER" -- env HOME="$TEST_HOME" USER="$TEST_USER" LOGNAME="$TEST_USER" "$@"
    }
    # The copies go to a folder of this run, never into the account's home: an existing account's
    # home may be a system folder (daemon: /usr/sbin), / (Fedora's nobody: "$HOME/src" was a bind-mounted
    # checkout) or the parent of the checkout itself - "rm -rf $HOME/axross" deleted the sources.
    COPIES="$(mktemp -d "${TMPDIR:-/tmp}/axross-distro-test.XXXXXX")" || fail "no folder for the copies"
    chmod 755 "$COPIES"
    tester_copy() {
        # tester_copy DIR: a fresh copy of DIR in $COPIES, owned by the test user; prints its path
        copy="$(mktemp -d "$COPIES/$(basename "$1").XXXXXX")" || return 1
        tar -C "$1" -cf - . | tar -C "$copy" -xf - || return 1
        chown -R "$TEST_USER:" "$copy" || return 1
        printf '%s\n' "$copy"
    }
    as_tester id
fi
if [ "$SKIP_TESTS" = 0 ] && [ -f "$TESTS" ]; then
    # The files of the list that this tree has (a test renamed or left out of a release is not an error here).
    LIST="$(mktemp)"
    grep -v '^[[:space:]]*#' "$TESTS" | grep -v '^[[:space:]]*$' | while read -r name; do
        if [ -f "$SRC/$name" ]; then echo "$name"; else echo "(not in this tree: $name)" >&2; fi
    done > "$LIST"
    step "tests: $(wc -l < "$LIST") files of $SRC/tests, offscreen, $WORKERS workers, as $TEST_USER"
    TEST_SRC="$(tester_copy "$SRC")" || fail "the sources could not be copied for $TEST_USER"
    cd "$TEST_SRC"
    # (COLUMNS: pytest fits each "FAILED test - why" line to the terminal and drops the why when a
    # test's name is long - on an 80-column CI log the failures read without their reason)
    # shellcheck disable=SC2046
    as_tester env QT_QPA_PLATFORM=offscreen PYTHONDONTWRITEBYTECODE=1 COLUMNS=300 \
        PYTHON_KEYRING_BACKEND=keyring.backends.null.Keyring \
        $PY -m pytest -q -p no:cacheprovider -n "$WORKERS" --timeout 300 -rfE \
        $(cat "$LIST") || fail "tests failed on $PRETTY_NAME"
    if [ -n "$MARKDOWN" ]; then
        # Its functional tests; not the timing sweeps (test_markdown_freeze_sweep.py and the "holds the window"
        # tests measure how long a turn of the event loop takes: a shared runner fails them), and not
        # test_markdown_md4c_bugs29.py (Qt's own markdown parser strikes "a~b~~c~d" differently before Qt 6.10).
        step "tests of axross-markdown (smoke, update marker, renderer, golden files, images, terminal)"
        TEST_MD="$(tester_copy "$MARKDOWN")" || fail "the axross-markdown sources could not be copied"
        cd "$TEST_MD"
        MD_TESTS=""
        for name in test_smoke test_markdown_update test_markdown_full test_markdown_golden test_markdown_corpus \
                    test_markdown_raw_html test_markdown_about test_markdown_mdcat_bugs29; do
            [ -f "tests/$name.py" ] && MD_TESTS="$MD_TESTS tests/$name.py"
        done
        # shellcheck disable=SC2086
        as_tester env QT_QPA_PLATFORM=offscreen PYTHONDONTWRITEBYTECODE=1 COLUMNS=300 \
            $PY -m pytest -q -p no:cacheprovider -n "$WORKERS" --timeout 300 -rfE $MD_TESTS \
            || fail "axross-markdown tests failed on $PRETTY_NAME"
    fi
fi

# -- the smoke test: the installed program, not the source tree ---------------------------------------
cd /
step "headless smoke test of the installed axross (offscreen window, no source tree)"
$PY "$CHECK" smoke axross || fail "the smoke test of axross failed"
if [ -n "$MARKDOWN" ]; then
    step "headless smoke test of the installed axross-markdown"
    $PY "$CHECK" smoke axross-markdown || fail "the smoke test of axross-markdown failed"
fi

step "the update marker of a distribution package (installed by the package, here by hand)"
mkdir -p /etc/axross /etc/axross-markdown
: > /etc/axross/no-update-check
: > /etc/axross-markdown/no-update-check
# shellcheck disable=SC2086
$PY "$CHECK" marker $NAMES || fail "the update marker is not honoured"

if [ -f "$SRC/packaging/linux/io.github.c0decave.axross.desktop" ]; then
    step "desktop entry and AppStream metainfo of axross (validated when the tools are in the distribution)"
    if [ "$FAMILY" = debian ]; then pm_install desktop-file-utils appstream >/dev/null 2>&1 || true
    else pm_install desktop-file-utils libappstream-glib >/dev/null 2>&1 || true; fi
    if command -v desktop-file-validate >/dev/null 2>&1; then
        desktop-file-validate "$SRC"/packaging/linux/*.desktop || fail "desktop-file-validate"
    fi
    if command -v appstreamcli >/dev/null 2>&1; then
        # no network in the check (the screenshot URLs are fetched by the packaging repository's CI)
        appstreamcli validate --no-net "$SRC"/packaging/linux/*.metainfo.xml || fail "appstreamcli validate"
    fi
fi

step "PASSED on $PRETTY_NAME ($PROFILE profile, python $PYVER)"
if [ -s /tmp/distro-missing.txt ]; then
    echo "packages $PRETTY_NAME does not have (features that need them are optional):"
    sed 's/^/  /' /tmp/distro-missing.txt
fi
