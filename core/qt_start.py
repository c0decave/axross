"""What every QApplication of axross is started with (main.py and the
tools' own windows, ui.standalone_app).

* **Its arguments:** the program's name only (:func:`qt_argv`). Qt acts on
  its own options anywhere in argv, after ``--`` too: ``-reverse``,
  ``-stylesheet``, ``-platform``, ``-platformpluginpath`` came in as PATHs
  (release review 0.15.186, H1).
* **Its environment** (:data:`QT_ENVIRONMENT`, set before Qt starts):
  ``QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING=1``. On a screen scaled above
  100 %, Qt's rich text looked for ``name@2x.ext`` of every picture a text
  names (QFile::exists, on the GUI thread) before any "loads nothing"
  answer of axross was asked: five pictures on a stale mount held the
  window 5.1 s, at every resize again, and on Windows a
  ``file://host/share/x.png`` would have been an SMB connection offering
  the user's NTLM hash (N-H1). axross ships no ``@2x`` pictures.
"""

from __future__ import annotations

import os

QT_ENVIRONMENT = {"QT_HIGHDPI_DISABLE_2X_IMAGE_LOADING": "1"}

#: The names of QT_ENVIRONMENT this process set (the user had not): taken
#: out again for the programs started for the user (core.subprocess_env:
#: an application xdg-open starts, a terminal's shell would lose its @2x
#: icons) - kept for axross's own worker children.
_SET_BY_AXROSS: set[str] = set()


def prepare_qt_environment(environ=None) -> None:
    """Set :data:`QT_ENVIRONMENT` in *environ* (os.environ): before the
    QApplication is made - Qt reads it then."""
    target = os.environ if environ is None else environ
    for name, value in QT_ENVIRONMENT.items():
        if target.get(name) != value and target is os.environ:
            _SET_BY_AXROSS.add(name)
        target[name] = value


def set_by_axross() -> frozenset[str]:
    """The names :func:`prepare_qt_environment` set in this process."""
    return frozenset(_SET_BY_AXROSS)


def qt_argv(argv: list[str], name: str = "axross") -> list[str]:
    """What QApplication is given of *argv*: the program's name only - and
    the environment prepared (:func:`prepare_qt_environment`). Call it in
    the QApplication's construction: ``QApplication(qt_argv(sys.argv))``."""
    prepare_qt_environment()
    return [argv[0] if argv else name]


__all__ = ["QT_ENVIRONMENT", "prepare_qt_environment", "qt_argv", "set_by_axross"]
