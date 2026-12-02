"""Shared set-up for the SQLite browser's window tests: databases to open,
a pump that waits for the worker, message boxes answered without a person,
and windows that are closed again.

Used by tests/test_sqlite_grid.py, test_sqlite_dialogs.py, test_sqlite_sql.py,
test_sqlite_browser_window.py and test_sqlite_browser_heartbeat.py.
"""

from __future__ import annotations

import sqlite3
import time
from pathlib import Path

from PyQt6.QtCore import QEvent
from PyQt6.QtWidgets import QApplication, QMessageBox


def app() -> QApplication:
    return QApplication.instance() or QApplication([])


def pump(seconds: float = 0.05) -> None:
    application = app()
    end = time.monotonic() + seconds
    while True:
        application.processEvents()
        if time.monotonic() >= end:
            return
        time.sleep(0.002)


def wait_for(condition, seconds: float = 15.0, what: str = "") -> None:
    """Run the event loop until *condition()* is true; fail after *seconds*."""
    application = app()
    end = time.monotonic() + seconds
    while not condition():
        application.processEvents()
        if time.monotonic() > end:
            raise AssertionError(f"timed out waiting for {what or condition}")
        time.sleep(0.002)


SHOP = """
    CREATE TABLE customers(id INTEGER PRIMARY KEY, name TEXT NOT NULL, city TEXT,
                           balance REAL, photo BLOB, notes);
    CREATE TABLE orders(id INTEGER PRIMARY KEY,
                        customer_id INTEGER REFERENCES customers(id) ON DELETE CASCADE,
                        item TEXT, qty INT);
    CREATE INDEX orders_customer ON orders(customer_id);
    CREATE VIEW spenders AS SELECT c.id, c.name, count(*) AS orders FROM customers c
                            JOIN orders o ON o.customer_id = c.id GROUP BY c.id;
    CREATE TABLE settings(key TEXT PRIMARY KEY, value) WITHOUT ROWID;
    INSERT INTO settings VALUES ('theme', 'dark'), ('retries', 3);
"""


def make_db(path, script: str = SHOP, customers: int = 500) -> str:
    """A small shop database at *path* (its tables as in SHOP)."""
    conn = sqlite3.connect(path)
    conn.executescript(script)
    if "customers" in script and customers:
        conn.executemany(
            "INSERT INTO customers(name, city, balance, photo, notes) VALUES (?, ?, ?, ?, ?)",
            ((f"Customer {i}", ("Berlin", "Wien", None)[i % 3], i * 1.5,
              b"\x89PNG\r\n\x1a\n" + bytes(40) if i % 50 == 0 else None,
              "a note" if i % 5 else 42) for i in range(1, customers + 1)))
        conn.executemany("INSERT INTO orders(customer_id, item, qty) VALUES (?, ?, ?)",
                         ((i % customers + 1, ("bolt", "nut")[i % 2], i % 9)
                          for i in range(customers * 2)))
    conn.commit()
    conn.close()
    return str(path)


def on_disk(path, sql: str) -> list:
    conn = sqlite3.connect(path)
    try:
        return conn.execute(sql).fetchall()
    finally:
        conn.close()


class Boxes:
    """Every message box of a test: recorded, and answered from
    :attr:`answers` (a title -> the button to press; default: the box's own
    default for a static question, Cancel for a box with its own buttons)."""

    def __init__(self, monkeypatch) -> None:
        self.shown: list[tuple[str, str]] = []
        self.answers: dict[str, object] = {}
        for name in ("question", "information", "warning", "critical"):
            monkeypatch.setattr(QMessageBox, name, self._static(name))
        monkeypatch.setattr(QMessageBox, "exec", lambda box: self._exec(box))

    def titles(self) -> list[str]:
        return [title for title, _text in self.shown]

    def text_of(self, title: str) -> str:
        return next(text for t, text in reversed(self.shown) if t == title)

    def _static(self, kind: str):
        def show(parent, title, text, buttons=QMessageBox.StandardButton.Ok,
                 default=QMessageBox.StandardButton.NoButton):
            self.shown.append((title, text))
            if title in self.answers:
                return self.answers[title]
            if default != QMessageBox.StandardButton.NoButton:
                return default
            return QMessageBox.StandardButton.Ok

        return staticmethod(show)

    def _exec(self, box) -> int:
        self.shown.append((box.windowTitle(), box.text()))
        wanted = self.answers.get(box.windowTitle())
        for button in box.buttons():
            if isinstance(wanted, str) and button.text().replace("&", "") == wanted:
                button.click()
                return 0
        cancel = box.button(QMessageBox.StandardButton.Cancel)
        if cancel is not None:
            cancel.click()
        return 0


class FakeHost:
    """The part of the browser window a grid or the SQL tab talks to, on a
    real worker: for the tests of those widgets alone."""

    def __init__(self, path: str, *, read_only: bool = False) -> None:
        from core import sqlite_browser as SB
        from ui.sqlite_grid import DbLink

        self.read_only = read_only
        self.link = DbLink(lambda: SB.open_session(path, read_only=read_only, probe=False))
        self.errors: list[BaseException] = []
        self.questions: list[tuple[str, str]] = []
        self.answer = True
        self.writes = 0

    def submit(self, fn, done=None, failed=None, *, background=False, timeout=None, label=""):
        return self.link.submit(fn, done, failed or self.fail, background=background,
                                timeout=timeout, label=label)

    def write(self, fn, done=None, *, label="", failed=None):
        if self.read_only:
            self.fail(RuntimeError("read-only"))
            return None
        self.writes += 1
        return self.link.submit(fn, done, failed or self.fail, label=label)

    def cancel(self, request) -> None:
        self.link.cancel(request)

    def confirm(self, title: str, question: str) -> bool:
        self.questions.append((title, question))
        return self.answer

    def fail(self, exc: BaseException) -> None:
        self.errors.append(exc)

    def call(self, fn):
        """Run ``fn(session)`` on the worker and return what it returned."""
        box: list = []
        self.link.submit(lambda session, _r: fn(session), lambda v: box.append(("ok", v)),
                         lambda e: box.append(("error", e)))
        wait_for(lambda: bool(box), what="the worker")
        if box[0][0] == "error":
            raise box[0][1]
        return box[0][1]

    def idle(self, seconds: float = 15.0) -> None:
        """Wait until the worker has nothing left and its answers arrived."""
        end = time.monotonic() + seconds
        quiet_since = None
        while True:
            app().processEvents()
            now = time.monotonic()
            if self.link.quiet:
                quiet_since = quiet_since or now
                if now - quiet_since > 0.06:
                    return
            else:
                quiet_since = None
            if now > end:
                raise AssertionError("timed out waiting for an idle worker")
            time.sleep(0.002)

    def close(self) -> None:
        assert self.link.close(wait=20)


def settle(window, seconds: float = 20.0) -> None:
    """Wait until a browser window's worker and transfers are idle."""
    def idle() -> bool:
        link = window.link
        return (not window._transfer_text and not window._job.running
                and (link is None or link.quiet))

    # idle for a while: an answer that arrives asks for the next thing (the schema, then
    # the table, then its rows, then their count)
    end = time.monotonic() + seconds
    quiet_since = None
    while True:
        app().processEvents()
        now = time.monotonic()
        if idle():
            quiet_since = quiet_since or now
            if now - quiet_since > 0.12:
                return
        else:
            quiet_since = None
        if now > end:
            raise AssertionError("timed out waiting for an idle window")
        time.sleep(0.002)


def open_window(backend, path: str, **kw):
    """A browser window on *path*, opened and idle."""
    from ui.sqlite_browser import SqliteBrowserWindow

    window = SqliteBrowserWindow(backend, path, None, **kw)
    window.resize(1100, 700)
    window.show()
    window.start()
    settle(window)
    return window


def close_window(window) -> None:
    from PyQt6 import sip

    if window is None or sip.isdeleted(window):
        return
    link = window.link
    window._closing = True
    window.close()
    if link is not None:
        link.worker.close(wait=20)
    window.deleteLater()
    app().sendPostedEvents(None, QEvent.Type.DeferredDelete)
    pump(0.02)


__all__ = ["Boxes", "FakeHost", "SHOP", "app", "close_window", "make_db", "on_disk",
           "open_window", "pump", "settle", "wait_for", "Path"]
