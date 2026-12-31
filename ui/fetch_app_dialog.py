"""Fetch app…: get an app from F-Droid or from a GitHub / GitLab project.

Everything that waits - the index, a search, the release list, the download,
the check of the signature - runs in a background task with Cancel; the
analysis and the big index are read by a child process. The window stays
usable throughout (it is not modal).
"""

from __future__ import annotations

import logging
import threading
from pathlib import Path

from PyQt6 import sip
from PyQt6.QtCore import Qt, QTimer, pyqtSignal
from PyQt6.QtWidgets import (
    QCheckBox,
    QComboBox,
    QDialog,
    QFileDialog,
    QFormLayout,
    QHBoxLayout,
    QLabel,
    QLineEdit,
    QListWidget,
    QListWidgetItem,
    QMessageBox,
    QProgressBar,
    QPushButton,
    QVBoxLayout,
)

from core.fetch_app import layout as fetch_layout
from core.fetch_app import releases, service, settings
from core.fetch_app.model import FetchError
from core.fetch_app.releases import RepoIdChanged, SignerChanged, SignerUnknown
from core.i18n import tr, tr_n
from ui import background_task
from ui.close_corner import add_close_corner
from ui.icon_provider import set_window_icon
from ui.plain_text import as_written

log = logging.getLogger(__name__)

SOURCE_FDROID, SOURCE_RELEASES = 0, 1
SOURCE_GOOGLE, SOURCE_APPLE = 2, 3    # the account stores (ui/fetch_app_stores.py)


def ask_forget_pin(parent, text: str) -> bool:
    """The pinned name is another repository now: True = forget the pin (the next fetch is a
    first use again and shows the signer). There is no "download anyway"."""
    box = QMessageBox(QMessageBox.Icon.Warning, tr("Repository changed"),
                      as_written(text + "\n\n" + tr("Forget the pin? The next fetch then shows "
                                                     "the signer's fingerprint and asks you to "
                                                     "accept it again.")), parent=parent)
    forget = box.addButton(tr("Forget pin"), QMessageBox.ButtonRole.DestructiveRole)
    box.addButton(QMessageBox.StandardButton.Cancel)
    box.setDefaultButton(QMessageBox.StandardButton.Cancel)
    box.exec()
    return box.clickedButton() is forget


class FetchAppDialog(QDialog):
    #: The folder of a finished fetch (the window may show it).
    fetched = pyqtSignal(str)

    def __init__(self, parent=None, *, opener=None, cache_root=None) -> None:
        super().__init__(parent)
        self._opener = opener
        self._cache_root = cache_root
        self._cancel = threading.Event()
        self._busy = False
        self._task = None
        self._progress = (0, 0)
        self._versions: list = []
        self._app = None
        #: The project that was LISTED (parsed once, when the list was made): the
        #: download uses it, never the text the box holds by then.
        self._project: releases.Project | None = None
        self.settings = settings.load()
        self.last_folder: Path | None = None
        self.setObjectName("axFetchAppDialog")
        self.setWindowTitle(tr("Fetch App"))
        self.resize(760, 500)
        set_window_icon(self, "download")
        layout = QVBoxLayout(self)
        add_close_corner(self)

        form = QFormLayout()
        self.source = QComboBox(self)
        self.source.addItem(tr("F-Droid"))
        self.source.addItem(tr("GitHub / GitLab releases"))
        self.source.addItem(tr("Google Play (account, off by default)"))
        self.source.addItem(tr("App Store (account, off by default)"))
        self.source.currentIndexChanged.connect(self._source_changed)
        form.addRow(tr("&Source:"), self.source)

        self.repo = QComboBox(self)
        self.repo_label = QLabel(tr("&Repository:"))
        self.repo_label.setBuddy(self.repo)
        for r in self.settings.all_repos():
            self.repo.addItem(r.name if r.official else f"{r.name} ({r.url})", r.url)
        row = QHBoxLayout()
        row.addWidget(self.repo, 1)
        self.add_repo = QPushButton(tr("Add repository…"), self)
        self.add_repo.clicked.connect(self._add_repo)
        row.addWidget(self.add_repo)
        form.addRow(self.repo_label, row)

        self.query = QLineEdit(self)
        self.query.setObjectName("axFetchQuery")
        self.query.returnPressed.connect(self.search)
        self.query.textChanged.connect(self._query_edited)
        self.go = QPushButton(tr("Search"), self)
        self.go.setObjectName("axFetchSearch")
        self.go.clicked.connect(self.search)
        qrow = QHBoxLayout()
        qrow.addWidget(self.query, 1)
        qrow.addWidget(self.go)
        self.query_label = QLabel()
        self.query_label.setBuddy(self.query)
        form.addRow(self.query_label, qrow)
        layout.addLayout(form)
        from ui.fetch_app_stores import StoreController

        self.stores = StoreController(self)
        layout.addWidget(self.stores.box)

        self.apps = QListWidget(self)
        self.apps.setObjectName("axFetchApps")
        self.apps.currentItemChanged.connect(self._app_chosen)
        layout.addWidget(QLabel(tr("Apps")))
        layout.addWidget(self.apps, 1)
        self.versions = QListWidget(self)
        self.versions.setObjectName("axFetchVersions")
        layout.addWidget(QLabel(tr("Versions")))
        layout.addWidget(self.versions, 1)

        dest = QHBoxLayout()
        self.dest = QLineEdit(self.settings.output_dir, self)
        self.dest.setObjectName("axFetchDestination")
        browse = QPushButton(tr("Browse…"), self)
        browse.clicked.connect(self._browse)
        dest.addWidget(self.dest, 1)
        dest.addWidget(browse)
        dest_label = QLabel(tr("&Destination folder:"))
        dest_label.setBuddy(self.dest)
        destform = QFormLayout()
        destform.addRow(dest_label, dest)
        layout.addLayout(destform)
        self.analyse_after = QCheckBox(tr("&Analyse the app after the download"), self)
        layout.addWidget(self.analyse_after)

        self.bar = QProgressBar(self)
        self.bar.setRange(0, 1)
        self.bar.setValue(0)
        self.bar.setTextVisible(False)
        layout.addWidget(self.bar)
        self.status = QLabel(self)
        self.status.setWordWrap(True)
        self.status.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(self.status)

        buttons = QHBoxLayout()
        self.download_button = QPushButton(tr("&Download"), self)
        self.download_button.setObjectName("axFetchDownload")
        self.download_button.setEnabled(False)
        self.download_button.clicked.connect(self.download)
        self.cancel_button = QPushButton(tr("Cancel"), self)
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel)
        self.close_button = QPushButton(tr("&Close"), self)
        self.close_button.clicked.connect(self.close)
        buttons.addWidget(self.download_button)
        buttons.addWidget(self.cancel_button)
        buttons.addStretch(1)
        buttons.addWidget(self.close_button)
        layout.addLayout(buttons)

        self.versions.currentItemChanged.connect(lambda *_: self._update_buttons())
        if self.settings.damaged:
            self.status.setText(as_written(tr(
                "Warning: the settings file is damaged ({why}). Nothing is fetched from GitHub or "
                "GitLab until it is repaired or removed.").format(why=self.settings.damaged)))
        # (a staging folder a killed run left behind is removed; off the window's thread)
        threading.Thread(target=fetch_layout.sweep_all, args=(self.settings.output_dir,),
                         daemon=True).start()
        self._ticker = QTimer(self)
        self._ticker.setInterval(150)
        self._ticker.timeout.connect(self._tick)
        self._source_changed()

    # -- the source -----------------------------------------------------------------------
    def _source_changed(self) -> None:
        fdroid = self.source.currentIndex() == SOURCE_FDROID
        store = self.source.currentIndex() >= SOURCE_GOOGLE
        self.repo.setVisible(fdroid)
        self.repo_label.setVisible(fdroid)
        self.add_repo.setVisible(fdroid)
        self.stores.source_changed()
        if store:
            google = self.source.currentIndex() == SOURCE_GOOGLE
            self.query_label.setText(tr("&Package name:") if google else tr("&App name:"))
            self.go.setText(tr("Use package") if google else tr("Search"))
            self.query.setPlaceholderText(tr("for example com.example.app") if google
                                          else tr("for example a name or a bundle id"))
        elif fdroid:
            self.query_label.setText(tr("&App name or package:"))
            self.go.setText(tr("Search"))
            self.query.setPlaceholderText(tr("for example org.fdroid.fdroid or Fennec"))
        else:
            self.query_label.setText(tr("Repository &address:"))
            self.go.setText(tr("List releases"))
            self.query.setPlaceholderText(tr("https://github.com/owner/repo or https://gitlab.com/group/project"))
        self.apps.clear()
        self.versions.clear()
        self._project = None
        self._update_buttons()

    def _query_edited(self, _text: str = "") -> None:
        """Editing the address after the releases were listed ends that list:
        what is shown must be what is downloaded."""
        if self.source.currentIndex() != SOURCE_RELEASES or self._project is None:
            return
        self._project = None
        self._app = None
        self.apps.clear()
        self.versions.clear()
        self._update_buttons()
        if not self._busy:
            self.status.setText(tr("The address changed: list its releases again."))

    def _current_repo(self) -> settings.Repo:
        url = self.repo.currentData() or settings.OFFICIAL.url
        for r in self.settings.all_repos():
            if r.url == url:
                return r
        return settings.OFFICIAL

    def _add_repo(self) -> None:
        from PyQt6.QtWidgets import QInputDialog

        url, ok = QInputDialog.getText(self, tr("Add repository"), tr("Repository address (https):"))
        if not ok or not url.strip():
            return
        finger, ok = QInputDialog.getText(
            self, tr("Add repository"),
            tr("SHA-256 fingerprint of the repository's signing certificate (64 hex digits). "
               "Only a repository signed with exactly this certificate is accepted:"))
        if not ok:
            return
        try:
            repo = settings.Repo(settings.check_repo_url(url)[8:].split("/")[0],
                                 settings.check_repo_url(url), settings.normalize_fingerprint(finger))
        except FetchError as exc:
            QMessageBox.warning(self, tr("Add repository"), as_written(str(exc)))
            return
        if any(r.url == repo.url for r in self.settings.all_repos()):
            return
        self.settings.repos.append(repo)
        try:
            settings.save(self.settings)
        except FetchError as exc:
            QMessageBox.warning(self, tr("Add repository"), as_written(str(exc)))
        self.repo.addItem(f"{repo.name} ({repo.url})", repo.url)
        self.repo.setCurrentIndex(self.repo.count() - 1)

    def _browse(self) -> None:
        folder = QFileDialog.getExistingDirectory(self, tr("Destination folder"), self.dest.text())
        if folder:
            self.dest.setText(folder)

    # -- running work ----------------------------------------------------------------------
    def _begin(self, text: str) -> threading.Event:
        self._busy = True
        self._cancel = threading.Event()
        self._progress = (0, 0)
        self.bar.setRange(0, 0)
        self.status.setText(as_written(text))
        self.cancel_button.setEnabled(True)
        self._ticker.start()
        self._update_buttons()
        return self._cancel

    def _end(self) -> None:
        self._busy = False
        self._ticker.stop()
        self.bar.setRange(0, 1)
        self.bar.setValue(0)
        self.cancel_button.setEnabled(False)
        self._update_buttons()

    def _tick(self) -> None:
        done, total = self._progress
        if total > 0:
            self.bar.setRange(0, total)
            self.bar.setValue(min(done, total))
        elif done:
            self.status.setText(as_written(tr("{n} MiB received…").format(n=done >> 20)))

    def _set_progress(self, done: int, total: int) -> None:
        self._progress = (done, total)

    def cancel(self) -> None:
        task = getattr(self, "_task", None)
        if task is not None and not task.finished:
            task.cancel()
        else:
            self._cancel.set()

    def _update_buttons(self) -> None:
        idle = not self._busy
        self.go.setEnabled(idle)
        self.source.setEnabled(idle)
        ok = self.versions.currentItem() is not None
        if self.source.currentIndex() >= SOURCE_GOOGLE:
            ok = ok and self.stores.can_download()
        self.download_button.setEnabled(idle and ok)
        self.stores.refresh()

    def _run(self, text: str, work, then) -> None:
        cancel = self._begin(text)

        def finished(result) -> None:
            self._end()
            then(result)

        def failed(exc: BaseException) -> None:
            self._end()
            self._fail(exc)

        def cancelled() -> None:
            # (the busy note's Cancel, or ours: the late result is dropped, the work's
            # child process is killed by the event, the window is free again at once)
            cancel.set()
            if not sip.isdeleted(self) and self._cancel is cancel and self._busy:
                self._end()
                self.status.setText(tr("Cancelled."))

        self._task = background_task.start(self, lambda: work(cancel), finished, text=text,
                                           failed=failed, on_cancel=cancelled)

    # -- search / list -----------------------------------------------------------------------
    def search(self) -> None:
        text = self.query.text().strip()
        if not text or self._busy:
            return
        if self.source.currentIndex() >= SOURCE_GOOGLE:
            self.stores.search(text)
            return
        self.apps.clear()
        self.versions.clear()
        opener, cache = self._opener, self._cache_root
        if self.source.currentIndex() == SOURCE_FDROID:
            repo = self._current_repo()

            def work(cancel):
                return service.search_fdroid(text, repo, cache_root=cache, opener=opener,
                                             cancel=cancel, progress=self._set_progress)

            self._run(tr("Reading the signed index of {repo} and searching…").format(repo=repo.url),
                      work, self._show_results)
        else:
            try:
                project = releases.parse_project(text)
            except FetchError as exc:
                self.status.setText(as_written(tr("Failed: {why}").format(why=str(exc))))
                return
            self._project = None

            def work(cancel):
                return service.release_versions(project, opener=opener, cancel=cancel)

            def listed(app):
                try:
                    same = releases.parse_project(self.query.text()) == project
                except FetchError:
                    same = False
                if not same:                # (edited while the list was loading)
                    self.status.setText(tr("The address changed: list its releases again."))
                    return
                self._project = project
                self._show_releases(app)

            self._run(tr("Reading the releases…"), work, listed)

    def _show_results(self, apps) -> None:
        self.apps.clear()
        for app in apps:
            item = QListWidgetItem(as_written(f"{app.name or app.package}  –  {app.package}"))
            item.setData(Qt.ItemDataRole.UserRole, app.package)
            item.setToolTip(as_written(app.summary))
            self.apps.addItem(item)
        self.status.setText(as_written(tr_n(len(apps), "{n} app found.", "{n} apps found.")))
        if apps:
            self.apps.setCurrentRow(0)

    def _app_chosen(self, current, _previous=None) -> None:
        if self.source.currentIndex() >= SOURCE_GOOGLE:
            if not self._busy:
                self.stores.app_chosen(current)
            return
        if current is None or self._busy or self.source.currentIndex() != SOURCE_FDROID:
            return
        package = current.data(Qt.ItemDataRole.UserRole)
        repo, opener, cache = self._current_repo(), self._opener, self._cache_root

        def work(cancel):
            return service.fdroid_versions(package, repo, cache_root=cache, opener=opener,
                                           cancel=cancel, progress=self._set_progress)

        self._run(tr("Reading the versions of {name}…").format(name=package), work, self._show_versions)

    def _show_versions(self, result) -> None:
        app, timestamp = result
        self._app, self._timestamp = app, timestamp
        self._fill_versions(app.versions, abi_known=True)
        import datetime

        try:
            dated = datetime.datetime.fromtimestamp(timestamp / 1000, datetime.timezone.utc)
            age = (datetime.datetime.now(datetime.timezone.utc) - dated).days
            note = tr("Index of {date} ({n} days old).").format(date=dated.date().isoformat(), n=age)
        except (OverflowError, OSError, ValueError):
            note = ""
        self.status.setText(as_written(tr_n(len(app.versions), "{n} version.", "{n} versions.") + " " + note))

    def _show_releases(self, app) -> None:
        self._app = app
        self.apps.clear()
        item = QListWidgetItem(as_written(app.package))
        self.apps.addItem(item)
        self._fill_versions(app.versions, abi_known=False)
        self.status.setText(as_written(tr_n(len(app.versions), "{n} APK file in the releases.", "{n} APK files in the releases.")))

    def _fill_versions(self, versions, abi_known: bool) -> None:
        self.versions.clear()
        self._versions = list(versions)
        for i, v in enumerate(self._versions):
            abis = ", ".join(v.abis) if v.abis else tr("any ABI")
            code = f" ({v.version_code})" if v.version_code else ""
            label = f"{v.version_name}{code}  –  {abis}"
            if v.variant:
                label += f"  –  {v.variant.lstrip('/')}"
            if v.release and not abi_known:
                label += f"  –  {v.release}"
            item = QListWidgetItem(as_written(label))
            item.setData(Qt.ItemDataRole.UserRole, i)
            self.versions.addItem(item)
        if self._versions:
            # (the newest stable release is the default; a pre-release only if it is all there is)
            self.versions.setCurrentRow(next((i for i, v in enumerate(self._versions)
                                              if not getattr(v, "prerelease", False)), 0))
        self._update_buttons()

    # -- download -------------------------------------------------------------------------------
    def download(self, *, accept_signer_change: bool = False, accept_signer: str = "") -> None:
        item = self.versions.currentItem()
        if item is None or self._busy:
            return
        if self.source.currentIndex() >= SOURCE_GOOGLE:
            self.stores.download()
            return
        index = item.data(Qt.ItemDataRole.UserRole)
        version = self._versions[index]
        dest = self.dest.text().strip()
        if not dest:
            return
        self.settings.output_dir = dest
        analyse_after = self.analyse_after.isChecked()
        opener = self._opener
        if self.source.currentIndex() == SOURCE_FDROID:
            repo = self._current_repo()
            package = self._app.package
            # (the row, not the version code: ABI splits share a code)
            raw = self._app.raw_versions[index]
            timestamp = getattr(self, "_timestamp", 0)

            def work(cancel):
                from core.fetch_app import fdroid

                folder = fdroid.download_version(repo, package, raw, dest, opener=opener, cancel=cancel,
                                                 progress=self._set_progress, index_timestamp=timestamp)
                return folder, self._maybe_analyse(folder, analyse_after, cancel)
        else:
            project = self._project
            if project is None:
                self.status.setText(tr("List the releases of the address first."))
                return

            def work(cancel):
                folder = service.fetch_release(project, version, dest, self.settings, opener=opener,
                                               cancel=cancel, progress=self._set_progress,
                                               accept_signer_change=accept_signer_change,
                                               accept_signer=accept_signer)
                return folder, self._maybe_analyse(folder, analyse_after, cancel)

        self._run(tr("Downloading and verifying…"), work, self._downloaded)

    @staticmethod
    def _maybe_analyse(folder, wanted: bool, cancel):
        if not wanted:
            return None
        report = service.analyse(Path(folder) / "base.apk", cancel=cancel)
        service.write_report(report, folder)
        return report

    def _downloaded(self, result) -> None:
        folder, report = result
        self.last_folder = Path(folder)
        text = tr("Done: {folder}. Verified: {what}").format(
            folder=folder, what=service.describe_fetch(folder))
        if report is not None:
            text += " " + tr("The analysis is in analysis.json and analysis.md.")
        self.status.setText(as_written(text))
        self.fetched.emit(str(folder))
        if report is not None:
            from ui.fetch_app_report import AnalysisDialog

            dlg = AnalysisDialog(self, str(Path(folder) / "base.apk"), report=report)
            dlg.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
            dlg.show()

    def _fail(self, exc: BaseException) -> None:
        if self.stores.failure(exc):
            return
        if isinstance(exc, SignerUnknown) and self.source.currentIndex() == SOURCE_RELEASES:
            answer = QMessageBox.warning(
                self, tr("First use of this signer"),
                as_written(tr("This is the first fetch from this project. Its APK is signed "
                              "({schemes}) with a certificate whose SHA-256 fingerprint is:\n\n"
                              "{fingerprint}\n\nNothing proves it is the developer's; compare it "
                              "with a fingerprint you can check elsewhere (the project page, a "
                              "release note). Pin it for this project?").format(
                                  schemes=exc.schemes, fingerprint=exc.fingerprint.upper())),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No)
            self.status.setText(as_written(tr("Not fetched yet: the signer is not pinned.")))
            if answer == QMessageBox.StandardButton.Yes:
                # (exactly the fingerprint that was shown: another file is not accepted)
                self.download(accept_signer=exc.fingerprint)
            return
        if isinstance(exc, RepoIdChanged) and self.source.currentIndex() == SOURCE_RELEASES:
            self.status.setText(as_written(tr("Failed: {why}").format(why=str(exc))))
            if self._project is not None and ask_forget_pin(self, str(exc)):
                settings.forget_pin(self.settings, self._project.key)
                self.status.setText(as_written(tr("The pin of {key} was forgotten; fetch again to "
                                                  "accept the signer shown.").format(
                                                      key=self._project.key)))
            return
        if isinstance(exc, SignerChanged) and self.source.currentIndex() == SOURCE_RELEASES:
            answer = QMessageBox.warning(
                self, tr("Signer changed"),
                as_written(str(exc) + "\n\n" + tr("Download it anyway and trust the new signer?")),
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
                QMessageBox.StandardButton.No)
            self.status.setText(as_written(tr("Failed: {why}").format(why=str(exc))))
            if answer == QMessageBox.StandardButton.Yes and exc.fingerprint:
                self.download(accept_signer=exc.fingerprint)
            return
        from core.fetch_app.model import Cancelled

        if isinstance(exc, Cancelled):
            self.status.setText(tr("Cancelled."))
            return
        log.info("fetch app: %s", exc)
        self.status.setText(as_written(tr("Failed: {why}").format(why=str(exc) or type(exc).__name__)))

    def closeEvent(self, event) -> None:  # noqa: N802
        self._cancel.set()
        try:
            settings.save(self.settings)
        except FetchError:
            pass
        super().closeEvent(event)

