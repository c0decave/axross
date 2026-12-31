"""Fetch app: get an app from a store, check what came, and look inside it.

P0 holds two sources that need no account - the F-Droid repositories and
the releases of a GitHub or GitLab project - and the Analyse view of a local
APK or IPA. Nothing here needs Qt: the modules import without it (the
headless build shares them), and every call that reads an untrusted file
runs in a child process (:mod:`core.fetch_app.worker`).

* :mod:`~core.fetch_app.consts`    - pinned values and the size / time bounds
* :mod:`~core.fetch_app.model`     - the error classes and the result types
* :mod:`core.zip_layout`            - the one ZIP parser (strict layout: no prefix, gap or trailer)
* :mod:`~core.fetch_app.zipguard`  - a ZIP opened with bounds, checked against that parser
* :mod:`~core.fetch_app.rss`       - the parent's reading of the child's memory
* :mod:`~core.fetch_app.jar_verify`- JAR (v1) signatures, F-Droid's entry.jar
* :mod:`~core.fetch_app.apk_verify`- every signature scheme of an APK
* :mod:`~core.fetch_app.net`       - the one download path (https, bounded)
* :mod:`~core.fetch_app.fdroid`    - the signed index, search, download
* :mod:`~core.fetch_app.releases`  - GitHub and GitLab releases
* :mod:`~core.fetch_app.layout`    - ``PKG-VERSION/`` and info.json
* :mod:`~core.fetch_app.analyse`   - the parsers of the Analyse view
* :mod:`~core.fetch_app.worker`    - the killable child that runs them
"""
