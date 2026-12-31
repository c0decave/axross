"""The parsers of the Analyse view (binary XML, DEX, plists, Mach-O, APK, IPA).

They read untrusted files and run only in the child process of
:mod:`core.fetch_app.worker` (or in tests); each raises its own error class
and nothing else, within the bounds named in its module.
"""
