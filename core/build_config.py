"""Build-time settings a Linux distribution's package sets (PACKAGING.md, "Update check").

``DISTRIBUTION_BUILD = True`` makes this install behave as one with the marker file of a
distribution package (core.self_update.DISTRIBUTION_MARKER, /etc/axross/no-update-check;
axross-markdown: /etc/axross-markdown/no-update-check): no check against GitHub for new
releases at start, the update window names the package manager, and a missing optional
library is named by its distribution package instead of a pip extra. A distribution's build
flips the one line below before it builds, e.g.::

    sed -i 's/^DISTRIBUTION_BUILD = False$/DISTRIBUTION_BUILD = True/' core/build_config.py

(axross-markdown: src/axross_markdown/_ax/core/build_config.py; axross-headless-mcp:
src/axross_headless_mcp/_ax/core/build_config.py). Our own releases - PyPI, the one-file
programs, the AppImages - keep False; tests/test_build_config.py holds the line as written.
"""

DISTRIBUTION_BUILD = False
