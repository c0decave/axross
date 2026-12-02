"""A panel that renders the selected Markdown file."""

from __future__ import annotations

EXTENSION = {
    "name": "Markdown Preview",
    "version": "1.0",
    "description": "A panel that shows the selected .md file rendered – local or remote, "
    "read in the background, at most 1 MiB.",
    "author": "axross",
}

SUFFIXES = (".md", ".markdown", ".mdown")
MAX_BYTES = 1024 * 1024


def read_markdown(backend, path: str, limit: int = MAX_BYTES) -> tuple[str, bool]:
    """The file's text (UTF-8, damaged bytes replaced) and whether it was
    cut at *limit*."""
    with backend.open_read(path) as fh:
        data = fh.read(limit + 1)
    cut = len(data) > limit
    return data[:limit].decode("utf-8", "replace"), cut


def activate(api):
    from core.i18n import tr
    from ui.rendered_page import RenderedPage

    # The file is not axross's: it is read in the background and drawn by a
    # child process (ui.rendered_page, core.rich_render) - laid out in this
    # process, a 60 KB one-line file held the window 1.4-5.2 s, a 320 KB
    # table 27 s, and an image link to a FIFO for good (release reviews).
    # Nothing it names is loaded; a link is not followed.
    view = RenderedPage()
    view.setPlaceholderText(tr("Select a Markdown file (.md) to preview it here."))
    api.add_dock("Markdown Preview", view, icon="markdown")
    #: Counts the reads started: only the last one's result or error is shown.
    state = {"generation": 0}

    def show(ctx):
        files = [i for i in ctx.items if not i.is_dir]
        if len(files) != 1 or not files[0].name.lower().endswith(SUFFIXES):
            return
        path = ctx.backend.join(ctx.folder, files[0].name)
        state["generation"] += 1
        generation = state["generation"]

        def work():
            return read_markdown(ctx.backend, path)

        def done(result):
            if state["generation"] != generation:
                return  # the selection moved on meanwhile
            text, cut = result
            if cut:
                note = tr("Preview cut: only the beginning of the file is shown "
                          "(at most {kib} KiB).").format(kib=MAX_BYTES // 1024)
                text = f"{text}\n\n---\n\n*{note}*\n"
            view.set_text("markdown", text)

        def failed(exc):
            if state["generation"] != generation:
                return  # a late error must not replace the newer preview
            view.setPlainText(tr("Cannot read {path}: {error}").format(path=path, error=exc))

        api.run_in_background(
            work,
            on_done=done,
            on_error=failed,
        )

    api.on("selection_changed", show)
