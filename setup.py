"""Backwards-compatible setup.py — delegates to pyproject.toml via setuptools.

One addition pyproject.toml cannot say: the wheel carries THIRD_PARTY_LICENSES.md as
resources/credits/THIRD_PARTY_LICENSES.md (the Markdown viewer's Help > About reads it there in an
installed axross, ui/markdown_about.py), copied from the tree's own file at build time, so git keeps
one copy. tests/test_wheel_licences.py builds the wheel and checks it.
"""

from pathlib import Path

from setuptools import setup
from setuptools.command.build_py import build_py

LICENCES = "THIRD_PARTY_LICENSES.md"
PACKAGED = ("resources", "credits", LICENCES)


class BuildPy(build_py):
    """build_py, plus the third-party licences into the resources.credits package."""

    def run(self):
        super().run()
        source = Path(__file__).resolve().parent / LICENCES
        if not source.is_file():
            raise FileNotFoundError(f"{source}: the wheel must carry the third-party licences")
        target = Path(self.build_lib).joinpath(*PACKAGED)
        self.mkpath(str(target.parent))
        self.copy_file(str(source), str(target))

    def get_outputs(self, include_bytecode=True):
        return [*super().get_outputs(include_bytecode), str(Path(self.build_lib).joinpath(*PACKAGED))]


if __name__ == "__main__":
    setup(cmdclass={"build_py": BuildPy})
