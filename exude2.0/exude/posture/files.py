"""File walk used by every scan pass.

Skips dependency and VCS folders and ignores huge files. A repo of
vendor code must not become the scan.
"""

import os
from pathlib import Path
from typing import Iterator

SKIP_DIRS = frozenset({
    ".git",
    ".hg",
    ".svn",
    ".venv",
    "venv",
    "node_modules",
    "__pycache__",
    "site-packages",
    "dist",
    "build",
    ".tox",
})

MAX_BYTES = 1_000_000


def python_files(root: Path) -> Iterator[Path]:
    """Yield Python files that are small enough to parse."""
    if root.is_file():
        if root.suffix == ".py" and _small(root):
            yield root
        return
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [name for name in dirnames if name not in SKIP_DIRS]
        for name in filenames:
            if not name.endswith(".py"):
                continue
            path = Path(dirpath) / name
            if _small(path):
                yield path


def _small(path: Path) -> bool:
    try:
        return path.stat().st_size <= MAX_BYTES
    except OSError:
        return False
