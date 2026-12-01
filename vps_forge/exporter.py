"""Clean template archive exporter for vps-forge."""

from __future__ import annotations

import argparse
import fnmatch
import os
import tempfile
import zipfile
from pathlib import Path

DEFAULT_ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_OUTPUT_REL = Path("dist") / "vps-forge-template.zip"

EXCLUDED_DIR_NAMES: frozenset[str] = frozenset(
    {
        ".venv",
        "venv",
        "output",
        ".git",
        "__pycache__",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "dist",
        "build",
        "node_modules",
        ".agents",
        ".vscode",
        ".idea",
    }
)

EXCLUDED_DIR_GLOBS: tuple[str, ...] = ("*.egg-info",)

EXCLUDED_PATH_PREFIXES: tuple[tuple[str, ...], ...] = (("ansible", "inventory"),)

EXCLUDED_FILENAMES: frozenset[str] = frozenset(
    {
        "config.yaml",
        ".DS_Store",
        "Thumbs.db",
    }
)

EXCLUDED_FILE_GLOBS: tuple[str, ...] = (
    "*.pyc",
    "*.pyo",
    "*.pyd",
    "*$py.class",
    "*.zip",
    "*.egg-info",
)


def _is_excluded_dir(rel_dir_parts: tuple[str, ...], dirname: str) -> bool:
    """Return True if a directory name or relative path prefix is excluded."""
    if dirname in EXCLUDED_DIR_NAMES:
        return True
    if any(fnmatch.fnmatchcase(dirname, pattern) for pattern in EXCLUDED_DIR_GLOBS):
        return True
    candidate_parts = (*rel_dir_parts, dirname)
    return any(
        candidate_parts[: len(prefix)] == prefix
        for prefix in EXCLUDED_PATH_PREFIXES
    )


def _is_excluded_file(rel_parts: tuple[str, ...], filename: str) -> bool:
    """Return True if a file should be excluded from the exported template."""
    if filename in EXCLUDED_FILENAMES:
        return True
    if any(fnmatch.fnmatchcase(filename, pattern) for pattern in EXCLUDED_FILE_GLOBS):
        return True
    return any(
        rel_parts[: len(prefix)] == prefix
        for prefix in EXCLUDED_PATH_PREFIXES
    )


def _collect_template_entries(
    root: Path,
    out_resolved: Path,
) -> list[tuple[Path, str]]:
    """Walk root without following symlinks and return sorted (path, arcname) pairs."""
    entries: list[tuple[Path, str]] = []

    for dirpath_str, dirnames, filenames in os.walk(root, followlinks=False):
        current_dir = Path(dirpath_str)
        rel_dir = current_dir.relative_to(root)
        rel_dir_parts = () if rel_dir == Path(".") else rel_dir.parts

        kept_dirs: list[str] = []
        for dirname in sorted(dirnames):
            dir_path = current_dir / dirname
            if dir_path.is_symlink():
                continue
            if _is_excluded_dir(rel_dir_parts, dirname):
                continue
            kept_dirs.append(dirname)
        dirnames[:] = kept_dirs

        for filename in sorted(filenames):
            file_path = current_dir / filename
            if file_path.is_symlink():
                continue
            if file_path.resolve() == out_resolved:
                continue
            rel_path = rel_dir / filename if rel_dir != Path(".") else Path(filename)
            if _is_excluded_file(rel_path.parts, filename):
                continue
            entries.append((file_path, rel_path.as_posix()))

    entries.sort(key=lambda item: item[1])
    return entries


def export_template(root_dir: Path, output_path: Path) -> Path:
    """Export a clean vps-forge project template .zip excluding runtime and secret files."""
    root_input = Path(root_dir)
    if not root_input.exists():
        raise FileNotFoundError(f"Project root directory does not exist: {root_input}")
    if not root_input.is_dir():
        raise NotADirectoryError(f"Project root path is not a directory: {root_input}")

    root = root_input.resolve()
    out = Path(output_path).resolve()

    entries = _collect_template_entries(root, out)
    out.parent.mkdir(parents=True, exist_ok=True)

    fd, tmp_name = tempfile.mkstemp(
        prefix=".vps-forge-export-",
        suffix=".tmp",
        dir=out.parent,
    )
    os.close(fd)
    tmp_path = Path(tmp_name)

    try:
        with zipfile.ZipFile(tmp_path, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
            for file_path, arcname in entries:
                zf.write(file_path, arcname=arcname)
        os.replace(tmp_path, out)
    except BaseException:
        if tmp_path.exists():
            tmp_path.unlink()
        raise

    return out


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser for python -m vps_forge.exporter."""
    parser = argparse.ArgumentParser(
        prog="python -m vps_forge.exporter",
        description="Export a clean vps-forge template .zip archive.",
    )
    parser.add_argument(
        "--root",
        "-r",
        type=Path,
        default=None,
        help="Project root directory (default: repository root).",
    )
    parser.add_argument(
        "--output",
        "-o",
        type=Path,
        default=None,
        help="Output .zip archive path (default: <root>/dist/vps-forge-template.zip).",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint for exporting a clean project template archive."""
    args = build_parser().parse_args(argv)
    root_dir = Path(args.root).resolve() if args.root is not None else DEFAULT_ROOT_DIR
    output_path = (
        Path(args.output)
        if args.output is not None
        else root_dir / DEFAULT_OUTPUT_REL
    )

    exported = export_template(root_dir=root_dir, output_path=output_path)
    with zipfile.ZipFile(exported, mode="r") as zf:
        file_count = len(zf.namelist())
    print(f"Exported {file_count} template files to {exported}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
