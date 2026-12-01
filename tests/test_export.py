"""Isolated tests for vps_forge.exporter and Makefile export-template target."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

import pytest

from vps_forge.exporter import export_template

REPO_ROOT = Path(__file__).resolve().parent.parent
SENSITIVE_SENTINEL = b"SENSITIVE_DO_NOT_EXPORT"

EXCLUDED_DIR_PARTS = {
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
    ".agents",
    ".vscode",
    ".idea",
}


def _write_file(path: Path, content: bytes | str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        path.write_bytes(content)
    else:
        path.write_text(content, encoding="utf-8")


def _build_isolated_project(root: Path) -> tuple[Path, set[str]]:
    """Build an isolated synthetic project tree with template & excluded artifacts."""
    template_files: dict[str, str] = {
        "pyproject.toml": '[project]\nname = "vps-forge"\nversion = "0.1.0"\n',
        "Makefile": "export-template:\n\tpython -m vps_forge.exporter\n",
        "README.md": "# vps-forge\n",
        "config.example.yaml": "global:\n  admin_user: ops\nnodes: []\n",
        ".gitignore": "config.yaml\noutput/\nansible/inventory/\n",
        "vps_forge/__init__.py": '__version__ = "0.1.0"\n',
        "vps_forge/cli.py": "# cli placeholder\n",
        "vps_forge/schema.py": "# schema placeholder\n",
        "vps_forge/exporter.py": "# exporter placeholder\n",
        "ansible/ansible.cfg": "[defaults]\ninventory = inventory/hosts.yml\n",
        "ansible/requirements.yml": "collections: []\n",
        "ansible/site.yml": "---\n- hosts: all\n",
        "ansible/roles/preflight/tasks/main.yml": "---\n- debug: msg=ok\n",
        "ansible/roles/modules/caddy_tls/tasks/main.yml": "---\n- debug: msg=caddy\n",
        "tests/test_cli_and_schema.py": "def test_placeholder() -> None:\n    assert True\n",
        "tests/test_export.py": "def test_export_placeholder() -> None:\n    assert True\n",
    }
    for rel, text in template_files.items():
        _write_file(root / rel, text)

    excluded_files = [
        ".venv/pyvenv.cfg",
        ".venv/bin/python",
        "venv/bin/python",
        "config.yaml",
        "nested/config.yaml",
        "ansible/inventory/hosts.yml",
        "ansible/inventory/host_vars/node1.yml",
        "output/node1/credentials.json",
        "output/summary.json",
        ".git/HEAD",
        ".git/config",
        "__pycache__/root.cpython-312.pyc",
        "vps_forge/__pycache__/cli.cpython-312.pyc",
        "tests/__pycache__/test_export.cpython-312.pyc",
        ".pytest_cache/README.md",
        ".ruff_cache/CACHEDIR.TAG",
        ".mypy_cache/3.12/index.json",
        "vps_forge.egg-info/PKG-INFO",
        "vps_forge.egg-info/SOURCES.txt",
        "dist/old-artifact.tar.gz",
        "dist/vps-forge-template.zip",
        "build/lib/vps_forge/cli.py",
        ".agents/teamwork/handoff.md",
        ".vscode/settings.json",
        ".idea/workspace.xml",
        ".DS_Store",
        "vps_forge/.DS_Store",
        "Thumbs.db",
        "foo.pyc",
        "vps_forge/sub.pyc",
        "bar.pyo",
        "vps_forge/sub.pyo",
        "native.pyd",
        "Java$py.class",
        "existing.zip",
        "ansible/nested.zip",
        "stray.egg-info",
    ]
    for rel in excluded_files:
        _write_file(root / rel, SENSITIVE_SENTINEL)

    return root, set(template_files.keys())


def _assert_clean_archive(archive_path: Path, expected_rel_paths: set[str]) -> None:
    """Validate archive integrity, expected template entries, and strict exclusions."""
    assert archive_path.is_file()
    assert zipfile.is_zipfile(archive_path)

    with zipfile.ZipFile(archive_path, mode="r") as zf:
        assert zf.testzip() is None
        names = zf.namelist()
        assert len(names) == len(set(names))
        assert names == sorted(names)

        name_set = set(names)
        assert expected_rel_paths.issubset(name_set)

        for name in names:
            assert "\\" not in name
            assert not name.startswith("/")
            parts = Path(name).parts
            assert ".." not in parts
            assert not any(part in EXCLUDED_DIR_PARTS for part in parts)
            assert not any(part.endswith(".egg-info") for part in parts)
            assert name != "config.yaml"
            assert not name.endswith("/config.yaml")
            assert name != "ansible/inventory"
            assert not name.startswith("ansible/inventory/")
            assert Path(name).name not in {".DS_Store", "Thumbs.db"}
            assert not name.endswith((".pyc", ".pyo", ".pyd", "$py.class", ".zip"))
            assert SENSITIVE_SENTINEL not in zf.read(name)


def test_export_template_includes_template_files_and_excludes_sensitive_artifacts(
    tmp_path: Path,
) -> None:
    project_dir, expected = _build_isolated_project(tmp_path / "project")
    out_zip = tmp_path / "artifacts" / "template.zip"

    result = export_template(project_dir, out_zip)

    assert result == out_zip.resolve()
    _assert_clean_archive(result, expected)

    with zipfile.ZipFile(result, mode="r") as zf:
        assert zf.read("config.example.yaml").decode("utf-8").startswith("global:")


def test_export_template_skips_symlinks(tmp_path: Path) -> None:
    project_dir, expected = _build_isolated_project(tmp_path / "project")
    outside_dir = tmp_path / "outside"
    outside_secret = outside_dir / "secret.txt"
    _write_file(outside_secret, SENSITIVE_SENTINEL)

    try:
        (project_dir / "secret_link.txt").symlink_to(outside_secret)
        (project_dir / "outside_dir_link").symlink_to(outside_dir, target_is_directory=True)
        (project_dir / "broken_link.txt").symlink_to(tmp_path / "does_not_exist.txt")
    except OSError as exc:
        pytest.skip(f"Symlink creation unsupported in this environment: {exc}")

    out_zip = tmp_path / "out.zip"
    export_template(project_dir, out_zip)
    _assert_clean_archive(out_zip, expected)

    with zipfile.ZipFile(out_zip, mode="r") as zf:
        names = set(zf.namelist())
        assert "secret_link.txt" not in names
        assert "broken_link.txt" not in names
        assert not any(n.startswith("outside_dir_link") for n in names)


def test_export_template_self_exclusion_and_idempotent_overwrite(tmp_path: Path) -> None:
    project_dir, expected = _build_isolated_project(tmp_path / "project")

    # 1. Default dist output placed inside root_dir, invoked twice
    dist_zip = project_dir / "dist" / "vps-forge-template.zip"
    first = export_template(project_dir, dist_zip)
    second = export_template(project_dir, dist_zip)
    assert first == second == dist_zip.resolve()
    _assert_clean_archive(second, expected)

    # 2. Output placed directly inside root_dir outside dist/ with a non-.zip filename
    custom_out = project_dir / "custom-bundle.tar"
    custom_out.write_bytes(b"PREEXISTING_ARCHIVE_BYTES")
    export_template(project_dir, custom_out)
    export_template(project_dir, custom_out)

    _assert_clean_archive(custom_out, expected)
    with zipfile.ZipFile(custom_out, mode="r") as zf:
        assert "custom-bundle.tar" not in zf.namelist()


def test_export_template_invalid_root_raises(tmp_path: Path) -> None:
    missing = tmp_path / "missing"
    with pytest.raises(FileNotFoundError):
        export_template(missing, tmp_path / "out.zip")

    regular_file = tmp_path / "file.txt"
    regular_file.write_text("not a dir", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        export_template(regular_file, tmp_path / "out.zip")


def test_exporter_cli_explicit_root_and_output(tmp_path: Path) -> None:
    project_dir, expected = _build_isolated_project(tmp_path / "project")
    out_zip = tmp_path / "cli_out" / "bundle.zip"

    proc = subprocess.run(
        [
            sys.executable,
            "-m",
            "vps_forge.exporter",
            "--root",
            str(project_dir),
            "--output",
            str(out_zip),
        ],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    assert "Exported" in proc.stdout
    _assert_clean_archive(out_zip, expected)


def test_exporter_cli_default_output_and_help(tmp_path: Path) -> None:
    project_dir, expected = _build_isolated_project(tmp_path / "project")

    help_proc = subprocess.run(
        [sys.executable, "-m", "vps_forge.exporter", "--help"],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert help_proc.returncode == 0, help_proc.stderr
    assert "--root" in help_proc.stdout
    assert "--output" in help_proc.stdout

    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    proc = subprocess.run(
        [sys.executable, "-m", "vps_forge.exporter", "--root", str(project_dir)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stderr
    default_zip = project_dir / "dist" / "vps-forge-template.zip"
    _assert_clean_archive(default_zip, expected)


def test_makefile_export_template_target(tmp_path: Path) -> None:
    makefile_text = (REPO_ROOT / "Makefile").read_text(encoding="utf-8")
    assert "export-template:" in makefile_text
    assert "smoke-test:" in makefile_text
    assert "clean:" in makefile_text
    assert "vps_forge.exporter" in makefile_text
    assert ".PHONY:" in makefile_text

    make_bin = shutil.which("make")
    if make_bin is None:
        pytest.skip("GNU make is not available on PATH")

    make_proj = tmp_path / "make_proj"
    _, expected = _build_isolated_project(make_proj)
    shutil.copy2(REPO_ROOT / "Makefile", make_proj / "Makefile")
    shutil.copy2(REPO_ROOT / "vps_forge" / "__init__.py", make_proj / "vps_forge" / "__init__.py")
    shutil.copy2(REPO_ROOT / "vps_forge" / "exporter.py", make_proj / "vps_forge" / "exporter.py")

    proc = subprocess.run(
        [make_bin, "export-template", f"PYTHON={Path(sys.executable).as_posix()}"],
        cwd=make_proj,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    exported_zip = make_proj / "dist" / "vps-forge-template.zip"
    _assert_clean_archive(exported_zip, expected)


def test_makefile_clean_target_preserves_sensitive_and_venv(tmp_path: Path) -> None:
    make_bin = shutil.which("make")
    if make_bin is None:
        pytest.skip("GNU make is not available on PATH")

    make_proj = tmp_path / "clean_proj"
    _build_isolated_project(make_proj)
    _write_file(make_proj / ".venv" / "keep.pyc", b"keep-venv-pyc")
    shutil.copy2(REPO_ROOT / "Makefile", make_proj / "Makefile")

    proc = subprocess.run(
        [make_bin, "clean"],
        cwd=make_proj,
        capture_output=True,
        text=True,
        check=False,
    )

    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert not (make_proj / "dist").exists()
    assert not (make_proj / "build").exists()
    assert not (make_proj / ".pytest_cache").exists()
    assert not (make_proj / ".ruff_cache").exists()
    assert not (make_proj / ".mypy_cache").exists()
    assert not (make_proj / "vps_forge.egg-info").exists()
    assert not (make_proj / "__pycache__").exists()
    assert not (make_proj / "vps_forge" / "__pycache__").exists()
    assert not (make_proj / "foo.pyc").exists()
    assert not (make_proj / "bar.pyo").exists()

    # Sensitive & environment directories must remain untouched
    assert (make_proj / ".venv" / "keep.pyc").is_file()
    assert (make_proj / "config.yaml").is_file()
    assert (make_proj / "output" / "node1" / "credentials.json").is_file()
    assert (make_proj / "ansible" / "inventory" / "hosts.yml").is_file()
