"""Shared opaque-box test helpers, shims, TCP listeners, and live-Docker target utilities."""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import sys
import threading
import time
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

COPY_DIRS = ("vps_forge", "ansible", "scripts", "docker")
COPY_FILES = (
    "config.example.yaml",
    "Makefile",
    "pyproject.toml",
    "README.md",
    ".gitignore",
)
IGNORED_PATTERNS = (
    ".venv",
    "venv",
    ".git",
    "config.yaml",
    "inventory",
    "output",
    "dist",
    "build",
    "*.zip",
    "*.egg-info",
    "__pycache__",
    ".pytest_cache",
    ".ruff_cache",
    ".mypy_cache",
    "*.pyc",
    "*.pyo",
)

PROXY_ENV_KEYS = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)


def find_real_ansible_playbook() -> str | None:
    """Locate real ansible-playbook binary (preferring same venv bin dir as sys.executable)."""
    candidate = Path(sys.executable).parent / "ansible-playbook"
    if candidate.is_file():
        return str(candidate)
    resolved_candidate = Path(sys.executable).resolve().parent / "ansible-playbook"
    if resolved_candidate.is_file():
        return str(resolved_candidate)
    return shutil.which("ansible-playbook")


def _start_bg_tcp_server() -> tuple[int, socket.socket, threading.Event, threading.Thread]:
    """Start a background 127.0.0.1:0 TCP listener and return (port, sock, stop_event, thread)."""
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind(("127.0.0.1", 0))
    srv.listen(16)
    srv.settimeout(0.2)
    port = srv.getsockname()[1]
    stop_event = threading.Event()

    def _accept_loop() -> None:
        while not stop_event.is_set():
            try:
                conn, _ = srv.accept()
                conn.close()
            except TimeoutError:
                continue
            except OSError:
                break

    thread = threading.Thread(target=_accept_loop, daemon=True)
    thread.start()
    return port, srv, stop_event, thread


def _stop_bg_tcp_server(
    srv: socket.socket,
    stop_event: threading.Event,
    thread: threading.Thread,
) -> None:
    stop_event.set()
    try:
        srv.close()
    except OSError:
        pass
    thread.join(timeout=1.0)


@contextmanager
def ephemeral_tcp_server() -> Iterator[int]:
    """Bind an ephemeral 127.0.0.1:0 TCP listener that accepts and closes connections."""
    port, srv, stop_event, thread = _start_bg_tcp_server()
    try:
        yield port
    finally:
        _stop_bg_tcp_server(srv, stop_event, thread)


def closed_tcp_port() -> int:
    """Return an unused localhost TCP port that immediately refuses connections."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    return port


def _write_executable(path: Path, content: str) -> None:
    path.write_text(content, encoding="utf-8")
    os.chmod(path, 0o755)
    if sys.platform == "win32":
        cmd_path = path.with_suffix(".cmd")
        cmd_path.write_text(
            f'@echo off\r\n"{sys.executable}" "{path}" %*\r\n',
            encoding="utf-8",
        )


def _ignore_copy(_src: str, names: list[str]) -> set[str]:
    ignored: set[str] = set()
    for name in names:
        if name in {
            ".venv",
            "venv",
            ".git",
            "config.yaml",
            "inventory",
            "output",
            "dist",
            "build",
            "__pycache__",
            ".pytest_cache",
            ".ruff_cache",
            ".mypy_cache",
        } or name.endswith((".zip", ".egg-info", ".pyc", ".pyo")):
            ignored.add(name)
    return ignored


@dataclass
class ShimBin:
    """Controls PATH shims for offline opaque-box testing."""

    bin_dir: Path
    trace_dir: Path
    env_overrides: dict[str, str] = field(default_factory=dict)
    _bg_servers: list[tuple[socket.socket, threading.Event, threading.Thread]] = field(
        default_factory=list,
        repr=False,
    )

    def read_ansible_calls(self) -> list[dict[str, Any]]:
        log_file = self.trace_dir / "ansible_calls.jsonl"
        if not log_file.exists():
            return []
        return [
            json.loads(line)
            for line in log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def read_ssh_calls(self) -> list[dict[str, Any]]:
        log_file = self.trace_dir / "ssh_calls.jsonl"
        if not log_file.exists():
            return []
        return [
            json.loads(line)
            for line in log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def read_docker_calls(self) -> list[dict[str, Any]]:
        log_file = self.trace_dir / "docker_calls.jsonl"
        if not log_file.exists():
            return []
        return [
            json.loads(line)
            for line in log_file.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    def clear_traces(self) -> None:
        for name in (
            "ansible_calls.jsonl",
            "ssh_calls.jsonl",
            "docker_calls.jsonl",
            "ansible_count.txt",
            "ssh_count.txt",
            "docker_container_name.txt",
        ):
            p = self.trace_dir / name
            if p.exists():
                p.unlink()

    def close(self) -> None:
        """Stop any background TCP listeners started by shims."""
        while self._bg_servers:
            srv, stop_event, thread = self._bg_servers.pop()
            _stop_bg_tcp_server(srv, stop_event, thread)

    def enable_docker_shim(self) -> None:
        """Install offline docker shim binary into bin_dir without requiring script env coupling."""
        if "SHIM_DOCKER_SSH_PORT" not in self.env_overrides:
            port, srv, stop_event, thread = _start_bg_tcp_server()
            self._bg_servers.append((srv, stop_event, thread))
            self.env_overrides["SHIM_DOCKER_SSH_PORT"] = str(port)

        docker_script = f"""#!{sys.executable}
import json
import os
import sys
from pathlib import Path

trace_dir = Path(os.environ["SHIM_TRACE_DIR"])
trace_dir.mkdir(parents=True, exist_ok=True)
argv = sys.argv[1:]
with (trace_dir / "docker_calls.jsonl").open("a", encoding="utf-8") as fh:
    fh.write(json.dumps({{"argv": argv, "cwd": os.getcwd()}}) + "\\n")

fail_sub = os.environ.get("SHIM_DOCKER_FAIL_CMD", "")
if fail_sub and any(fail_sub == a for a in argv):
    sys.stderr.write(f"shim docker simulated failure on {{fail_sub}}\\n")
    raise SystemExit(1)

unhealthy = os.environ.get("SHIM_DOCKER_UNHEALTHY") == "1"
ssh_port = os.environ.get("SHIM_DOCKER_SSH_PORT", "2222")
cname_file = trace_dir / "docker_container_name.txt"
cname = cname_file.read_text(encoding="utf-8").strip() if cname_file.exists() else "vps-forge-smoke"

if argv == ["--version"]:
    print("Docker version 27.0.0, build shim")
    raise SystemExit(0)
if argv[:1] == ["info"]:
    print("Server Version: 27.0.0")
    raise SystemExit(0)
if argv[:2] == ["compose", "version"]:
    print("Docker Compose version v2.29.0")
    raise SystemExit(0)
if argv[:1] == ["build"]:
    print("Successfully built 0123456789ab")
    raise SystemExit(0)
if argv[:1] == ["run"]:
    for i, arg in enumerate(argv):
        if arg == "--name" and i + 1 < len(argv):
            cname = argv[i + 1]
            cname_file.write_text(cname, encoding="utf-8")
            break
        if arg.startswith("--name="):
            cname = arg.split("=", 1)[1]
            cname_file.write_text(cname, encoding="utf-8")
            break
    print("0123456789abcdef" * 4)
    raise SystemExit(0)
if argv[:1] == ["port"]:
    if len(argv) >= 3:
        req = argv[2].split("/", 1)[0]
        if req == "22":
            print(f"127.0.0.1:{{ssh_port}}")
        else:
            print(f"127.0.0.1:{{req}}")
    else:
        print(f"22/tcp -> 127.0.0.1:{{ssh_port}}")
    raise SystemExit(0)
if argv[:1] == ["inspect"] or ("inspect" in argv and argv[:1] != ["compose"]):
    fmt = ""
    for i, a in enumerate(argv):
        if a in ("--format", "-f") and i + 1 < len(argv):
            fmt = argv[i + 1]
            break
        if a.startswith("--format="):
            fmt = a.split("=", 1)[1]
            break
    status = "exited" if unhealthy else "running"
    health = "unhealthy" if unhealthy else "healthy"
    running_str = "false" if unhealthy else "true"
    inspect_obj = {{
        "Id": "0123456789abcdef" * 4,
        "Name": f"/{{cname}}",
        "State": {{
            "Status": status,
            "Running": not unhealthy,
            "Health": {{"Status": health}},
        }},
        "NetworkSettings": {{
            "Ports": {{
                "22/tcp": [{{"HostIp": "127.0.0.1", "HostPort": ssh_port}}],
            }},
        }},
    }}
    if fmt:
        if "Health.Status" in fmt or ".State.Health" in fmt:
            print(health)
        elif ".State.Status" in fmt:
            print(status)
        elif ".State.Running" in fmt:
            print(running_str)
        elif "HostPort" in fmt:
            print(ssh_port)
        elif ".NetworkSettings.Ports" in fmt:
            if "json" in fmt:
                print(json.dumps(inspect_obj["NetworkSettings"]["Ports"]))
            else:
                print(f"map[22/tcp:[map[HostIp:127.0.0.1 HostPort:{{ssh_port}}]]]")
        elif ".Name" in fmt:
            print(f"/{{cname}}")
        elif "json" in fmt:
            print(json.dumps(inspect_obj))
        else:
            print("")
    else:
        print(json.dumps([inspect_obj]))
    raise SystemExit(1 if unhealthy and os.environ.get("SHIM_DOCKER_INSPECT_RC1") == "1" else 0)
if "ps" in argv:
    if "--services" in argv:
        print("smoke")
        raise SystemExit(0)
    fmt = ""
    for i, a in enumerate(argv):
        if a in ("--format", "-f") and i + 1 < len(argv):
            fmt = argv[i + 1]
            break
        if a.startswith("--format="):
            fmt = a.split("=", 1)[1]
            break
    state = "exited" if unhealthy else "running"
    status_txt = "Exited (1) 5 seconds ago (unhealthy)" if unhealthy else "Up 10 seconds (healthy)"
    if fmt and "|" in fmt:
        print(f"{{cname}}|{{state}}|{{status_txt}}")
    elif fmt and ".Names" in fmt:
        print(cname)
    elif unhealthy:
        print(f"{{cname}}\\tExited (1) 5 seconds ago\\tunhealthy")
    else:
        print(f"{{cname}}\\tUp 10 seconds (healthy)\\thealthy")
    raise SystemExit(0)
if "exec" in argv:
    if unhealthy and any(k in " ".join(argv) for k in ("healthz", "sing-box", "curl", "wget")):
        sys.stderr.write("container unhealthy\\n")
        raise SystemExit(1)
    print("OK")
    raise SystemExit(0)
raise SystemExit(0)
"""
        _write_executable(self.bin_dir / "docker", docker_script)


@dataclass
class IsolatedWorkspace:
    """Isolated copy of the vps-forge project inside tmp_path."""

    root: Path
    home: Path
    keys_dir: Path
    tmp_path: Path
    priv_key: Path
    pub_key: Path
    env: dict[str, str]
    shim: ShimBin | None = None

    def make_keypair(
        self,
        name: str = "id_ed25519",
        subdir: str = "",
        mode: int = 0o600,
    ) -> tuple[Path, Path]:
        target_dir = self.keys_dir / subdir if subdir else self.keys_dir
        target_dir.mkdir(parents=True, exist_ok=True)
        priv = target_dir / name
        pub = target_dir / f"{name}.pub"
        priv.write_text(f"PRIVATE_KEY_{subdir}_{name}\n", encoding="utf-8")
        pub.write_text(
            f"ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest {name}@vps-forge\n",
            encoding="utf-8",
        )
        os.chmod(priv, mode)
        os.chmod(pub, 0o644)
        return priv, pub

    def write_config(self, data: dict[str, Any] | str, filename: str = "config.yaml") -> Path:
        cfg_path = self.root / filename
        cfg_path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(data, str):
            cfg_path.write_text(data, encoding="utf-8")
        else:
            cfg_path.write_text(yaml.safe_dump(data, sort_keys=False), encoding="utf-8")
        return cfg_path

    def base_node(
        self,
        name: str = "node-1",
        host: str = "127.0.0.1",
        initial_ssh_port: int = 2222,
        target_ssh_port: int = 2222,
        modules: list[str] | None = None,
        allow_ports: list[dict[str, Any]] | None = None,
        priv_key: Path | None = None,
        pub_key: Path | None = None,
        **extra: Any,
    ) -> dict[str, Any]:
        node: dict[str, Any] = {
            "name": name,
            "role": extra.pop("role", "general"),
            "host": host,
            "initial_ssh_port": initial_ssh_port,
            "target_ssh_port": target_ssh_port,
            "initial_user": extra.pop("initial_user", "root"),
            "ssh_private_key": str(priv_key or self.priv_key),
            "ssh_public_key": str(pub_key or self.pub_key),
            "allow_ports": allow_ports if allow_ports is not None else [],
            "modules": modules if modules is not None else ["docker_base"],
        }
        node.update(extra)
        return node

    def base_config(
        self,
        nodes: list[dict[str, Any]] | None = None,
        global_overrides: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        g = {
            "admin_user": "ops",
            "timezone": "UTC",
            "enable_bbr": True,
            "swap_size_mb": 2048,
            "rollback_timeout_sec": 180,
        }
        if global_overrides:
            g.update(global_overrides)
        return {
            "global": g,
            "nodes": nodes if nodes is not None else [self.base_node()],
        }

    def merged_env(self, extra_env: dict[str, str] | None = None) -> dict[str, str]:
        env = self.env.copy()
        if self.shim is not None:
            env.update(self.shim.env_overrides)
        if extra_env:
            env.update(extra_env)
        return env

    def run_cli(
        self,
        args: list[str],
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
        timeout: int = 60,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "vps_forge.cli", *args],
            cwd=cwd or self.root,
            env=self.merged_env(extra_env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def run_exporter(
        self,
        args: list[str],
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
        timeout: int = 60,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "vps_forge.exporter", *args],
            cwd=cwd or self.root,
            env=self.merged_env(extra_env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def run_smoke(
        self,
        args: list[str],
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, str(self.root / "scripts" / "smoke_test.py"), *args],
            cwd=cwd or self.root,
            env=self.merged_env(extra_env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def run_ansible(
        self,
        args: list[str],
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
        use_shim: bool = False,
        timeout: int = 120,
    ) -> subprocess.CompletedProcess[str]:
        if use_shim:
            exe = "ansible-playbook"
        else:
            exe = find_real_ansible_playbook() or "ansible-playbook"
        return subprocess.run(
            [exe, *args],
            cwd=cwd or self.root,
            env=self.merged_env(extra_env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def run_make(
        self,
        target: str,
        make_vars: dict[str, str] | None = None,
        extra_env: dict[str, str] | None = None,
        cwd: Path | None = None,
        use_shim_vps_forge: bool = False,
        timeout: int = 90,
    ) -> subprocess.CompletedProcess[str]:
        real_ansible = find_real_ansible_playbook() or "ansible-playbook"
        cmd = [
            "make",
            "-C",
            str(cwd or self.root),
            target,
            f"PYTHON={sys.executable}",
            f"VENV_PY={sys.executable}",
            f"ANSIBLE_PLAYBOOK={real_ansible}",
        ]
        if not use_shim_vps_forge:
            cmd.append(f"VPS_FORGE={sys.executable} -m vps_forge.cli")
        else:
            cmd.append("VPS_FORGE=vps-forge")
        if make_vars:
            for k, v in make_vars.items():
                cmd.append(f"{k}={v}")
        return subprocess.run(
            cmd,
            env=self.merged_env(extra_env),
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def render_role_templates(
        self,
        role_name: str,
        node_name: str,
        inv_path: Path | None = None,
    ) -> dict[str, str]:
        """Render all .j2 templates of a module role using real ansible-playbook."""
        role_dir = self.root / "ansible" / "roles" / "modules" / role_name
        templates_dir = role_dir / "templates"
        if not templates_dir.is_dir():
            pytest.fail(f"Role templates directory missing: {templates_dir}")

        j2_files = sorted(templates_dir.rglob("*.j2"))
        if not j2_files:
            pytest.fail(f"No .j2 templates found under {templates_dir}")

        out_dir = self.tmp_path / "rendered" / role_name / node_name
        out_dir.mkdir(parents=True, exist_ok=True)

        vars_files: list[str] = []
        for candidate in (
            role_dir / "defaults" / "main.yml",
            role_dir / "vars" / "main.yml",
        ):
            if candidate.is_file():
                vars_files.append(str(candidate))

        tasks = []
        for tpath in j2_files:
            rel = tpath.relative_to(templates_dir)
            dest_name = rel.as_posix()[:-3]
            dest_path = out_dir / dest_name
            dest_path.parent.mkdir(parents=True, exist_ok=True)
            tasks.append(
                {
                    "name": f"Render {rel.as_posix()}",
                    "ansible.builtin.template": {
                        "src": str(tpath),
                        "dest": str(dest_path),
                    },
                }
            )

        play: dict[str, Any] = {
            "name": f"Render templates for {role_name}",
            "hosts": node_name,
            "connection": "local",
            "become": False,
            "gather_facts": False,
            "tasks": tasks,
        }
        if vars_files:
            play["vars_files"] = vars_files

        pb_path = self.tmp_path / f"render_{role_name}_{node_name}.yml"
        pb_path.write_text(yaml.safe_dump([play], sort_keys=False), encoding="utf-8")

        inventory = inv_path or (self.root / "ansible" / "inventory" / "hosts.yml")
        res = self.run_ansible(
            ["-i", str(inventory), str(pb_path), "-c", "local"],
            use_shim=False,
        )
        assert res.returncode == 0, (
            f"Template rendering failed for {role_name}/{node_name}:\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )

        rendered: dict[str, str] = {}
        for fpath in sorted(out_dir.rglob("*")):
            if fpath.is_file():
                rendered[fpath.relative_to(out_dir).as_posix()] = fpath.read_text(
                    encoding="utf-8"
                )
        return rendered


_LIVE_DOCKER_DOCKERFILE = """\
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends \\
    openssh-server sudo python3 curl ca-certificates docker.io docker-compose-v2 iproute2 \\
    && rm -rf /var/lib/apt/lists/* \\
    && mkdir -p /var/run/sshd /root/.ssh && chmod 700 /root/.ssh \\
    && sed -i 's/^#\\?PermitRootLogin.*/PermitRootLogin prohibit-password/' /etc/ssh/sshd_config \\
    && sed -i 's/^#\\?PubkeyAuthentication.*/PubkeyAuthentication yes/' /etc/ssh/sshd_config
COPY entrypoint.sh /usr/local/bin/e2e-entrypoint.sh
RUN chmod +x /usr/local/bin/e2e-entrypoint.sh
EXPOSE 22
ENTRYPOINT ["/usr/local/bin/e2e-entrypoint.sh"]
"""

_LIVE_DOCKER_ENTRYPOINT = """\
#!/usr/bin/env bash
set -euo pipefail
ssh-keygen -A >/dev/null 2>&1 || true
/usr/sbin/sshd
dockerd --host=unix:///var/run/docker.sock --storage-driver=vfs >/var/log/dockerd.log 2>&1 &
exec sleep infinity
"""


@dataclass
class LiveDockerTarget:
    """Ephemeral privileged DinD + SSH Ubuntu container for live module E2E tests."""

    container_id: str
    ssh_port: int
    priv_key: Path
    pub_key: Path
    workspace: IsolatedWorkspace

    def exec(self, cmd: list[str], timeout: int = 30) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            ["docker", "exec", self.container_id, *cmd],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=timeout,
            check=False,
        )

    def http_get(self, url: str, timeout: int = 10, retries_sec: float = 5.0) -> tuple[int, str]:
        py = (
            "import time, urllib.request, urllib.error, sys\n"
            f"url = {url!r}\n"
            f"deadline = time.monotonic() + {retries_sec!r}\n"
            "while True:\n"
            "    try:\n"
            f"        with urllib.request.urlopen(url, timeout={timeout}) as r:\n"
            "            sys.stdout.write(f'{r.status}\\n' + r.read().decode('utf-8', 'replace'))\n"
            "            break\n"
            "    except urllib.error.HTTPError as e:\n"
            "        sys.stdout.write(f'{e.code}\\n' + e.read().decode('utf-8', 'replace'))\n"
            "        break\n"
            "    except (urllib.error.URLError, ConnectionError, OSError) as e:\n"
            "        if time.monotonic() >= deadline:\n"
            "            sys.stderr.write(f'{type(e).__name__}: {e}\\n')\n"
            "            sys.exit(1)\n"
            "        time.sleep(0.3)\n"
        )
        res = self.exec(["python3", "-c", py], timeout=timeout + int(retries_sec) + 10)
        assert res.returncode == 0, f"http_get failed for {url}: {res.stdout}\n{res.stderr}"
        lines = res.stdout.split("\n", 1)
        code = int(lines[0].strip())
        body = lines[1] if len(lines) > 1 else ""
        return code, body

    def write_node_config(
        self,
        modules: list[str],
        name: str = "live-node",
        **node_kwargs: Any,
    ) -> Path:
        node = self.workspace.base_node(
            name=name,
            host="127.0.0.1",
            initial_ssh_port=self.ssh_port,
            target_ssh_port=self.ssh_port,
            initial_user="root",
            priv_key=self.priv_key,
            pub_key=self.pub_key,
            modules=modules,
            **node_kwargs,
        )
        return self.workspace.write_config(self.workspace.base_config(nodes=[node]))


_LIVE_DOCKER_MODULE_IMAGES: tuple[str, ...] = (
    "caddy:2-alpine",
    "ghcr.io/sagernet/sing-box:v1.10.7",
    "prom/node-exporter:v1.8.2",
    "python:3.12-alpine",
)


def _live_docker_cache_dir() -> Path:
    """Resolve real user cache dir even when HOME is redirected in IsolatedWorkspace."""
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir) / ".cache" / "vps-forge-smoke"
    except (ImportError, KeyError, AttributeError):
        return Path.home() / ".cache" / "vps-forge-smoke"


def _preload_live_docker_images(
    container_id: str,
    images: tuple[str, ...] = _LIVE_DOCKER_MODULE_IMAGES,
) -> None:
    """Preload cached module images into the DinD target when available."""
    cache_dir = _live_docker_cache_dir()
    tar_path = cache_dir / "images.tar"
    manifest_path = cache_dir / "images.manifest"
    manifest_text = "\n".join(images) + "\n"

    cache_hit = False
    try:
        cache_hit = (
            tar_path.is_file()
            and tar_path.stat().st_size > 0
            and manifest_path.is_file()
            and manifest_path.read_text(encoding="utf-8") == manifest_text
        )
    except (OSError, UnicodeError):
        cache_hit = False

    if cache_hit:
        try:
            with tar_path.open("rb") as fh:
                load_proc = subprocess.run(
                    ["docker", "exec", "-i", container_id, "docker", "load"],
                    stdin=fh,
                    capture_output=True,
                    timeout=180,
                    check=False,
                )
            if load_proc.returncode == 0:
                return
        except (OSError, subprocess.TimeoutExpired):
            pass

    available: list[str] = []
    for image in images:
        try:
            insp = subprocess.run(
                ["docker", "image", "inspect", image],
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if insp.returncode == 0:
                available.append(image)
        except (OSError, subprocess.TimeoutExpired):
            continue

    if not available:
        return

    if len(available) == len(images):
        tmp_tar = cache_dir / f"images.{os.getpid()}.tmp.tar"
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
            save_res = subprocess.run(
                ["docker", "save", "-o", str(tmp_tar), *available],
                capture_output=True,
                timeout=180,
                check=False,
            )
            if save_res.returncode == 0 and tmp_tar.is_file():
                tmp_tar.replace(tar_path)
                manifest_path.write_text(manifest_text, encoding="utf-8")
                with tar_path.open("rb") as fh:
                    load_proc = subprocess.run(
                        ["docker", "exec", "-i", container_id, "docker", "load"],
                        stdin=fh,
                        capture_output=True,
                        timeout=180,
                        check=False,
                    )
                if load_proc.returncode == 0:
                    return
        except (OSError, subprocess.TimeoutExpired):
            pass
        finally:
            tmp_tar.unlink(missing_ok=True)

    save_proc: subprocess.Popen[bytes] | None = None
    try:
        save_proc = subprocess.Popen(
            ["docker", "save", *available],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
        )
        subprocess.run(
            ["docker", "exec", "-i", container_id, "docker", "load"],
            stdin=save_proc.stdout,
            capture_output=True,
            timeout=180,
            check=False,
        )
        if save_proc.stdout is not None:
            save_proc.stdout.close()
        save_proc.wait(timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        if save_proc is not None:
            if save_proc.stdout is not None:
                save_proc.stdout.close()
            save_proc.kill()
            try:
                save_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass


@contextmanager
def launch_live_docker_target(ws: IsolatedWorkspace) -> Iterator[LiveDockerTarget]:
    """Build/start an ephemeral Ubuntu+SSH+DinD container and guarantee cleanup."""
    build_dir = ws.tmp_path / "live_docker_ctx"
    build_dir.mkdir(parents=True, exist_ok=True)
    (build_dir / "Dockerfile").write_text(_LIVE_DOCKER_DOCKERFILE, encoding="utf-8")
    (build_dir / "entrypoint.sh").write_text(_LIVE_DOCKER_ENTRYPOINT, encoding="utf-8")

    image_tag = "vps-forge-e2e-dind:ubuntu24"
    inspect_img = subprocess.run(
        ["docker", "image", "inspect", image_tag],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    if inspect_img.returncode != 0:
        build_res = subprocess.run(
            ["docker", "build", "-t", image_tag, str(build_dir)],
            capture_output=True,
            text=True,
            timeout=900,
            check=False,
        )
        assert build_res.returncode == 0, (
            f"Failed to build live Docker target image:\n{build_res.stdout}\n{build_res.stderr}"
        )

    live_key_dir = ws.keys_dir / "live"
    live_key_dir.mkdir(parents=True, exist_ok=True)
    priv_key = live_key_dir / "live_ed25519"
    pub_key = live_key_dir / "live_ed25519.pub"
    if not priv_key.exists():
        kg = subprocess.run(
            ["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(priv_key)],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert kg.returncode == 0, f"ssh-keygen failed: {kg.stdout}\n{kg.stderr}"
    os.chmod(priv_key, 0o600)
    os.chmod(pub_key, 0o644)
    cname = f"vps-forge-e2e-{os.getpid()}-{int(time.time() * 1000) % 100000}"
    cid = ""
    try:
        run_res = subprocess.run(
            [
                "docker",
                "run",
                "-d",
                "--privileged",
                "--name",
                cname,
                "-p",
                "127.0.0.1::22",
                image_tag,
            ],
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert run_res.returncode == 0, f"docker run failed:\n{run_res.stdout}\n{run_res.stderr}"
        cid = run_res.stdout.strip() or cname

        cp_res = subprocess.run(
            ["docker", "cp", str(pub_key), f"{cid}:/root/.ssh/authorized_keys"],
            capture_output=True,
            text=True,
            timeout=30,
            check=False,
        )
        assert cp_res.returncode == 0, cp_res.stderr
        subprocess.run(
            [
                "docker",
                "exec",
                cid,
                "bash",
                "-c",
                "chown root:root /root/.ssh/authorized_keys && chmod 600 /root/.ssh/authorized_keys",
            ],
            capture_output=True,
            text=True,
            timeout=15,
            check=True,
        )

        port_res = subprocess.run(
            ["docker", "port", cid, "22/tcp"],
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert port_res.returncode == 0, port_res.stderr
        mapped_port = int(port_res.stdout.strip().splitlines()[0].rsplit(":", 1)[1])

        deadline = time.monotonic() + 90.0
        ready = False
        while time.monotonic() < deadline:
            try:
                d_chk = subprocess.run(
                    ["docker", "exec", cid, "docker", "info"],
                    capture_output=True,
                    text=True,
                    timeout=20,
                    check=False,
                )
                ssh_chk = subprocess.run(
                    [
                        "ssh",
                        "-o",
                        "BatchMode=yes",
                        "-o",
                        "StrictHostKeyChecking=no",
                        "-o",
                        "UserKnownHostsFile=/dev/null",
                        "-o",
                        "ConnectTimeout=5",
                        "-i",
                        str(priv_key),
                        "-p",
                        str(mapped_port),
                        "root@127.0.0.1",
                        "echo READY",
                    ],
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if d_chk.returncode == 0 and ssh_chk.returncode == 0 and "READY" in ssh_chk.stdout:
                    ready = True
                    break
            except subprocess.TimeoutExpired:
                pass
            time.sleep(1.0)
        assert ready, f"Live Docker target {cid} did not become SSH+dockerd ready within 90s"

        _preload_live_docker_images(cid)

        yield LiveDockerTarget(
            container_id=cid,
            ssh_port=mapped_port,
            priv_key=priv_key,
            pub_key=pub_key,
            workspace=ws,
        )
    finally:
        if cid:
            subprocess.run(
                ["docker", "rm", "-f", cid],
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
