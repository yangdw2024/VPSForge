"""Stage 3 local container smoke-test harness for vps-forge."""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
DEFAULT_IMAGE_TAG = "vps-forge-smoke:latest"
DEFAULT_TIMEOUT_SEC = 120
DEFAULT_BUILD_TIMEOUT_SEC = 1800
_ORIG_SUBPROCESS_RUN = subprocess.run
SMOKE_NODE_NAME = "smoke-node"
SMOKE_MODULE_IMAGES: tuple[str, ...] = (
    "caddy:2-alpine",
    "ghcr.io/sagernet/sing-box:v1.10.7",
    "prom/node-exporter:v1.8.2",
    "python:3.12-alpine",
)
PROXY_ENV_KEYS: tuple[str, ...] = (
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
    "no_proxy",
)

_ANSI_RE = re.compile(r"\x1b\[[0-9;]*[A-Za-z]")
_PLAY_RECAP_LINE_RE = re.compile(
    r"^(?P<host>\S+)\s*:\s*ok=(?P<ok>\d+)\s+changed=(?P<changed>\d+)\s+"
    r"unreachable=(?P<unreachable>\d+)\s+failed=(?P<failed>\d+)"
)

_INNER_HEALTH_PROBE_PY = """
import json
import socket
import ssl
import subprocess
import sys
import urllib.request

ps = subprocess.run(
    ["docker", "ps", "-a", "--format", "{{.Names}}|{{.State}}|{{.Status}}"],
    capture_output=True,
    text=True,
    check=False,
)
if ps.returncode != 0:
    sys.stderr.write(f"inner docker ps failed: {ps.stderr}\\n")
    raise SystemExit(1)

expected = {
    "vps-forge-caddy",
    "vps-forge-proxy",
    "vps-forge-monitor",
    "vps-forge-monitor-health",
}
found = {}
for line in ps.stdout.splitlines():
    line = line.strip()
    if not line:
        continue
    name, state, status = (line.split("|", 2) + ["", ""])[:3]
    found[name] = (state.strip(), status.strip())

missing = sorted(expected - set(found))
if missing:
    sys.stderr.write(f"missing inner containers: {missing}; found={found}\\n")
    raise SystemExit(1)

for name in sorted(expected):
    state, status = found[name]
    low = status.lower()
    if state != "running" or any(bad in low for bad in ("unhealthy", "restarting", "dead", "exited")):
        sys.stderr.write(f"unhealthy inner container {name}: state={state}, status={status}\\n")
        raise SystemExit(1)

with urllib.request.urlopen("http://127.0.0.1:9101/healthz", timeout=8) as resp:
    if resp.status != 200:
        raise SystemExit(f"/healthz status={resp.status}")
    health_payload = json.loads(resp.read().decode("utf-8"))
    if health_payload.get("status") != "ok":
        raise SystemExit(f"unexpected /healthz payload: {health_payload}")

with urllib.request.urlopen("http://127.0.0.1:9100/metrics", timeout=8) as resp:
    if resp.status != 200:
        raise SystemExit(f"/metrics status={resp.status}")
    metrics_body = resp.read().decode("utf-8", errors="replace")
    if "node_" not in metrics_body:
        raise SystemExit("/metrics missing node_ exporter metrics")

ssl_ctx = ssl._create_unverified_context()
with urllib.request.urlopen("https://localhost:443/", timeout=8, context=ssl_ctx) as resp:
    if resp.status != 200:
        raise SystemExit(f"caddy https status={resp.status}")

for port in (10808, 10443):
    with socket.create_connection(("127.0.0.1", port), timeout=5):
        pass

singbox_check = subprocess.run(
    [
        "docker",
        "exec",
        "vps-forge-proxy",
        "sing-box",
        "check",
        "-c",
        "/etc/sing-box/config.json",
    ],
    capture_output=True,
    text=True,
    check=False,
)
if singbox_check.returncode != 0:
    sys.stderr.write(f"sing-box config check failed: {singbox_check.stderr}\\n")
    raise SystemExit(1)

print("INNER_HEALTH_OK")
""".strip()


class SmokeTestError(RuntimeError):
    """Operational failure raised during smoke-test execution."""


@dataclass(frozen=True)
class NetworkSnapshot:
    """Host network state snapshot for zero-mutation verification."""

    proxy_env: dict[str, str | None]
    resolv_conf: str
    ip_route: str


def strip_ansi(text: str) -> str:
    """Remove ANSI escape sequences from command output."""
    return _ANSI_RE.sub("", text)


def parse_play_recap(output: str) -> dict[str, dict[str, int]]:
    """Parse Ansible PLAY RECAP host counters from playbook output."""
    cleaned = strip_ansi(output)
    lines = cleaned.splitlines()
    recap_idx = -1
    for idx, line in enumerate(lines):
        if line.strip().startswith("PLAY RECAP"):
            recap_idx = idx
    if recap_idx < 0:
        return {}

    parsed: dict[str, dict[str, int]] = {}
    for line in lines[recap_idx + 1 :]:
        stripped = line.strip()
        if not stripped:
            if parsed:
                break
            continue
        match = _PLAY_RECAP_LINE_RE.match(stripped)
        if not match:
            if parsed:
                break
            continue
        parsed[match.group("host")] = {
            "ok": int(match.group("ok")),
            "changed": int(match.group("changed")),
            "unreachable": int(match.group("unreachable")),
            "failed": int(match.group("failed")),
        }
    return parsed


def capture_network_snapshot() -> NetworkSnapshot:
    """Capture current host proxy env vars, /etc/resolv.conf, and ip route."""
    proxy_env = {k: os.environ.get(k) for k in PROXY_ENV_KEYS}
    resolv_path = Path("/etc/resolv.conf")
    resolv_conf = resolv_path.read_text(encoding="utf-8") if resolv_path.is_file() else ""
    ip_route = ""
    if shutil.which("ip") is not None:
        res = subprocess.run(
            ["ip", "route"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
        if res.returncode == 0:
            ip_route = res.stdout.strip()
    return NetworkSnapshot(
        proxy_env=proxy_env,
        resolv_conf=resolv_conf,
        ip_route=ip_route,
    )


def _normalize_ip_route(ip_route: str) -> list[str]:
    """Normalize ip route output, ignoring kernel linkdown state flips on docker bridges."""
    lines: list[str] = []
    for raw_line in ip_route.splitlines():
        line = " ".join(raw_line.split())
        if not line:
            continue
        if (" dev docker0 " in f" {line} " or " dev br-" in f" {line} ") and line.endswith(
            " linkdown"
        ):
            line = line[: -len(" linkdown")]
        lines.append(line)
    return lines


def verify_network_unchanged(before: NetworkSnapshot, after: NetworkSnapshot) -> None:
    """Ensure host proxy env vars, /etc/resolv.conf, and routing table did not change."""
    if before.proxy_env != after.proxy_env:
        raise SmokeTestError(
            f"Host proxy environment mutated: before={before.proxy_env} after={after.proxy_env}"
        )
    if before.resolv_conf != after.resolv_conf:
        raise SmokeTestError("Host /etc/resolv.conf mutated during smoke test")
    if _normalize_ip_route(before.ip_route) != _normalize_ip_route(after.ip_route):
        raise SmokeTestError(
            "Host routing table (ip route) mutated during smoke test:\n"
            f"before:\n{before.ip_route}\nafter:\n{after.ip_route}"
        )


def _terminate_popen(proc: subprocess.Popen[str]) -> None:
    """Terminate a timed-out subprocess (and its POSIX process group) cleanly."""
    if proc.poll() is not None:
        return
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGTERM)
        except ProcessLookupError:
            return
        except OSError:
            proc.terminate()
    else:
        proc.terminate()
    try:
        proc.wait(timeout=5)
        return
    except subprocess.TimeoutExpired:
        pass
    if os.name == "posix":
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except ProcessLookupError:
            return
        except OSError:
            proc.kill()
    else:
        proc.kill()
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass


def _run_cmd(
    cmd: list[str],
    *,
    cwd: Path | None = None,
    env: dict[str, str] | None = None,
    input_text: str | None = None,
    timeout: int = 300,
    stream_output: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Execute a subprocess safely and optionally stream its output."""
    if stream_output and input_text is None and subprocess.run is _ORIG_SUBPROCESS_RUN:
        popen_kwargs: dict[str, Any] = {
            "cwd": str(cwd) if cwd else None,
            "env": env,
            "stdout": subprocess.PIPE,
            "stderr": subprocess.PIPE,
            "text": True,
            "encoding": "utf-8",
            "errors": "replace",
        }
        if os.name == "posix":
            popen_kwargs["start_new_session"] = True
        proc = subprocess.Popen(cmd, **popen_kwargs)
        stdout_chunks: list[str] = []
        stderr_chunks: list[str] = []

        def _pump(pipe: Any, sink: Any, chunks: list[str]) -> None:
            if pipe is None:
                return
            try:
                for line in iter(pipe.readline, ""):
                    chunks.append(line)
                    sink.write(line)
                    sink.flush()
            finally:
                pipe.close()

        t_out = threading.Thread(
            target=_pump,
            args=(proc.stdout, sys.stdout, stdout_chunks),
            daemon=True,
        )
        t_err = threading.Thread(
            target=_pump,
            args=(proc.stderr, sys.stderr, stderr_chunks),
            daemon=True,
        )
        t_out.start()
        t_err.start()
        try:
            rc = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired as exc:
            _terminate_popen(proc)
            t_out.join(timeout=2)
            t_err.join(timeout=2)
            raise subprocess.TimeoutExpired(
                cmd,
                timeout,
                output="".join(stdout_chunks),
                stderr="".join(stderr_chunks),
            ) from exc

        t_out.join(timeout=5)
        t_err.join(timeout=5)
        stdout_text = "".join(stdout_chunks)
        stderr_text = "".join(stderr_chunks)
        if stdout_text and not stdout_text.endswith("\n"):
            sys.stdout.write("\n")
            sys.stdout.flush()
        if stderr_text and not stderr_text.endswith("\n"):
            sys.stderr.write("\n")
            sys.stderr.flush()
        return subprocess.CompletedProcess(cmd, rc, stdout_text, stderr_text)

    proc_res = subprocess.run(
        cmd,
        cwd=str(cwd) if cwd else None,
        env=env,
        input=input_text,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=timeout,
        check=False,
    )
    if stream_output:
        if proc_res.stdout:
            sys.stdout.write(proc_res.stdout)
            if not proc_res.stdout.endswith("\n"):
                sys.stdout.write("\n")
        if proc_res.stderr:
            sys.stderr.write(proc_res.stderr)
            if not proc_res.stderr.endswith("\n"):
                sys.stderr.write("\n")
    return proc_res


def check_docker_preflight() -> bool:
    """Verify Docker CLI, daemon, and Compose v2 are available.

    Returns True when connected to a real Docker daemon (vs lightweight mock/shim).
    """
    if shutil.which("docker") is None:
        raise SmokeTestError(
            "docker CLI not found in PATH. Please install/start Docker Engine before running smoke-test."
        )

    info_res = _run_cmd(["docker", "info"], timeout=20)
    if info_res.returncode != 0:
        detail = (info_res.stderr or info_res.stdout).strip()
        raise SmokeTestError(
            f"docker daemon is not reachable (`docker info` failed): {detail}"
        )

    comp_res = _run_cmd(["docker", "compose", "version"], timeout=20)
    if comp_res.returncode != 0:
        detail = (comp_res.stderr or comp_res.stdout).strip()
        raise SmokeTestError(
            f"docker compose v2 plugin is unavailable (`docker compose version` failed): {detail}"
        )

    return "Kernel Version:" in info_res.stdout


def _cli_env(
    root_dir: Path,
    *,
    control_path_dir: Path | None = None,
    fact_cache_dir: Path | None = None,
) -> dict[str, str]:
    """Build subprocess environment for invoking vps_forge.cli without shadowing PATH shims."""
    env = os.environ.copy()
    existing_pp = env.get("PYTHONPATH", "")
    root_str = str(root_dir)
    if not existing_pp:
        env["PYTHONPATH"] = root_str
    elif root_str not in existing_pp.split(os.pathsep):
        env["PYTHONPATH"] = f"{root_str}{os.pathsep}{existing_pp}"

    if shutil.which("ansible-playbook", path=env.get("PATH")) is None:
        venv_bin = str(Path(sys.executable).parent)
        cur_path = env.get("PATH", "")
        env["PATH"] = f"{cur_path}{os.pathsep}{venv_bin}" if cur_path else venv_bin

    env.setdefault("ANSIBLE_CONFIG", str(root_dir / "ansible" / "ansible.cfg"))
    env.setdefault("ANSIBLE_PYTHON_INTERPRETER", "/usr/bin/python3")
    if fact_cache_dir is not None:
        fact_cache_dir.mkdir(parents=True, exist_ok=True)
        env.setdefault("ANSIBLE_GATHERING", "smart")
        env.setdefault("ANSIBLE_CACHE_PLUGIN", "jsonfile")
        env.setdefault("ANSIBLE_CACHE_PLUGIN_CONNECTION", str(fact_cache_dir))
        env.setdefault("ANSIBLE_CACHE_PLUGIN_TIMEOUT", "600")
    if control_path_dir is not None:
        control_path_dir.mkdir(parents=True, exist_ok=True)
        env["ANSIBLE_SSH_CONTROL_PATH_DIR"] = str(control_path_dir)
        env["ANSIBLE_SSH_ARGS"] = (
            "-o ControlMaster=auto -o ControlPersist=60s -o ServerAliveInterval=15"
        )
    env.setdefault("NO_COLOR", "1")
    env["COLUMNS"] = "180"
    return env


def _generate_ephemeral_keypair(key_dir: Path) -> tuple[Path, Path]:
    """Create a fresh ed25519 SSH keypair inside key_dir."""
    if shutil.which("ssh-keygen") is None:
        raise SmokeTestError("ssh-keygen binary not found in PATH")
    priv_key = key_dir / "smoke_ed25519"
    pub_key = key_dir / "smoke_ed25519.pub"
    res = _run_cmd(
        ["ssh-keygen", "-t", "ed25519", "-N", "", "-q", "-f", str(priv_key)],
        timeout=20,
    )
    if res.returncode != 0 or not priv_key.is_file() or not pub_key.is_file():
        raise SmokeTestError(f"ssh-keygen failed: {res.stderr or res.stdout}")
    os.chmod(priv_key, 0o600)
    os.chmod(pub_key, 0o644)
    return priv_key, pub_key


def _resolve_mapped_ssh_port(container_name: str) -> int:
    """Resolve host TCP port mapped to container 22/tcp."""
    port_res = _run_cmd(["docker", "port", container_name, "22/tcp"], timeout=15)
    if port_res.returncode != 0:
        raise SmokeTestError(
            f"Failed to resolve mapped SSH port for {container_name}: {port_res.stderr or port_res.stdout}"
        )
    for raw_line in port_res.stdout.splitlines():
        line = raw_line.strip()
        if ":" in line:
            port_part = line.rsplit(":", 1)[1].strip()
            if port_part.isdigit():
                return int(port_part)
    raise SmokeTestError(f"Unable to parse `docker port` output: {port_res.stdout!r}")


def _wait_container_ready(
    container_name: str,
    ssh_port: int,
    priv_key: Path,
    timeout_sec: int,
) -> None:
    """Wait until both inner dockerd and sshd inside the smoke container respond."""
    deadline = time.monotonic() + float(timeout_sec)
    last_err = "timed out waiting for container readiness"
    while time.monotonic() < deadline:
        try:
            d_res = _run_cmd(["docker", "exec", container_name, "docker", "info"], timeout=15)
        except subprocess.TimeoutExpired:
            last_err = "inner docker info timed out"
            time.sleep(1.0)
            continue
        if d_res.returncode != 0:
            last_err = (d_res.stderr or d_res.stdout).strip() or "inner docker info failed"
            time.sleep(1.0)
            continue

        try:
            ssh_res = _run_cmd(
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
                    str(ssh_port),
                    "root@127.0.0.1",
                    "echo READY",
                ],
                timeout=15,
            )
        except subprocess.TimeoutExpired:
            last_err = "ssh readiness probe timed out"
            time.sleep(1.0)
            continue
        if ssh_res.returncode == 0:
            return
        last_err = (ssh_res.stderr or ssh_res.stdout).strip() or f"ssh exit={ssh_res.returncode}"
        time.sleep(1.0)

    raise SmokeTestError(
        f"Smoke container {container_name} did not become SSH+DinD ready within {timeout_sec}s: {last_err}"
    )


def _build_smoke_config(ssh_port: int, priv_key: Path, pub_key: Path) -> dict[str, Any]:
    """Build a complete smoke configuration exercising all modules."""
    return {
        "global": {
            "admin_user": "ops",
            "timezone": "UTC",
            "enable_bbr": False,
            "swap_size_mb": 0,
            "rollback_timeout_sec": 180,
        },
        "nodes": [
            {
                "name": SMOKE_NODE_NAME,
                "role": "edge",
                "host": "127.0.0.1",
                "initial_ssh_port": ssh_port,
                "target_ssh_port": ssh_port,
                "initial_user": "root",
                "ssh_private_key": str(priv_key),
                "ssh_public_key": str(pub_key),
                "allow_ports": [
                    {"port": 22, "proto": "tcp"},
                    {"port": 80, "proto": "tcp"},
                    {"port": 443, "proto": "tcp"},
                    {"port": 10443, "proto": "tcp"},
                ],
                "modules": ["docker_base", "caddy_tls", "proxy_stack", "monitor"],
                "caddy_tls": {
                    "enabled": True,
                    "domain": "localhost",
                    "tls_mode": "internal",
                    "mode": "both",
                    "upstream": "127.0.0.1:10443",
                    "http_port": 80,
                    "https_port": 443,
                },
                "proxy_stack": {
                    "enabled": True,
                    "mode": "standalone",
                    "protocol": "vless_ws",
                    "listen_host": "127.0.0.1",
                    "listen_port": 10443,
                    "ws_path": "/ws",
                    "public_host": "127.0.0.1",
                    "public_port": 443,
                    "local_socks_port": 10808,
                },
                "monitor": {
                    "enabled": True,
                    "listen_host": "127.0.0.1",
                    "port": 9100,
                    "health_port": 9101,
                    "scrape_interval_sec": 15,
                    "check_containers": ["vps-forge-caddy", "vps-forge-proxy"],
                },
            }
        ],
    }


def _snapshot_dir(src: Path, backup_dst: Path) -> bool:
    """Copy src directory to backup_dst if src exists."""
    if not src.exists():
        return False
    shutil.copytree(src, backup_dst, symlinks=True)
    return True


def _restore_dir(target: Path, backup_src: Path, existed: bool) -> None:
    """Restore target directory to its pre-run state."""
    if target.exists():
        shutil.rmtree(target)
    if existed and backup_src.exists():
        shutil.copytree(backup_src, target, symlinks=True)


def _cleanup_key_mirror(node_name: str) -> None:
    """Remove mirrored ephemeral smoke SSH keys from ~/.vps-forge/keys."""
    key_mirror_dir = Path.home() / ".vps-forge" / "keys"
    if not key_mirror_dir.is_dir():
        return
    for item in key_mirror_dir.glob(f"{node_name}_*"):
        if item.is_file():
            item.unlink(missing_ok=True)


def _verify_output_artifacts(output_dir: Path) -> str:
    """Verify generated proxy_stack artifacts and return raw credentials.json text."""
    node_dir = output_dir / SMOKE_NODE_NAME
    creds_path = node_dir / "credentials.json"
    client_path = node_dir / "client.json"
    links_path = node_dir / "links.txt"
    summary_path = output_dir / "summary.json"

    for required in (creds_path, client_path, links_path, summary_path):
        if not required.is_file():
            raise SmokeTestError(f"Expected output artifact missing: {required}")

    creds_raw = creds_path.read_text(encoding="utf-8")
    creds_data = json.loads(creds_raw)
    if not creds_data.get("uuid"):
        raise SmokeTestError("credentials.json missing uuid")

    json.loads(client_path.read_text(encoding="utf-8"))
    summary_data = json.loads(summary_path.read_text(encoding="utf-8"))
    nodes_map = summary_data.get("nodes") if isinstance(summary_data, dict) else None
    if not isinstance(nodes_map, dict) or SMOKE_NODE_NAME not in nodes_map:
        raise SmokeTestError(f"summary.json missing nodes.{SMOKE_NODE_NAME}")

    if not links_path.read_text(encoding="utf-8").strip():
        raise SmokeTestError("links.txt is empty")

    return creds_raw


def _verify_container_health(container_name: str) -> None:
    """Verify outer smoke container and inner module containers/endpoints are healthy."""
    inspect_res = _run_cmd(
        ["docker", "inspect", "-f", "{{.State.Running}}", container_name],
        timeout=15,
    )
    if inspect_res.returncode != 0 or inspect_res.stdout.strip().lower() != "true":
        raise SmokeTestError(
            f"Smoke container {container_name} is not running/healthy: "
            f"rc={inspect_res.returncode}, stdout={inspect_res.stdout.strip()!r}"
        )

    probe_res = _run_cmd(
        ["docker", "exec", container_name, "python3", "-c", _INNER_HEALTH_PROBE_PY],
        timeout=30,
    )
    if probe_res.returncode != 0:
        detail = (probe_res.stderr or probe_res.stdout).strip()
        raise SmokeTestError(f"Container service health check failed: {detail}")


def _normalize_doctor_deep_text(combined: str) -> str:
    """Reconstruct wrapped Rich table columns so multi-line cells match reliably."""
    segments: list[str] = []
    col_chunks: dict[int, list[str]] = {}

    def _flush_table() -> None:
        if col_chunks:
            segments.append(
                " | ".join(" ".join(col_chunks[idx]) for idx in sorted(col_chunks))
            )
            col_chunks.clear()

    for line in combined.splitlines():
        stripped = line.strip()
        if "│" in line:
            parts = line.split("│")
            if line.lstrip().startswith("│"):
                parts = parts[1:]
            if line.rstrip().endswith("│") and parts:
                parts = parts[:-1]
            if col_chunks and parts and " ".join(parts[0].split()):
                _flush_table()
            for idx, cell in enumerate(parts):
                text = " ".join(cell.split())
                if text:
                    col_chunks.setdefault(idx, []).append(text)
        elif stripped.startswith(("┏", "┡", "└", "┠", "┣")):
            _flush_table()
        else:
            _flush_table()
            text = " ".join(line.split())
            if text:
                segments.append(text)
    _flush_table()
    return " | ".join(segments)


def _config_expects_proxy_egress(cfg_path: Path) -> bool:
    """Return True when config enables proxy_stack (defaults True for unreadable/mock configs)."""
    if not cfg_path.is_file():
        return True
    try:
        raw = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError):
        return True
    if not isinstance(raw, dict):
        return True
    nodes = raw.get("nodes")
    if not isinstance(nodes, list):
        return True
    for node in nodes:
        if not isinstance(node, dict):
            continue
        modules = node.get("modules")
        if not isinstance(modules, (list, tuple, set)):
            continue
        if "proxy_stack" in modules:
            ps = node.get("proxy_stack")
            mv = node.get("module_vars")
            ps_override = mv.get("proxy_stack") if isinstance(mv, dict) else None
            merged: dict[str, Any] = {}
            if isinstance(ps, dict):
                merged.update(ps)
            if isinstance(ps_override, dict):
                merged.update(ps_override)
            if (
                (ps is None or isinstance(ps, dict))
                and merged.get("enabled", True)
                and merged.get("local_socks_port", 10808) is not None
            ):
                return True
    return False


def _verify_doctor_deep(
    cfg_path: Path,
    root_dir: Path,
    env: dict[str, str],
    *,
    allow_shim_target: bool = False,
) -> None:
    """Execute vps-forge doctor --deep and validate container & egress probes."""
    doc_res = _run_cmd(
        [sys.executable, "-m", "vps_forge.cli", "doctor", "-c", str(cfg_path), "--deep"],
        cwd=root_dir,
        env=env,
        timeout=90,
        stream_output=True,
    )
    combined = strip_ansi(f"{doc_res.stdout}\n{doc_res.stderr}")
    if doc_res.returncode != 0:
        raise SmokeTestError(f"vps-forge doctor --deep exited with {doc_res.returncode}")
    if SMOKE_NODE_NAME not in combined:
        raise SmokeTestError("doctor --deep output did not include smoke-node")
    for bad_token in (
        "巡检失败",
        "异常:",
        "docker_unreachable",
        "docker_not_installed",
        "unreachable",
        "no_tool",
        "no_curl",
        "FAIL",
    ):
        if bad_token in combined:
            raise SmokeTestError(
                f"doctor --deep reported unhealthy state ({bad_token!r})"
            )
    if re.search(r"\b0/0\b", combined):
        raise SmokeTestError("doctor --deep reported unhealthy state ('0/0')")
    if "健康" not in combined or not re.search(r"\b([1-9]\d*)/\1\b", combined):
        raise SmokeTestError(
            "doctor --deep output missing positive healthy container count (e.g. '4/4 健康')"
        )

    normalized = _normalize_doctor_deep_text(combined)
    expect_proxy = _config_expects_proxy_egress(cfg_path)
    if allow_shim_target:
        egress_re = re.compile(
            r"\b(?:ok:[^\s/│|]+|OK\b)\s*/\s*(?:ok:[^\s/│|]+|(?:OK|NA)\b)"
        )
    elif expect_proxy:
        egress_re = re.compile(r"\bok:[^\s/│|]+\s*/\s*ok:[^\s/│|]+")
    else:
        egress_re = re.compile(r"\bok:[^\s/│|]+\s*/\s*(?:ok:[^\s/│|]+|NA\b)")
    if not egress_re.search(normalized):
        raise SmokeTestError(
            "doctor --deep output missing healthy direct/proxy egress check"
        )


def _user_cache_dir() -> Path:
    """Resolve real user cache dir even when HOME is redirected in isolated test workspaces."""
    try:
        import pwd

        return Path(pwd.getpwuid(os.getuid()).pw_dir) / ".cache" / "vps-forge-smoke"
    except (ImportError, KeyError, AttributeError):
        return Path.home() / ".cache" / "vps-forge-smoke"


def _preload_smoke_images(container_name: str, images: tuple[str, ...] = SMOKE_MODULE_IMAGES) -> None:
    """Cache module images on the host Docker daemon and stream them into DinD."""
    cache_dir = _user_cache_dir()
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
        print(f"[smoke] Pre-loading {len(images)} cached images from {tar_path} into {container_name}...")
        try:
            with tar_path.open("rb") as fh:
                load_proc = subprocess.run(
                    ["docker", "exec", "-i", container_name, "docker", "load"],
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
        insp = _run_cmd(["docker", "image", "inspect", image], timeout=15)
        if insp.returncode != 0:
            print(f"[smoke] Caching host image {image}...")
            pull = _run_cmd(["docker", "pull", image], timeout=300)
            if pull.returncode != 0:
                continue
        available.append(image)

    if not available:
        return

    print(f"[smoke] Pre-loading {len(available)} cached images into {container_name}...")
    if len(available) == len(images):
        try:
            cache_dir.mkdir(parents=True, exist_ok=True)
            tmp_tar = cache_dir / f"images.{os.getpid()}.tmp.tar"
            save_file_res = _run_cmd(["docker", "save", "-o", str(tmp_tar), *available], timeout=180)
            if save_file_res.returncode == 0 and tmp_tar.is_file():
                tmp_tar.replace(tar_path)
                manifest_path.write_text(manifest_text, encoding="utf-8")
                with tar_path.open("rb") as fh:
                    load_proc = subprocess.run(
                        ["docker", "exec", "-i", container_name, "docker", "load"],
                        stdin=fh,
                        capture_output=True,
                        timeout=180,
                        check=False,
                    )
                if load_proc.returncode == 0:
                    return
        except (OSError, subprocess.TimeoutExpired):
            pass

    save_proc: subprocess.Popen[bytes] | None = None
    try:
        save_proc = subprocess.Popen(
            ["docker", "save", *available],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        load_proc = subprocess.run(
            ["docker", "exec", "-i", container_name, "docker", "load"],
            stdin=save_proc.stdout,
            capture_output=True,
            timeout=180,
            check=False,
        )
        if save_proc.stdout is not None:
            save_proc.stdout.close()
        save_proc.wait(timeout=30)
        if save_proc.returncode != 0 or load_proc.returncode != 0:
            err = (load_proc.stderr or b"").decode("utf-8", errors="replace").strip()
            print(f"[smoke] Warning: image preload skipped ({err})", file=sys.stderr)
    except (OSError, subprocess.TimeoutExpired) as exc:
        if save_proc is not None:
            if save_proc.stdout is not None:
                save_proc.stdout.close()
            save_proc.kill()
            try:
                save_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                pass
        print(f"[smoke] Warning: image preload skipped ({exc})", file=sys.stderr)


def _validate_play_recap(
    recap: dict[str, dict[str, int]],
    *,
    phase: str,
    require_zero_changed: bool = False,
    allow_shim_target: bool = False,
) -> None:
    """Validate Ansible PLAY RECAP contains exact expected host with ok > 0 and zero errors."""
    if not recap:
        raise SmokeTestError(f"{phase} output missing PLAY RECAP")
    if not (allow_shim_target and set(recap) == {"target"}):
        if SMOKE_NODE_NAME not in recap:
            raise SmokeTestError(
                f"{phase} PLAY RECAP missing expected host {SMOKE_NODE_NAME!r}: {recap}"
            )
        if set(recap) != {SMOKE_NODE_NAME}:
            extra_hosts = sorted(set(recap) - {SMOKE_NODE_NAME})
            raise SmokeTestError(
                f"{phase} PLAY RECAP contains unexpected hosts {extra_hosts}: {recap}"
            )
    for host, stats in recap.items():
        if stats["ok"] <= 0:
            raise SmokeTestError(
                f"{phase} executed zero tasks on {host}: {stats}"
            )
        if stats["failed"] != 0 or stats["unreachable"] != 0:
            raise SmokeTestError(
                f"{phase} reported failures on {host}: {stats}"
            )
        if require_zero_changed and stats["changed"] != 0:
            raise SmokeTestError(
                f"Idempotency check failed on {phase} for {host}: "
                f"expected changed=0, got changed={stats['changed']}"
            )


def run_smoke_test(args: argparse.Namespace) -> int:
    """Execute the full Stage 3 local container smoke test lifecycle."""
    is_real_daemon = check_docker_preflight()
    allow_shim_target = (not is_real_daemon) and bool(os.environ.get("SHIM_TRACE_DIR"))
    build_timeout = getattr(args, "build_timeout", DEFAULT_BUILD_TIMEOUT_SEC)

    net_before = capture_network_snapshot()
    inventory_dir = ROOT_DIR / "ansible" / "inventory"
    output_dir = ROOT_DIR / "output"
    docker_ctx = ROOT_DIR / "docker" / "smoke"

    if not (docker_ctx / "Dockerfile").is_file():
        raise SmokeTestError(f"Missing smoke Dockerfile at {docker_ctx / 'Dockerfile'}")

    t0 = time.monotonic()

    def _log(msg: str) -> None:
        print(f"[smoke +{time.monotonic() - t0:5.1f}s] {msg}", flush=True)

    container_started = False
    with tempfile.TemporaryDirectory(prefix="vf-") as tmp_str:
        tmp_dir = Path(tmp_str)
        inv_existed = _snapshot_dir(inventory_dir, tmp_dir / "backup_inventory")
        out_existed = _snapshot_dir(output_dir, tmp_dir / "backup_output")

        try:
            priv_key, pub_key = _generate_ephemeral_keypair(tmp_dir)

            if not args.skip_build:
                _log(f"Building smoke image {args.image_tag}...")
                build_res = _run_cmd(
                    ["docker", "build", "-t", args.image_tag, str(docker_ctx)],
                    cwd=ROOT_DIR,
                    timeout=build_timeout,
                    stream_output=True,
                )
                if build_res.returncode != 0:
                    raise SmokeTestError(
                        f"docker build failed with exit code {build_res.returncode}"
                    )

            _log(f"Starting privileged DinD target container {args.container_name}...")
            container_started = True
            run_res = _run_cmd(
                [
                    "docker",
                    "run",
                    "-d",
                    "--privileged",
                    "-v",
                    "/var/lib/docker",
                    "--name",
                    args.container_name,
                    "-p",
                    "127.0.0.1::22",
                    args.image_tag,
                ],
                timeout=60,
            )
            if run_res.returncode != 0:
                raise SmokeTestError(
                    f"docker run failed: {(run_res.stderr or run_res.stdout).strip()}"
                )

            pub_key_text = pub_key.read_text(encoding="utf-8")
            inject_cmd = (
                "mkdir -p /root/.ssh && chmod 700 /root/.ssh && "
                "cat > /root/.ssh/authorized_keys && "
                "chown root:root /root/.ssh/authorized_keys && "
                "chmod 600 /root/.ssh/authorized_keys"
            )
            inject_res = _run_cmd(
                [
                    "docker",
                    "exec",
                    "-i",
                    args.container_name,
                    "sh",
                    "-c",
                    inject_cmd,
                ],
                input_text=pub_key_text,
                timeout=30,
            )
            if inject_res.returncode != 0:
                raise SmokeTestError(
                    f"Failed to inject SSH public key: {inject_res.stderr or inject_res.stdout}"
                )

            ssh_port = _resolve_mapped_ssh_port(args.container_name)
            _wait_container_ready(
                args.container_name,
                ssh_port,
                priv_key,
                args.timeout,
            )
            _log(f"Target container ready on 127.0.0.1:{ssh_port}")
            if is_real_daemon:
                _preload_smoke_images(args.container_name)
                _log("Pre-loaded cached module images into DinD container")

            cfg_path = tmp_dir / "smoke-config.yaml"
            cfg_data = _build_smoke_config(ssh_port, priv_key, pub_key)
            cfg_path.write_text(
                yaml.safe_dump(cfg_data, sort_keys=False),
                encoding="utf-8",
            )
            cli_env = _cli_env(
                ROOT_DIR,
                control_path_dir=tmp_dir / "cp",
                fact_cache_dir=tmp_dir / "facts",
            )

            # 1. First-run --dry-run compatibility
            _log("Step 1/4: Running vps-forge apply --dry-run...")
            dry_res = _run_cmd(
                [sys.executable, "-m", "vps_forge.cli", "apply", "-c", str(cfg_path), "--dry-run"],
                cwd=ROOT_DIR,
                env=cli_env,
                timeout=300,
                stream_output=True,
            )
            if dry_res.returncode != 0:
                raise SmokeTestError(f"apply --dry-run failed with exit code {dry_res.returncode}")
            if (output_dir / SMOKE_NODE_NAME).exists():
                raise SmokeTestError("apply --dry-run unexpectedly created output/smoke-node")

            # 2. Real provisioning run (Run 1)
            _log("Step 2/4: Running initial vps-forge apply...")
            run1_res = _run_cmd(
                [sys.executable, "-m", "vps_forge.cli", "apply", "-c", str(cfg_path)],
                cwd=ROOT_DIR,
                env=cli_env,
                timeout=600,
                stream_output=True,
            )
            if run1_res.returncode != 0:
                raise SmokeTestError(f"Initial apply failed with exit code {run1_res.returncode}")

            recap1 = parse_play_recap(f"{run1_res.stdout}\n{run1_res.stderr}")
            _validate_play_recap(
                recap1,
                phase="Initial apply",
                allow_shim_target=allow_shim_target,
            )

            creds_1 = _verify_output_artifacts(output_dir)

            # 3. Container health & doctor --deep
            _log("Step 3/4: Verifying container health and doctor --deep...")
            _verify_container_health(args.container_name)
            try:
                _verify_doctor_deep(
                    cfg_path,
                    ROOT_DIR,
                    cli_env,
                    allow_shim_target=allow_shim_target,
                )
            except SmokeTestError as exc:
                if is_real_daemon and "unreachable" in str(exc):
                    _log(
                        f"doctor --deep hit transient egress timeout ({exc}); retrying once after 2s..."
                    )
                    time.sleep(2.0)
                    _verify_doctor_deep(
                        cfg_path,
                        ROOT_DIR,
                        cli_env,
                        allow_shim_target=allow_shim_target,
                    )
                else:
                    raise

            # 4. Second apply idempotency check (Run 2)
            _log("Step 4/4: Running second vps-forge apply for idempotency...")
            run2_res = _run_cmd(
                [sys.executable, "-m", "vps_forge.cli", "apply", "-c", str(cfg_path)],
                cwd=ROOT_DIR,
                env=cli_env,
                timeout=300,
                stream_output=True,
            )
            if run2_res.returncode != 0:
                raise SmokeTestError(f"Second apply failed with exit code {run2_res.returncode}")

            recap2 = parse_play_recap(f"{run2_res.stdout}\n{run2_res.stderr}")
            _validate_play_recap(
                recap2,
                phase="Second apply",
                require_zero_changed=True,
                allow_shim_target=allow_shim_target,
            )

            creds_2 = (output_dir / SMOKE_NODE_NAME / "credentials.json").read_text(
                encoding="utf-8"
            )
            if creds_2 != creds_1:
                raise SmokeTestError(
                    "Idempotency check failed: credentials.json changed on second apply"
                )

            net_after = capture_network_snapshot()
            verify_network_unchanged(net_before, net_after)
            _log("PASS: dry-run, apply, health, doctor --deep, idempotency, and host network invariants verified.")
            return 0
        finally:
            if container_started and not args.keep:
                _run_cmd(
                    ["docker", "rm", "-fv", args.container_name],
                    timeout=30,
                )
            _restore_dir(inventory_dir, tmp_dir / "backup_inventory", inv_existed)
            _restore_dir(output_dir, tmp_dir / "backup_output", out_existed)
            _cleanup_key_mirror(SMOKE_NODE_NAME)


def build_parser() -> argparse.ArgumentParser:
    """Create CLI argument parser for smoke_test.py."""
    parser = argparse.ArgumentParser(
        description="Run Stage 3 local container smoke test for vps-forge."
    )
    parser.add_argument(
        "--keep",
        action="store_true",
        help="Keep the ephemeral smoke container running after completion.",
    )
    parser.add_argument(
        "--image-tag",
        default=DEFAULT_IMAGE_TAG,
        help=f"Docker image tag for the smoke target (default: {DEFAULT_IMAGE_TAG}).",
    )
    parser.add_argument(
        "--container-name",
        default=f"vps-forge-smoke-{os.getpid()}",
        help="Name for the ephemeral smoke target container.",
    )
    parser.add_argument(
        "--timeout",
        type=int,
        default=DEFAULT_TIMEOUT_SEC,
        help=f"Container readiness timeout in seconds (default: {DEFAULT_TIMEOUT_SEC}).",
    )
    parser.add_argument(
        "--build-timeout",
        type=int,
        default=DEFAULT_BUILD_TIMEOUT_SEC,
        help=f"Docker build timeout in seconds (default: {DEFAULT_BUILD_TIMEOUT_SEC}).",
    )
    parser.add_argument(
        "--skip-build",
        action="store_true",
        help="Skip docker build and reuse an existing smoke target image.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint."""
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return run_smoke_test(args)
    except (SmokeTestError, subprocess.TimeoutExpired, OSError, ValueError, json.JSONDecodeError) as exc:
        print(f"[smoke] ERROR: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
