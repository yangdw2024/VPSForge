"""Unified CLI entrypoint for vps-forge (init / apply / doctor)."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
import re
import secrets
import shlex
import shutil
import socket
import stat
import subprocess
import sys
import urllib.parse
import uuid
from pathlib import Path
from typing import Annotated, Any

import typer
import yaml
from pydantic import ValidationError
from rich.console import Console
from rich.panel import Panel
from rich.table import Table

from vps_forge.schema import (
    ForgeConfig,
    NodeConfig,
    UpstreamProxyConfig,
    deep_merge_dicts,
    effective_node_modules,
    merge_node_module_dict,
    reject_bool_int_fields,
)

if sys.platform == "win32":
    for _stream in (sys.stdout, sys.stderr):
        if hasattr(_stream, "reconfigure"):
            try:
                _stream.reconfigure(encoding="utf-8", errors="replace")
            except (OSError, ValueError):
                pass

from vps_forge import __version__


def _version_callback(value: bool) -> None:
    if value:
        typer.echo(f"vps-forge {__version__}")
        raise typer.Exit()

app = typer.Typer(help="vps-forge: 全自动、防失联、幂等 VPS 编排工具")

@app.callback()
def _main_callback(version: Annotated[bool, typer.Option("--version", "-V", callback=_version_callback, is_eager=True, help="Show version and exit.")] = False) -> None:
    return

console = Console()

_REPO_ROOT = Path(__file__).resolve().parent.parent
_BUNDLED_ASSETS_DIR = Path(__file__).resolve().parent / "_assets"
_HAS_REPO_ANSIBLE = (_REPO_ROOT / "ansible" / "site.yml").is_file()

ROOT_DIR = _REPO_ROOT if _HAS_REPO_ANSIBLE else Path.cwd()
ANSIBLE_DIR = _REPO_ROOT / "ansible" if _HAS_REPO_ANSIBLE else _BUNDLED_ASSETS_DIR / "ansible"
TEMPLATE_CONFIG = (
    _REPO_ROOT / "config.example.yaml"
    if (_REPO_ROOT / "config.example.yaml").is_file()
    else _BUNDLED_ASSETS_DIR / "config.example.yaml"
)
INVENTORY_FILE = (
    ANSIBLE_DIR / "inventory" / "hosts.yml"
    if _HAS_REPO_ANSIBLE
    else Path.cwd() / "ansible" / "inventory" / "hosts.yml"
)
OUTPUT_DIR = ROOT_DIR / "output"
KEY_MIRROR_DIR = Path.home() / ".vps-forge" / "keys"

_RESERVED_HOST_VARS = frozenset(
    {
        "ansible_host",
        "ansible_port",
        "ansible_user",
        "ansible_ssh_private_key_file",
        "node_role",
        "target_ssh_port",
        "ssh_public_key_path",
        "allow_ports",
        "enabled_modules",
        "module_vars",
        "caddy_tls",
        "proxy_stack",
        "monitor",
    }
)

REMOTE_DEEP_CHECK_SCRIPT = """
SUDO=""
if [ "$(id -u)" -ne 0 ] && command -v sudo >/dev/null 2>&1; then
  if sudo -n true 2>/dev/null; then
    SUDO="sudo -n"
  fi
fi
SSH_PORTS=$($SUDO ss -tlpn 2>/dev/null | awk '/sshd|ssh\\.socket/{print $4}' | sed 's/.*://g' | sort -u | paste -sd, -)
if [ -z "$SSH_PORTS" ]; then
  SSH_PORTS=$(ss -tln 2>/dev/null | awk 'NR>1{print $4}' | sed 's/.*://g' | sort -u | paste -sd, -)
fi
echo "SSH_PORTS=${SSH_PORTS:-unknown}"
if command -v ufw >/dev/null 2>&1; then
  UFW_OUT=$($SUDO ufw status 2>/dev/null || true)
  UFW_LINE=$(printf '%s\\n' "$UFW_OUT" | awk '/^Status:/{print $2; exit}')
  UFW_RULES=$(printf '%s\\n' "$UFW_OUT" | awk 'NR>4 && NF>0 {printf "%s(%s),", $1, $2}' | sed 's/,$//')
  echo "UFW_STATUS=${UFW_LINE:-unknown}"
  echo "UFW_RULES=${UFW_RULES:-none}"
else
  echo "UFW_STATUS=not_installed"
  echo "UFW_RULES=none"
fi
CC=$(sysctl -n net.ipv4.tcp_congestion_control 2>/dev/null || echo unknown)
QD=$(sysctl -n net.core.default_qdisc 2>/dev/null || echo unknown)
echo "BBR=${CC}/${QD}"
F2B=$(systemctl is-active fail2ban 2>/dev/null || echo inactive)
echo "FAIL2BAN=${F2B}"
DCK=$(systemctl is-active docker 2>/dev/null || echo inactive)
echo "DOCKER=${DCK}"
MEM=$(free -m 2>/dev/null | awk '/^Mem:/{printf "%sMB/%sMB", $7, $2}')
DISK=$(df -h / 2>/dev/null | awk 'NR==2{printf "%s/%s(%s)", $4, $2, $5}')
echo "MEM=${MEM:-unknown}"
echo "DISK=${DISK:-unknown}"
if command -v docker >/dev/null 2>&1; then
  if PS_OUT=$($SUDO docker ps -a --format '{{.Names}}|{{.State}}|{{.Status}}' 2>/dev/null); then
    if [ -z "$PS_OUT" ]; then
      echo "CONTAINERS_RUNNING=0"
      echo "CONTAINERS_TOTAL=0"
      echo "CONTAINERS_UNHEALTHY=0"
      echo "CONTAINER_DETAILS=none"
    else
      CT_TOTAL=$(printf '%s\\n' "$PS_OUT" | awk 'NF>0{c++} END{print c+0}')
      CT_RUN=$(printf '%s\\n' "$PS_OUT" | awk -F'|' 'NF>0 && $2=="running"{c++} END{print c+0}')
      CT_UNHEALTHY=$(printf '%s\\n' "$PS_OUT" | awk -F'|' 'NF>0 && ($2!="running" || tolower($3) ~ /unhealthy|restarting|dead|exited/){c++} END{print c+0}')
      CT_DETAILS=$(printf '%s\\n' "$PS_OUT" | awk -F'|' 'NF>0{s=$3; gsub(/,/, ";", s); printf "%s%s:%s(%s)", (n++?",":""), $1, $2, s}')
      echo "CONTAINERS_RUNNING=${CT_RUN}"
      echo "CONTAINERS_TOTAL=${CT_TOTAL}"
      echo "CONTAINERS_UNHEALTHY=${CT_UNHEALTHY}"
      echo "CONTAINER_DETAILS=${CT_DETAILS:-none}"
    fi
  else
    echo "CONTAINERS_RUNNING=0"
    echo "CONTAINERS_TOTAL=0"
    echo "CONTAINERS_UNHEALTHY=0"
    echo "CONTAINER_DETAILS=docker_unreachable"
  fi
else
  echo "CONTAINERS_RUNNING=0"
  echo "CONTAINERS_TOTAL=0"
  echo "CONTAINERS_UNHEALTHY=0"
  echo "CONTAINER_DETAILS=docker_not_installed"
fi
_is_valid_ip() {
  printf '%s' "$1" | grep -Eq '^[0-9a-fA-F:.]{3,45}$'
}
EGRESS_DIRECT="no_tool"
if command -v curl >/dev/null 2>&1; then
  DIRECT_IP=""
  for _ep in https://api.ipify.org https://checkip.amazonaws.com; do
    DIRECT_IP=$(curl -fsSL --noproxy '*' --connect-timeout 3 --max-time 6 "$_ep" 2>/dev/null | tr -d '\\r\\n[:space:]' | head -c 64 || true)
    if _is_valid_ip "$DIRECT_IP"; then
      break
    fi
  done
  if _is_valid_ip "$DIRECT_IP"; then
    EGRESS_DIRECT="ok:${DIRECT_IP}"
  else
    EGRESS_DIRECT="unreachable"
  fi
elif command -v python3 >/dev/null 2>&1; then
  DIRECT_IP=""
  for _ep in https://api.ipify.org https://checkip.amazonaws.com; do
    DIRECT_IP=$(python3 -c "import sys, urllib.request; print(urllib.request.build_opener(urllib.request.ProxyHandler({})).open(sys.argv[1], timeout=4).read().decode().strip())" "$_ep" 2>/dev/null | tr -d '\\r\\n[:space:]' | head -c 64 || true)
    if _is_valid_ip "$DIRECT_IP"; then
      break
    fi
  done
  if _is_valid_ip "$DIRECT_IP"; then
    EGRESS_DIRECT="ok:${DIRECT_IP}"
  else
    EGRESS_DIRECT="unreachable"
  fi
elif command -v wget >/dev/null 2>&1; then
  DIRECT_IP=""
  for _ep in https://api.ipify.org https://checkip.amazonaws.com; do
    DIRECT_IP=$(wget --no-proxy -qO- -T 4 "$_ep" 2>/dev/null | tr -d '\\r\\n[:space:]' | head -c 64 || true)
    if _is_valid_ip "$DIRECT_IP"; then
      break
    fi
  done
  if _is_valid_ip "$DIRECT_IP"; then
    EGRESS_DIRECT="ok:${DIRECT_IP}"
  else
    EGRESS_DIRECT="unreachable"
  fi
fi
echo "EGRESS_DIRECT=${EGRESS_DIRECT}"
if [ -z "${PROXY_SOCKS_PORT:-}" ]; then
  echo "EGRESS_PROXY=NA"
elif command -v curl >/dev/null 2>&1; then
  PROXY_IP=""
  for _ep in https://api.ipify.org https://checkip.amazonaws.com; do
    PROXY_IP=$(curl -fsSL --socks5-hostname "127.0.0.1:${PROXY_SOCKS_PORT}" --connect-timeout 3 --max-time 6 "$_ep" 2>/dev/null | tr -d '\\r\\n[:space:]' | head -c 64 || true)
    if _is_valid_ip "$PROXY_IP"; then
      break
    fi
  done
  if _is_valid_ip "$PROXY_IP"; then
    EGRESS_PROXY="ok:${PROXY_IP}"
  else
    EGRESS_PROXY="unreachable"
  fi
  echo "EGRESS_PROXY=${EGRESS_PROXY}"
else
  echo "EGRESS_PROXY=no_curl"
fi
""".strip()


def _ensure_safe_key(node_name: str, key_path: str) -> str:
    """修复 WSL2 / Windows 挂载盘私钥权限过宽导致 SSH 拒绝连接的问题，并按节点隔离防覆盖。"""
    src = Path(key_path).resolve()
    mode = stat.S_IMODE(src.stat().st_mode)
    if sys.platform != "win32" and (mode & 0o077 == 0):
        return str(src)

    path_hash = hashlib.sha256(str(src).encode("utf-8")).hexdigest()[:8]
    safe_node = re.sub(r"[^A-Za-z0-9._-]", "_", node_name)
    KEY_MIRROR_DIR.mkdir(parents=True, exist_ok=True)
    os.chmod(KEY_MIRROR_DIR, 0o700)
    dst = KEY_MIRROR_DIR / f"{safe_node}_{path_hash}_{src.name}"
    shutil.copy2(src, dst)
    os.chmod(dst, 0o600)
    console.print(
        f"[yellow]检测到节点 {node_name} 私钥权限过宽({oct(mode)})，已安全镜像至 {dst} (0600)[/yellow]"
    )
    return str(dst)


def _detect_live_ssh_port(host: str, target_port: int, initial_port: int) -> int:
    """自动探测当前生效的 SSH 端口，实现重跑无缝幂等。"""
    for port in (target_port, initial_port):
        try:
            with socket.create_connection((host, port), timeout=3):
                return port
        except OSError:
            continue
    return initial_port


def _detect_live_ssh_user(
    host: str,
    port: int,
    key_path: str,
    admin_user: str,
    initial_user: str,
) -> str:
    """当初始与目标 SSH 端口相同时，先嗅探 SSH banner 再验证 admin_user 是否已生效。"""
    if admin_user == initial_user:
        return initial_user
    try:
        with socket.create_connection((host, port), timeout=1.5) as sock:
            sock.settimeout(1.5)
            banner = sock.recv(16)
    except OSError:
        return initial_user

    if not banner.startswith(b"SSH-"):
        return initial_user

    cmd = [
        "ssh",
        "-o",
        "BatchMode=yes",
        "-o",
        "StrictHostKeyChecking=no",
        "-o",
        "UserKnownHostsFile=/dev/null",
        "-o",
        "ConnectTimeout=3",
        "-i",
        key_path,
        "-p",
        str(port),
        f"{admin_user}@{host}",
        "true",
    ]
    try:
        proc = subprocess.run(
            cmd,
            capture_output=True,
            text=True,
            timeout=6,
            check=False,
        )
    except (FileNotFoundError, OSError, subprocess.TimeoutExpired):
        return initial_user
    return admin_user if proc.returncode == 0 else initial_user


def _to_wsl_path(path: Path) -> str:
    """Convert a Windows path to a WSL2 /mnt/<drive>/... path."""
    raw = str(path)
    if raw.startswith("/"):
        return raw
    resolved = str(path.resolve())
    match = re.match(r"^([A-Za-z]):(?:[\\/](.*))?$", resolved)
    if match:
        drive = match.group(1).lower()
        rest = (match.group(2) or "").replace("\\", "/")
        return f"/mnt/{drive}/{rest}" if rest else f"/mnt/{drive}"
    return path.as_posix()


def _build_wsl_apply_command(
    config: Path,
    dry_run: bool,
    tags: str | None,
    limit: str | None,
) -> str:
    """Build a copy-pasteable WSL2 command for running apply from Windows."""
    wsl_root = _to_wsl_path(ROOT_DIR)
    wsl_config = _to_wsl_path(config)
    args = ["vps-forge", "apply", "-c", shlex.quote(wsl_config)]
    if dry_run:
        args.append("--dry-run")
    if tags:
        args.extend(["--tags", shlex.quote(tags)])
    if limit:
        args.extend(["--limit", shlex.quote(limit)])
    return (
        f'wsl -d Ubuntu -- bash -lc "cd {shlex.quote(wsl_root)} && '
        f'source .venv/bin/activate && {" ".join(args)}"'
    )


def _chmod_0600(path: Path) -> None:
    """Best-effort set POSIX 0600 permissions on secret-bearing files."""
    if sys.platform == "win32":
        return
    try:
        os.chmod(path, 0o600)
    except OSError:
        pass


def _write_text_if_changed(path: Path, content: str, *, chmod_0600: bool = False) -> None:
    """Write file only when missing or content differs, preserving idempotency."""
    path.parent.mkdir(parents=True, exist_ok=True)
    if not path.exists() or path.read_text(encoding="utf-8") != content:
        path.write_text(content, encoding="utf-8")
    if chmod_0600:
        _chmod_0600(path)


_deep_merge = deep_merge_dicts
_reject_bool_int_fields = reject_bool_int_fields
_merged_module_dict = merge_node_module_dict
_effective_modules = effective_node_modules


def _read_existing_credentials(node_name: str) -> dict[str, Any]:
    """Read persisted credentials.json for a node if present and valid."""
    cred_path = OUTPUT_DIR / node_name / "credentials.json"
    if not cred_path.exists():
        return {}
    try:
        data = json.loads(cred_path.read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, json.JSONDecodeError):
        return {}


def _build_singbox_client_config(rp: dict[str, Any]) -> dict[str, Any]:
    """Build a valid sing-box v1.10+ client JSON configuration for a node."""
    protocol = rp["protocol"]
    tls_block: dict[str, Any] = {
        "enabled": True,
        "server_name": rp["tls_sni"],
    }
    if rp["tls_insecure"]:
        tls_block["insecure"] = True

    if protocol == "vless_ws":
        outbound: dict[str, Any] = {
            "type": "vless",
            "tag": "proxy",
            "server": rp["endpoint_host"],
            "server_port": rp["endpoint_port"],
            "uuid": rp["uuid"],
            "transport": {"type": "ws", "path": rp["ws_path"]},
        }
        if rp["tls_enabled"]:
            outbound["tls"] = tls_block
    elif protocol == "trojan":
        outbound = {
            "type": "trojan",
            "tag": "proxy",
            "server": rp["endpoint_host"],
            "server_port": rp["endpoint_port"],
            "password": rp["password"],
            "tls": tls_block if rp["tls_enabled"] else {"enabled": False},
        }
    else:
        outbound = {
            "type": "shadowsocks",
            "tag": "proxy",
            "server": rp["endpoint_host"],
            "server_port": rp["endpoint_port"],
            "method": rp.get("ss_method", "aes-256-gcm"),
            "password": rp["password"],
        }

    return {
        "log": {"level": "info"},
        "inbounds": [
            {
                "type": "mixed",
                "tag": "mixed-in",
                "listen": "127.0.0.1",
                "listen_port": rp["local_socks_port"],
            }
        ],
        "outbounds": [
            outbound,
            {"type": "direct", "tag": "direct"},
            {"type": "block", "tag": "block"},
        ],
        "route": {
            "final": "proxy",
            "rules": [{"ip_is_private": True, "outbound": "direct"}],
        },
    }


def _build_share_link(rp: dict[str, Any]) -> str:
    """Build a standard client share URI for vless_ws, trojan, or shadowsocks."""
    host = rp["endpoint_host"]
    uri_host = f"[{host}]" if ":" in host and not host.startswith("[") else host
    port = rp["endpoint_port"]
    tag = urllib.parse.quote(f"{rp['node']}-{rp['mode']}")
    security = "tls" if rp["tls_enabled"] else "none"

    if rp["protocol"] == "vless_ws":
        enc_path = urllib.parse.quote(rp["ws_path"], safe="/")
        query = f"type=ws&path={enc_path}&security={security}"
        if rp["tls_enabled"]:
            query += f"&sni={urllib.parse.quote(rp['tls_sni'])}"
        if rp["tls_insecure"]:
            query += "&allowInsecure=1"
        return f"vless://{rp['uuid']}@{uri_host}:{port}?{query}#{tag}\n"

    if rp["protocol"] == "trojan":
        enc_pass = urllib.parse.quote(rp["password"], safe="")
        query = f"security={security}"
        if rp["tls_enabled"]:
            query += f"&sni={urllib.parse.quote(rp['tls_sni'])}"
        if rp["tls_insecure"]:
            query += "&allowInsecure=1"
        return f"trojan://{enc_pass}@{uri_host}:{port}?{query}#{tag}\n"

    ss_method = rp.get("ss_method", "aes-256-gcm")
    raw_cred = f"{ss_method}:{rp['password']}".encode()
    b64 = base64.urlsafe_b64encode(raw_cred).decode("ascii").rstrip("=")
    return f"ss://{b64}@{uri_host}:{port}#{tag}\n"


def _upstream_info(up: Any) -> tuple[str, str, int, bool] | None:
    """Extract (type, host, port, has_auth) from an upstream_proxy dict or model."""
    if up is None:
        return None
    if isinstance(up, dict):
        raw_port = up.get("port")
        if isinstance(raw_port, bool):
            port = 0
        elif isinstance(raw_port, int):
            port = raw_port
        elif isinstance(raw_port, str):
            try:
                port = int(raw_port.strip())
            except ValueError:
                port = 0
        else:
            port = 0
        return (
            str(up.get("type") or ""),
            str(up.get("host") or ""),
            port,
            bool(up.get("username") or up.get("password")),
        )
    if isinstance(up, UpstreamProxyConfig):
        return (
            str(up.type),
            str(up.host),
            int(up.port),
            bool(up.username or up.password),
        )
    return None


def _prune_stale_proxy_outputs(active_nodes: set[str]) -> None:
    """Remove stale managed output/<node>/ directories and summary.json when inactive."""
    if not OUTPUT_DIR.is_dir():
        return
    for entry in OUTPUT_DIR.iterdir():
        if (
            entry.is_dir()
            and entry.name not in active_nodes
            and any(
                (entry / fname).exists()
                for fname in ("credentials.json", "client.json", "links.txt")
            )
        ):
            shutil.rmtree(entry, ignore_errors=True)
    if not active_nodes:
        (OUTPUT_DIR / "summary.json").unlink(missing_ok=True)


def _write_proxy_outputs(resolved_proxies: dict[str, dict[str, Any]]) -> None:
    """Persist credentials, sing-box client configs, share links, and sanitized summary."""
    summary_nodes: dict[str, Any] = {}

    for node_name, rp in resolved_proxies.items():
        node_out = OUTPUT_DIR / node_name
        cred_payload = {
            "node": node_name,
            "uuid": rp["uuid"],
            "password": rp["password"],
            "protocol": rp["protocol"],
            "mode": rp["mode"],
        }
        _write_text_if_changed(
            node_out / "credentials.json",
            json.dumps(cred_payload, indent=2, ensure_ascii=False) + "\n",
            chmod_0600=True,
        )

        client_cfg = _build_singbox_client_config(rp)
        _write_text_if_changed(
            node_out / "client.json",
            json.dumps(client_cfg, indent=2, ensure_ascii=False) + "\n",
        )

        share_link = _build_share_link(rp)
        _write_text_if_changed(node_out / "links.txt", share_link)

        chain = ["client", node_name]
        tail = rp
        if tail["mode"] == "relay" and tail["landing_node"] and tail["landing_node"] in resolved_proxies:
            landing_rp = resolved_proxies[tail["landing_node"]]
            chain.append(landing_rp["node"])
            tail = landing_rp
        up_tail = _upstream_info(tail["upstream_proxy"])
        if up_tail is not None:
            up_type, up_host, up_port, _ = up_tail
            chain.append(f"upstream:{up_type}:{up_host}:{up_port}")

        up_own = _upstream_info(rp["upstream_proxy"])
        sanitized_upstream = (
            {
                "type": up_own[0],
                "host": up_own[1],
                "port": up_own[2],
                "has_auth": up_own[3],
            }
            if up_own is not None
            else None
        )

        summary_nodes[node_name] = {
            "role": rp["role"],
            "mode": rp["mode"],
            "protocol": rp["protocol"],
            "endpoint": f"{rp['endpoint_host']}:{rp['endpoint_port']}",
            "tls": rp["tls_enabled"],
            "landing_node": rp["landing_node"],
            "chain": chain,
            "upstream_proxy": sanitized_upstream,
            "artifacts": {
                "credentials": f"{node_name}/credentials.json",
                "client_config": f"{node_name}/client.json",
                "links": f"{node_name}/links.txt",
            },
        }

    summary_payload = {"nodes": summary_nodes}
    _write_text_if_changed(
        OUTPUT_DIR / "summary.json",
        json.dumps(summary_payload, indent=2, ensure_ascii=False) + "\n",
    )
    _prune_stale_proxy_outputs(set(resolved_proxies.keys()))


def _load_config(config_path: Path) -> ForgeConfig:
    """Load and validate config.yaml via Pydantic with user-friendly errors."""
    if not config_path.exists():
        console.print(f"[red]找不到配置文件: {config_path}，请先运行 vps-forge init[/red]")
        raise typer.Exit(1)

    try:
        text = config_path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        console.print(f"[red]读取配置文件失败 ({config_path}): {exc}[/red]")
        raise typer.Exit(1) from exc

    try:
        raw = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        mark = getattr(exc, "problem_mark", None)
        loc = f"（第 {mark.line + 1} 行，第 {mark.column + 1} 列）" if mark is not None else ""
        console.print(
            Panel(
                f"[red]YAML 语法解析失败 {loc}[/red]\n\n{exc}",
                title="配置文件格式错误",
                border_style="red",
            )
        )
        raise typer.Exit(1) from exc

    if not isinstance(raw, dict):
        console.print("[red]配置文件顶层必须是 YAML 映射（包含 global 与 nodes）[/red]")
        raise typer.Exit(1)

    try:
        return ForgeConfig.model_validate(raw)
    except ValidationError as exc:
        lines = []
        for err in exc.errors():
            loc = ".".join(str(part) for part in err.get("loc", ())) or "<root>"
            lines.append(f"- [bold]{loc}[/bold]: {err.get('msg', '校验失败')}")
        console.print(
            Panel(
                "\n".join(lines),
                title="配置校验失败",
                border_style="red",
            )
        )
        raise typer.Exit(1) from exc


def _load_and_compile(config_path: Path, dry_run: bool = False) -> ForgeConfig:
    """Validate config.yaml and compile dynamic Ansible inventory, host_vars, and outputs."""
    cfg = _load_config(config_path)

    # Pass 1: merge module_vars overrides and resolve proxy_stack secrets/endpoints (order-independent).
    active_modules_by_node: dict[str, list[str]] = {}
    merged_modules_by_node: dict[str, dict[str, dict[str, Any] | None]] = {}
    resolved_proxies: dict[str, dict[str, Any]] = {}

    for node in cfg.nodes:
        merged_mods: dict[str, dict[str, Any] | None] = {}
        for mod_name in ("caddy_tls", "proxy_stack", "monitor"):
            try:
                merged_mods[mod_name] = _merged_module_dict(node, mod_name, validate=True)
            except ValidationError as exc:
                lines = []
                for err in exc.errors():
                    loc = ".".join(str(part) for part in err.get("loc", ())) or "<root>"
                    lines.append(
                        f"- [bold]nodes.{node.name}.module_vars.{mod_name}.{loc}[/bold]: "
                        f"{err.get('msg', '校验失败')}"
                    )
                console.print(
                    Panel(
                        "\n".join(lines),
                        title="配置校验失败",
                        border_style="red",
                    )
                )
                raise typer.Exit(1) from exc
            except ValueError as exc:
                console.print(
                    Panel(
                        f"- [bold]nodes.{node.name}.module_vars.{mod_name}[/bold]: {exc}",
                        title="配置校验失败",
                        border_style="red",
                    )
                )
                raise typer.Exit(1) from exc
        merged_modules_by_node[node.name] = merged_mods
        active_mods = _effective_modules(node, merged_mods)
        active_modules_by_node[node.name] = active_mods
        ps = merged_mods["proxy_stack"]
        if "proxy_stack" not in active_mods or ps is None:
            continue

        existing_creds = _read_existing_credentials(node.name)
        existing_uuid = existing_creds.get("uuid")
        existing_password = existing_creds.get("password")

        cfg_uuid = ps.get("uuid")
        cfg_password = ps.get("password")
        if dry_run:
            fallback_uuid = str(uuid.uuid5(uuid.NAMESPACE_DNS, f"vps-forge-dry-run:{node.name}"))
            fallback_password = (
                base64.urlsafe_b64encode(
                    hashlib.sha256(f"vps-forge-dry-run:{node.name}".encode()).digest()[:18]
                )
                .decode("ascii")
                .rstrip("=")
            )
        else:
            fallback_uuid = str(uuid.uuid4())
            fallback_password = secrets.token_urlsafe(24)

        resolved_uuid = (
            (cfg_uuid if isinstance(cfg_uuid, str) and cfg_uuid else None)
            or (existing_uuid if isinstance(existing_uuid, str) and existing_uuid else None)
            or fallback_uuid
        )
        resolved_password = (
            (cfg_password if isinstance(cfg_password, str) and cfg_password else None)
            or (
                existing_password
                if isinstance(existing_password, str) and existing_password
                else None
            )
            or fallback_password
        )

        raw_ss_method = ps.get("ss_method")
        if raw_ss_method is None:
            ss_method = "aes-256-gcm"
        elif isinstance(raw_ss_method, str) and raw_ss_method.strip() and not any(
            ch.isspace() for ch in raw_ss_method.strip()
        ):
            ss_method = raw_ss_method.strip()
        else:
            console.print(
                Panel(
                    f"- [bold]nodes.{node.name}.module_vars.proxy_stack.ss_method[/bold]: "
                    f"非法加密方式 {raw_ss_method!r}（必须为非空且不含空白字符的字符串）",
                    title="配置校验失败",
                    border_style="red",
                )
            )
            raise typer.Exit(1)

        endpoint_host = ps.get("public_host") or node.host
        endpoint_port = ps.get("public_port") or ps.get("listen_port", 10443)
        caddy = merged_mods["caddy_tls"]
        caddy_active = (
            "caddy_tls" in active_mods
            and caddy is not None
            and bool(caddy.get("enabled", False))
            and caddy.get("tls_mode", "acme") != "off"
            and caddy.get("mode", "reverse_proxy") in ("reverse_proxy", "both")
        )
        tls_enabled = bool(
            caddy_active
            and caddy is not None
            and endpoint_port == caddy.get("https_port", 443)
        )
        tls_insecure = bool(
            tls_enabled
            and caddy is not None
            and caddy.get("tls_mode") == "internal"
        )
        caddy_domain = caddy.get("domain") if caddy is not None else None
        tls_sni = (
            caddy_domain
            if (
                tls_enabled
                and isinstance(caddy_domain, str)
                and caddy_domain
                and caddy_domain.lower() != "localhost"
            )
            else endpoint_host
        )

        raw_socks_port = ps.get("local_socks_port")
        if (
            isinstance(raw_socks_port, int)
            and not isinstance(raw_socks_port, bool)
            and 1 <= raw_socks_port <= 65535
        ):
            client_socks_port = raw_socks_port
        elif raw_socks_port is None:
            client_socks_port = 10808
        else:
            console.print(
                Panel(
                    f"- [bold]nodes.{node.name}.proxy_stack.local_socks_port[/bold]: "
                    f"非法端口值 {raw_socks_port!r}（必须为 1-65535 的整数或 null）",
                    title="配置校验失败",
                    border_style="red",
                )
            )
            raise typer.Exit(1)

        resolved_proxies[node.name] = {
            "node": node.name,
            "role": node.role,
            "mode": ps.get("mode", "standalone"),
            "protocol": ps.get("protocol", "vless_ws"),
            "ss_method": ss_method,
            "ws_path": ps.get("ws_path", "/ws"),
            "uuid": resolved_uuid,
            "password": resolved_password,
            "endpoint_host": endpoint_host,
            "endpoint_port": endpoint_port,
            "local_socks_port": client_socks_port,
            "tls_enabled": tls_enabled,
            "tls_insecure": tls_insecure,
            "tls_sni": tls_sni,
            "landing_node": ps.get("landing_node"),
            "upstream_proxy": ps.get("upstream_proxy"),
        }

    # Pass 2: compile hosts.yml and per-node host_vars/<node>.yml.
    host_vars_dir = INVENTORY_FILE.parent / "host_vars"
    host_vars_dir.mkdir(parents=True, exist_ok=True)
    valid_names = {node.name for node in cfg.nodes}
    for old_var_file in host_vars_dir.glob("*.yml"):
        if old_var_file.stem not in valid_names:
            old_var_file.unlink()

    hosts: dict[str, dict[str, Any]] = {}
    for node in cfg.nodes:
        safe_key = _ensure_safe_key(node.name, node.ssh_private_key)
        live_port = _detect_live_ssh_port(node.host, node.target_ssh_port, node.initial_ssh_port)
        # 若目标端口已生效，优先尝试 admin_user；端口未变化时探测 admin_user 是否已可登录
        if live_port == node.target_ssh_port and node.target_ssh_port != node.initial_ssh_port:
            live_user = cfg.global_cfg.admin_user
        elif live_port == node.target_ssh_port == node.initial_ssh_port:
            live_user = _detect_live_ssh_user(
                node.host,
                live_port,
                safe_key,
                cfg.global_cfg.admin_user,
                node.initial_user,
            )
        else:
            live_user = node.initial_user
        active_mods = active_modules_by_node[node.name]
        merged_mods = merged_modules_by_node[node.name]
        hosts[node.name] = {
            "ansible_host": node.host,
            "ansible_port": live_port,
            "ansible_user": live_user,
            "ansible_ssh_private_key_file": safe_key,
            "node_role": node.role,
            "target_ssh_port": node.target_ssh_port,
            "ssh_public_key_path": node.ssh_public_key,
            "allow_ports": [p.model_dump() for p in node.allow_ports],
            "enabled_modules": active_mods,
        }

        node_host_vars: dict[str, Any] = {}
        merged_caddy = merged_mods["caddy_tls"]
        if "caddy_tls" in active_mods and merged_caddy is not None:
            node_host_vars["caddy_tls"] = copy.deepcopy(merged_caddy)

        merged_proxy = merged_mods["proxy_stack"]
        if "proxy_stack" in active_mods and merged_proxy is not None:
            proxy_dict = copy.deepcopy(merged_proxy)
            rp = resolved_proxies[node.name]
            proxy_dict["uuid"] = rp["uuid"]
            proxy_dict["password"] = rp["password"]
            landing_name = proxy_dict.get("landing_node")
            if proxy_dict.get("mode") == "relay":
                if not isinstance(landing_name, str) or landing_name not in resolved_proxies:
                    console.print(
                        Panel(
                            f"- [bold]nodes.{node.name}.proxy_stack.landing_node[/bold]: "
                            f"无法解析有效的落地节点 {landing_name!r}",
                            title="配置校验失败",
                            border_style="red",
                        )
                    )
                    raise typer.Exit(1)
                landing_rp = resolved_proxies[landing_name]
                proxy_dict["relay_target"] = {
                    "node": landing_rp["node"],
                    "host": landing_rp["endpoint_host"],
                    "port": landing_rp["endpoint_port"],
                    "protocol": landing_rp["protocol"],
                    "ss_method": landing_rp["ss_method"],
                    "ws_path": landing_rp["ws_path"],
                    "uuid": landing_rp["uuid"],
                    "password": landing_rp["password"],
                    "tls": landing_rp["tls_enabled"],
                    "tls_insecure": landing_rp["tls_insecure"],
                    "tls_sni": landing_rp["tls_sni"] if landing_rp["tls_enabled"] else "",
                }
            node_host_vars["proxy_stack"] = proxy_dict

        merged_monitor = merged_mods["monitor"]
        if "monitor" in active_mods and merged_monitor is not None:
            node_host_vars["monitor"] = copy.deepcopy(merged_monitor)

        node_host_vars["module_vars"] = copy.deepcopy(node.module_vars)
        for key, val in node.module_vars.items():
            if key not in _RESERVED_HOST_VARS:
                node_host_vars[key] = copy.deepcopy(val)

        has_secrets = "proxy_stack" in node_host_vars
        _write_text_if_changed(
            host_vars_dir / f"{node.name}.yml",
            yaml.safe_dump(node_host_vars, sort_keys=False, allow_unicode=True),
            chmod_0600=has_secrets,
        )

    inventory = {
        "all": {
            "vars": {
                "admin_user": cfg.global_cfg.admin_user,
                "timezone": cfg.global_cfg.timezone,
                "enable_bbr": cfg.global_cfg.enable_bbr,
                "swap_size_mb": cfg.global_cfg.swap_size_mb,
                "rollback_timeout_sec": cfg.global_cfg.rollback_timeout_sec,
            },
            "hosts": hosts,
        }
    }

    _write_text_if_changed(
        INVENTORY_FILE,
        yaml.safe_dump(inventory, sort_keys=False, allow_unicode=True),
    )

    if not dry_run:
        if resolved_proxies:
            _write_proxy_outputs(resolved_proxies)
        else:
            _prune_stale_proxy_outputs(set())

    return cfg


def _tcp_probe(host: str, port: int, timeout: float = 3.0) -> bool:
    """Run a non-intrusive TCP handshake probe against host:port."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def _parse_deep_probe_output(stdout: str) -> dict[str, str]:
    """Parse KEY=VALUE lines emitted by REMOTE_DEEP_CHECK_SCRIPT."""
    result: dict[str, str] = {}
    for line in stdout.splitlines():
        line = line.strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not key or not re.fullmatch(r"[A-Z0-9_]+", key):
            continue
        result[key] = value.strip()
    return result


def _deep_probe_node(node: NodeConfig, admin_user: str) -> tuple[bool, dict[str, str] | str]:
    """Run read-only remote inspection over SSH without altering local or remote state."""
    safe_key = _ensure_safe_key(node.name, node.ssh_private_key)
    live_port = _detect_live_ssh_port(node.host, node.target_ssh_port, node.initial_ssh_port)

    if live_port == node.target_ssh_port and node.target_ssh_port != node.initial_ssh_port:
        users = [admin_user]
    else:
        users = [node.initial_user]
        if admin_user not in users:
            users.append(admin_user)

    proxy_port: int | None = None
    if "proxy_stack" in node.modules:
        merged_ps = _merged_module_dict(node, "proxy_stack", validate=False)
        if merged_ps is None:
            ps_override = node.module_vars.get("proxy_stack")
            if isinstance(ps_override, dict):
                if ps_override.get("enabled", True):
                    override_port = ps_override.get("local_socks_port", 10808)
                    if (
                        isinstance(override_port, int)
                        and not isinstance(override_port, bool)
                        and 1 <= override_port <= 65535
                    ):
                        proxy_port = override_port
            else:
                proxy_port = 10808
        elif merged_ps.get("enabled", False):
            raw_port = merged_ps.get("local_socks_port")
            if (
                isinstance(raw_port, int)
                and not isinstance(raw_port, bool)
                and 1 <= raw_port <= 65535
            ):
                proxy_port = raw_port
    remote_script = (
        f"PROXY_SOCKS_PORT={proxy_port if proxy_port is not None else ''}\n"
        f"{REMOTE_DEEP_CHECK_SCRIPT}"
    )

    last_error = "SSH 连接失败"
    for user in users:
        cmd = [
            "ssh",
            "-o",
            "BatchMode=yes",
            "-o",
            "StrictHostKeyChecking=no",
            "-o",
            "UserKnownHostsFile=/dev/null",
            "-o",
            "ConnectTimeout=8",
            "-i",
            safe_key,
            "-p",
            str(live_port),
            f"{user}@{node.host}",
            remote_script,
        ]
        try:
            proc = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                timeout=30,
                check=False,
            )
        except FileNotFoundError:
            return False, "本机未找到 ssh 客户端"
        except subprocess.TimeoutExpired:
            last_error = f"SSH 巡检超时 ({user}@{node.host}:{live_port})"
            continue

        if proc.returncode == 0:
            parsed = _parse_deep_probe_output(proc.stdout)
            parsed["CONNECT"] = f"{user}@:{live_port}"
            return True, parsed

        stderr = (proc.stderr or "").strip()
        last_error = stderr.splitlines()[-1] if stderr else f"SSH 退出码 {proc.returncode}"

    return False, last_error


@app.command()
def init(
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("config.yaml"),
):
    """生成初始 config.yaml 配置模板。"""
    if config.exists():
        console.print(f"[yellow]{config} 已存在，跳过覆盖。[/yellow]")
        return
    config.parent.mkdir(parents=True, exist_ok=True)
    template_src = (
        ROOT_DIR / "config.example.yaml"
        if (ROOT_DIR / "config.example.yaml").is_file()
        else TEMPLATE_CONFIG
    )
    shutil.copy2(template_src, config)
    console.print(f"[green]已创建 {config}，请填入 VPS IP 与 SSH 密钥路径。[/green]")


@app.command()
def apply(
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("config.yaml"),
    dry_run: bool = typer.Option(False, "--dry-run", help="只做变更预览，不修改服务器"),
    tags: str | None = typer.Option(None, "--tags", "-t", help="只运行指定阶段，如 preflight,hardening"),
    limit: str | None = typer.Option(None, "--limit", "-l", help="只针对某一台 VPS 执行"),
):
    """编译配置并执行全自动 Ansible 编排。"""
    if sys.platform == "win32":
        wsl_cmd = _build_wsl_apply_command(config, dry_run, tags, limit)
        console.print(
            Panel(
                "[yellow]检测到当前运行在原生 Windows 环境，Ansible 控制端无法直接在此运行。[/yellow]\n\n"
                f"请在 WSL2 (Ubuntu) 中执行以下命令：\n[bold cyan]{wsl_cmd}[/bold cyan]\n\n"
                "[dim]首次使用请先在 WSL2 中运行: make setup[/dim]",
                title="Windows 控制端拦截提示",
                border_style="yellow",
            )
        )
        raise typer.Exit(1)

    _load_and_compile(config, dry_run=dry_run)

    cmd = [
        "ansible-playbook",
        "-i",
        str(INVENTORY_FILE),
        str(ANSIBLE_DIR / "site.yml"),
    ]
    if dry_run:
        cmd.extend(["--check", "--diff"])
    if tags:
        cmd.extend(["--tags", tags])
    if limit:
        cmd.extend(["--limit", limit])

    env = os.environ.copy()
    env["ANSIBLE_CONFIG"] = str(ANSIBLE_DIR / "ansible.cfg")

    console.print(f"[cyan]执行编排: {' '.join(cmd)}[/cyan]")
    try:
        result = subprocess.run(cmd, env=env, check=False)
    except FileNotFoundError as exc:
        console.print(
            "[red]未找到 ansible-playbook 命令，请先在 WSL2 中运行 make setup 或激活包含 Ansible 的虚拟环境。[/red]"
        )
        raise typer.Exit(1) from exc
    raise typer.Exit(result.returncode)


def _format_egress_badge(val: str) -> str:
    if val.startswith("ok:"):
        return f"[green]{val}[/green]"
    if val in ("NA", "-"):
        return f"[dim]{val}[/dim]"
    return f"[yellow]{val}[/yellow]"


@app.command()
def doctor(
    config: Annotated[Path, typer.Option("--config", "-c")] = Path("config.yaml"),
    deep: Annotated[
        bool,
        typer.Option("--deep", help="通过 SSH 执行远端只读深度巡检（绝不修改本机网络、路由或代理配置）"),
    ] = False,
):
    """本地零侵入端到端端口体检，可选 --deep 进行远端只读深度巡检。"""
    cfg = _load_config(config)

    table = Table(title="VPS-Forge 连通性体检报告（只读探针）")
    table.add_column("节点", style="bold")
    table.add_column("IP")
    table.add_column("目标 SSH 端口")
    table.add_column("业务 TCP 端口状态")

    for node in cfg.nodes:
        ssh_ok = _tcp_probe(node.host, node.target_ssh_port)
        ssh_str = (
            f"[green]OK ({node.target_ssh_port})[/green]"
            if ssh_ok
            else f"[red]FAIL ({node.target_ssh_port})[/red]"
        )

        port_checks: list[str] = []
        for rule in node.allow_ports:
            if rule.proto == "tcp":
                ok = _tcp_probe(node.host, rule.port)
                badge = (
                    f"[green]{rule.port}/tcp ✓[/green]"
                    if ok
                    else f"[yellow]{rule.port}/tcp 未监听[/yellow]"
                )
                port_checks.append(badge)
            else:
                port_checks.append(f"[dim]{rule.port}/udp (跳过TCP探测)[/dim]")

        table.add_row(node.name, node.host, ssh_str, ", ".join(port_checks) or "-")

    console.print(table)

    if not deep:
        return

    deep_table = Table(title="VPS-Forge 远端只读深度体检报告 (--deep)")
    deep_table.add_column("节点", style="bold")
    deep_table.add_column("SSH 端口")
    deep_table.add_column("UFW 状态与规则")
    deep_table.add_column("BBR / 队列")
    deep_table.add_column("Fail2ban")
    deep_table.add_column("Docker")
    deep_table.add_column("内存 / 磁盘")
    deep_table.add_column("容器健康")
    deep_table.add_column("远端出口")

    detail_lines: list[str] = []

    for node in cfg.nodes:
        ok, payload = _deep_probe_node(node, cfg.global_cfg.admin_user)
        if not ok:
            err = str(payload)
            deep_table.add_row(
                node.name,
                f"[red]巡检失败: {err}[/red]",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
                "-",
            )
            continue

        assert isinstance(payload, dict)
        ufw_status = payload.get("UFW_STATUS", "unknown")
        ufw_rules = payload.get("UFW_RULES", "none")
        ufw_str = f"{ufw_status} ({ufw_rules})"
        if ufw_status == "active":
            ufw_str = f"[green]{ufw_str}[/green]"

        bbr = payload.get("BBR", "unknown")
        bbr_str = f"[green]{bbr}[/green]" if bbr.startswith("bbr/") else f"[yellow]{bbr}[/yellow]"

        f2b = payload.get("FAIL2BAN", "inactive")
        f2b_str = f"[green]{f2b}[/green]" if f2b == "active" else f"[yellow]{f2b}[/yellow]"

        dck = payload.get("DOCKER", "inactive")
        dck_str = f"[green]{dck}[/green]" if dck == "active" else f"[yellow]{dck}[/yellow]"

        mem_disk = f"{payload.get('MEM', 'unknown')} | {payload.get('DISK', 'unknown')}"

        if "CONTAINERS_TOTAL" not in payload:
            containers_str = "-"
        else:
            c_run = payload.get("CONTAINERS_RUNNING", "0")
            c_tot = payload.get("CONTAINERS_TOTAL", "0")
            c_unhealthy = payload.get("CONTAINERS_UNHEALTHY", "0")
            c_details = payload.get("CONTAINER_DETAILS", "none")
            if c_details in ("docker_not_installed", "docker_unreachable"):
                containers_str = f"[yellow]{c_details}[/yellow]"
            elif c_unhealthy != "0":
                containers_str = f"[red]{c_run}/{c_tot} (异常:{c_unhealthy})[/red]"
            elif c_tot == "0":
                containers_str = "[dim]0/0[/dim]"
            else:
                containers_str = f"[green]{c_run}/{c_tot} 健康[/green]"
            if c_details not in ("", "none", "docker_not_installed", "docker_unreachable"):
                detail_lines.append(f"[dim]容器明细 ({node.name}): {c_details}[/dim]")

        if "EGRESS_DIRECT" not in payload and "EGRESS_PROXY" not in payload:
            egress_str = "-"
        else:
            ed = payload.get("EGRESS_DIRECT", "NA")
            ep = payload.get("EGRESS_PROXY", "NA")
            egress_str = f"{_format_egress_badge(ed)} / {_format_egress_badge(ep)}"

        deep_table.add_row(
            node.name,
            payload.get("SSH_PORTS", "unknown"),
            ufw_str,
            bbr_str,
            f2b_str,
            dck_str,
            mem_disk,
            containers_str,
            egress_str,
        )

    console.print(deep_table)
    for line in detail_lines:
        console.print(line)


if __name__ == "__main__":
    app()
