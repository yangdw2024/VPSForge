"""Tier 5 white-box adversarial tests for confirmed vps-forge gaps (GAP-01..GAP-14)."""

from __future__ import annotations

import base64
import importlib.util
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import threading
from pathlib import Path
from unittest.mock import MagicMock, patch

import jinja2
import pytest
import typer
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from scripts import smoke_test
from vps_forge import cli
from vps_forge.schema import ForgeConfig

runner = CliRunner()
REPO_ROOT = Path(__file__).resolve().parent.parent


def _write_keypair(tmp_path: Path) -> tuple[Path, Path]:
    priv = tmp_path / "id_ed25519"
    pub = tmp_path / "id_ed25519.pub"
    priv.write_text("PRIVATE_KEY_DATA\n", encoding="utf-8")
    pub.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest test@vps-forge\n", encoding="utf-8")
    return priv, pub


def _base_cfg(priv: Path, pub: Path, nodes: list[dict] | None = None) -> dict:
    if nodes is None:
        nodes = [
            {
                "name": "node-1",
                "role": "edge",
                "host": "198.51.100.10",
                "initial_ssh_port": 22,
                "target_ssh_port": 2222,
                "initial_user": "root",
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "allow_ports": [{"port": 443, "proto": "tcp"}],
                "modules": ["docker_base"],
            }
        ]
    return {
        "global": {
            "admin_user": "ops",
            "timezone": "UTC",
            "enable_bbr": True,
            "swap_size_mb": 2048,
            "rollback_timeout_sec": 180,
        },
        "nodes": nodes,
    }


# ---------------------------------------------------------------------------
# GAP-01: caddy_tls + non-WS proxy_stack & masquerade TLS mismatch
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("caddy_mode", ["reverse_proxy", "both"])
@pytest.mark.parametrize("proto", ["trojan", "shadowsocks"])
def test_tier5_gap01_rejects_non_ws_proxy_behind_caddy_http_proxy(
    tmp_path: Path,
    caddy_mode: str,
    proto: str,
) -> None:
    priv, pub = _write_keypair(tmp_path)
    cfg = _base_cfg(
        priv,
        pub,
        nodes=[
            {
                "name": "edge-1",
                "host": "198.51.100.10",
                "initial_ssh_port": 22,
                "target_ssh_port": 2222,
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["docker_base", "caddy_tls", "proxy_stack"],
                "caddy_tls": {
                    "domain": "edge.example.com",
                    "tls_mode": "acme",
                    "mode": caddy_mode,
                    "upstream": "127.0.0.1:10443",
                    "https_port": 443,
                },
                "proxy_stack": {
                    "mode": "standalone",
                    "protocol": proto,
                    "listen_host": "127.0.0.1",
                    "listen_port": 10443,
                    "public_host": "edge.example.com",
                    "public_port": 443,
                },
            }
        ],
    )
    with pytest.raises(ValidationError, match="vless_ws"):
        ForgeConfig.model_validate(cfg)

    # Also rejected when introduced via module_vars override
    cfg_mv = _base_cfg(
        priv,
        pub,
        nodes=[
            {
                "name": "edge-mv",
                "host": "198.51.100.10",
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["docker_base", "caddy_tls", "proxy_stack"],
                "caddy_tls": {
                    "domain": "edge.example.com",
                    "tls_mode": "internal",
                    "mode": "masquerade",
                    "https_port": 443,
                },
                "proxy_stack": {
                    "mode": "standalone",
                    "protocol": "vless_ws",
                    "public_port": 443,
                },
                "module_vars": {
                    "caddy_tls": {"mode": caddy_mode},
                    "proxy_stack": {"protocol": proto},
                },
            }
        ],
    )
    with pytest.raises(ValidationError, match="vless_ws"):
        ForgeConfig.model_validate(cfg_mv)


def test_tier5_gap01_masquerade_caddy_does_not_mark_proxy_tls_enabled(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv, pub = _write_keypair(tmp_path)
    cfg = _base_cfg(
        priv,
        pub,
        nodes=[
            {
                "name": "masq-1",
                "host": "198.51.100.10",
                "initial_ssh_port": 22,
                "target_ssh_port": 2222,
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["docker_base", "caddy_tls", "proxy_stack"],
                "caddy_tls": {
                    "domain": "masq.example.com",
                    "tls_mode": "acme",
                    "mode": "masquerade",
                    "https_port": 443,
                },
                "proxy_stack": {
                    "mode": "standalone",
                    "protocol": "trojan",
                    "listen_port": 10443,
                    "public_port": 443,
                },
            }
        ],
    )
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)
    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)

    summary = json.loads((out_dir / "summary.json").read_text(encoding="utf-8"))
    assert summary["nodes"]["masq-1"]["tls"] is False


# ---------------------------------------------------------------------------
# GAP-02: initial_ssh_port == target_ssh_port live_user detection
# ---------------------------------------------------------------------------


def test_tier5_gap02_same_ssh_port_probes_admin_user_after_hardening(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv, pub = _write_keypair(tmp_path)
    cfg = _base_cfg(
        priv,
        pub,
        nodes=[
            {
                "name": "same-port",
                "host": "198.51.100.10",
                "initial_ssh_port": 2222,
                "target_ssh_port": 2222,
                "initial_user": "root",
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["docker_base"],
            }
        ],
    )
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    inv_file = tmp_path / "inventory" / "hosts.yml"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "keys")

    with (
        patch.object(cli, "_detect_live_ssh_port", return_value=2222),
        patch.object(cli, "_detect_live_ssh_user", return_value="ops"),
    ):
        cli._load_and_compile(cfg_file)

    inv = yaml.safe_load(inv_file.read_text(encoding="utf-8"))
    assert inv["all"]["hosts"]["same-port"]["ansible_user"] == "ops"


def test_tier5_gap02_detect_live_ssh_user_checks_ssh_banner_before_spawning_ssh(
    tmp_path: Path,
) -> None:
    # 1. Socket that closes without an SSH- banner must NOT invoke subprocess.run("ssh")
    srv_plain = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_plain.bind(("127.0.0.1", 0))
    srv_plain.listen(4)
    plain_port = srv_plain.getsockname()[1]

    def _accept_close() -> None:
        conn, _ = srv_plain.accept()
        conn.close()

    t1 = threading.Thread(target=_accept_close, daemon=True)
    t1.start()
    try:
        with patch.object(cli.subprocess, "run") as mock_run:
            user = cli._detect_live_ssh_user(
                "127.0.0.1", plain_port, str(tmp_path / "id_ed25519"), "ops", "root"
            )
        assert user == "root"
        mock_run.assert_not_called()
    finally:
        srv_plain.close()
        t1.join(timeout=1.0)

    # 2. Socket emitting SSH-2.0 banner probes ssh and picks admin_user on rc=0, initial_user on rc!=0
    srv_ssh = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv_ssh.bind(("127.0.0.1", 0))
    srv_ssh.listen(4)
    ssh_port = srv_ssh.getsockname()[1]

    def _accept_banner() -> None:
        for _ in range(2):
            conn, _ = srv_ssh.accept()
            conn.sendall(b"SSH-2.0-OpenSSH_9.6\r\n")
            conn.close()

    t2 = threading.Thread(target=_accept_banner, daemon=True)
    t2.start()
    try:
        with patch.object(
            cli.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["ssh"], 0, "", ""),
        ) as mock_run_ok:
            assert (
                cli._detect_live_ssh_user(
                    "127.0.0.1", ssh_port, str(tmp_path / "id_ed25519"), "ops", "root"
                )
                == "ops"
            )
            assert mock_run_ok.call_count == 1
            assert "ops@127.0.0.1" in mock_run_ok.call_args.args[0]

        with patch.object(
            cli.subprocess,
            "run",
            return_value=subprocess.CompletedProcess(["ssh"], 255, "", "Permission denied"),
        ):
            assert (
                cli._detect_live_ssh_user(
                    "127.0.0.1", ssh_port, str(tmp_path / "id_ed25519"), "ops", "root"
                )
                == "root"
            )
    finally:
        srv_ssh.close()
        t2.join(timeout=1.0)


# ---------------------------------------------------------------------------
# GAP-03: module_vars.proxy_stack.ss_method consistency
# ---------------------------------------------------------------------------


def test_tier5_gap03_ss_method_override_consistent_across_client_links_and_relay(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv, pub = _write_keypair(tmp_path)
    cfg = _base_cfg(
        priv,
        pub,
        nodes=[
            {
                "name": "relay-1",
                "role": "relay",
                "host": "198.51.100.1",
                "initial_ssh_port": 22,
                "target_ssh_port": 2222,
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["proxy_stack"],
                "proxy_stack": {
                    "mode": "relay",
                    "landing_node": "land-1",
                    "protocol": "vless_ws",
                },
            },
            {
                "name": "land-1",
                "role": "landing",
                "host": "198.51.100.2",
                "initial_ssh_port": 22,
                "target_ssh_port": 2222,
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["proxy_stack"],
                "proxy_stack": {
                    "mode": "landing",
                    "protocol": "shadowsocks",
                    "password": "ss-password",
                },
                "module_vars": {
                    "proxy_stack": {"ss_method": "chacha20-ietf-poly1305"},
                },
            },
        ],
    )
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)

    client_cfg = json.loads((out_dir / "land-1" / "client.json").read_text(encoding="utf-8"))
    assert client_cfg["outbounds"][0]["method"] == "chacha20-ietf-poly1305"

    share_link = (out_dir / "land-1" / "links.txt").read_text(encoding="utf-8").strip()
    expected_b64 = base64.urlsafe_b64encode(b"chacha20-ietf-poly1305:ss-password").decode().rstrip("=")
    assert share_link.startswith(f"ss://{expected_b64}@198.51.100.2:10443#")

    relay_hv = yaml.safe_load((inv_file.parent / "host_vars" / "relay-1.yml").read_text(encoding="utf-8"))
    assert relay_hv["proxy_stack"]["relay_target"]["ss_method"] == "chacha20-ietf-poly1305"


@pytest.mark.parametrize("bad_method", ["", "   ", "aes 256", 123, True])
def test_tier5_gap03_invalid_ss_method_override_fails_cleanly(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    bad_method: object,
) -> None:
    priv, pub = _write_keypair(tmp_path)
    cfg = _base_cfg(
        priv,
        pub,
        nodes=[
            {
                "name": "ss-bad",
                "host": "198.51.100.2",
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["proxy_stack"],
                "proxy_stack": {"mode": "standalone", "protocol": "shadowsocks"},
                "module_vars": {"proxy_stack": {"ss_method": bad_method}},
            }
        ],
    )
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    monkeypatch.setattr(cli, "INVENTORY_FILE", tmp_path / "inventory" / "hosts.yml")
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", tmp_path / "output")

    with (
        patch.object(cli, "_detect_live_ssh_port", return_value=22),
        pytest.raises(typer.Exit) as exc_info,
    ):
        cli._load_and_compile(cfg_file)
    assert exc_info.value.exit_code == 1


# ---------------------------------------------------------------------------
# GAP-04: Stale output/ cleanup when proxy_stack disabled/removed
# ---------------------------------------------------------------------------


def test_tier5_gap04_disabling_proxy_stack_prunes_stale_output_artifacts(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv, pub = _write_keypair(tmp_path)
    cfg_file = tmp_path / "config.yaml"
    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    cfg1 = _base_cfg(
        priv,
        pub,
        nodes=[
            {
                "name": "n1",
                "host": "198.51.100.1",
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["proxy_stack"],
            },
            {
                "name": "n2",
                "host": "198.51.100.2",
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["proxy_stack"],
            },
        ],
    )
    cfg_file.write_text(yaml.safe_dump(cfg1), encoding="utf-8")
    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)
    assert (out_dir / "n1" / "client.json").is_file()
    assert (out_dir / "n2" / "client.json").is_file()

    # Disable proxy_stack on n2 only -> n2 output artifacts pruned
    cfg2 = _base_cfg(priv, pub, nodes=[cfg1["nodes"][0]])
    cfg_file.write_text(yaml.safe_dump(cfg2), encoding="utf-8")
    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)
    assert not (out_dir / "n2").exists()
    assert (out_dir / "n1" / "client.json").is_file()

    # Disable proxy_stack on all nodes -> summary.json and n1 pruned
    cfg3 = _base_cfg(
        priv,
        pub,
        nodes=[{**cfg1["nodes"][0], "modules": ["docker_base"]}],
    )
    cfg_file.write_text(yaml.safe_dump(cfg3), encoding="utf-8")
    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)
    assert not (out_dir / "n1").exists()
    assert not (out_dir / "summary.json").exists()


# ---------------------------------------------------------------------------
# GAP-05: Schema bool-as-int, admin_user/initial_user, masquerade_root spaces
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("mutator", "desc"),
    [
        (lambda d: d["global"].__setitem__("swap_size_mb", True), "global.swap_size_mb=True"),
        (lambda d: d["global"].__setitem__("rollback_timeout_sec", True), "global.rollback_timeout_sec=True"),
        (lambda d: d["global"].__setitem__("admin_user", "bad user"), "global.admin_user space"),
        (lambda d: d["global"].__setitem__("admin_user", "ops:root"), "global.admin_user colon"),
        (lambda d: d["global"].__setitem__("admin_user", "ops\nroot"), "global.admin_user newline"),
        (lambda d: d["global"].__setitem__("admin_user", ""), "global.admin_user empty"),
        (lambda d: d["nodes"][0].__setitem__("initial_ssh_port", True), "initial_ssh_port=True"),
        (lambda d: d["nodes"][0].__setitem__("target_ssh_port", False), "target_ssh_port=False"),
        (lambda d: d["nodes"][0].__setitem__("initial_user", "bad user"), "initial_user space"),
        (lambda d: d["nodes"][0].__setitem__("initial_user", "root:wheel"), "initial_user colon"),
        (lambda d: d["nodes"][0].__setitem__("initial_user", "123root"), "initial_user leading digit"),
        (lambda d: d["nodes"][0].__setitem__("allow_ports", [{"port": True, "proto": "tcp"}]), "allow_ports.port=True"),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["caddy_tls"], "caddy_tls": {"tls_mode": "internal", "http_port": True}}
            ),
            "caddy_tls.http_port=True",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["caddy_tls"], "caddy_tls": {"tls_mode": "internal", "https_port": True}}
            ),
            "caddy_tls.https_port=True",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["caddy_tls"], "caddy_tls": {"tls_mode": "internal", "masquerade_root": "/srv/my site"}}
            ),
            "caddy_tls.masquerade_root whitespace",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["caddy_tls"], "caddy_tls": {"tls_mode": "internal", "domain": "bad domain"}}
            ),
            "caddy_tls.domain whitespace",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["caddy_tls"], "caddy_tls": {"tls_mode": "internal", "upstream": "127.0.0.1:8080\nfoo"}}
            ),
            "caddy_tls.upstream newline",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["proxy_stack"], "proxy_stack": {"listen_port": True}}
            ),
            "proxy_stack.listen_port=True",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["proxy_stack"], "proxy_stack": {"public_port": True}}
            ),
            "proxy_stack.public_port=True",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["proxy_stack"], "proxy_stack": {"local_socks_port": False}}
            ),
            "proxy_stack.local_socks_port=False",
        ),
        (
            lambda d: d["nodes"][0].update(
                {
                    "modules": ["proxy_stack"],
                    "proxy_stack": {"upstream_proxy": {"type": "socks", "host": "1.2.3.4", "port": True}},
                }
            ),
            "upstream_proxy.port=True",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["monitor"], "monitor": {"port": True}}
            ),
            "monitor.port=True",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["monitor"], "monitor": {"health_port": True}}
            ),
            "monitor.health_port=True",
        ),
        (
            lambda d: d["nodes"][0].update(
                {"modules": ["monitor"], "monitor": {"scrape_interval_sec": False}}
            ),
            "monitor.scrape_interval_sec=False",
        ),
    ],
)
def test_tier5_gap05_schema_rejects_bool_ports_bad_users_and_whitespace_paths(
    tmp_path: Path,
    mutator,
    desc: str,
) -> None:
    priv, pub = _write_keypair(tmp_path)
    cfg = _base_cfg(priv, pub)
    mutator(cfg)
    with pytest.raises(ValidationError, match=r".+"):
        ForgeConfig.model_validate(cfg)


def test_tier5_gap05_caddyfile_quotes_masquerade_root_safely() -> None:
    templates_dir = REPO_ROOT / "ansible" / "roles" / "modules" / "caddy_tls" / "templates"
    defaults = yaml.safe_load(
        (REPO_ROOT / "ansible" / "roles" / "modules" / "caddy_tls" / "defaults" / "main.yml").read_text(encoding="utf-8")
    )["caddy_tls"]
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(templates_dir)),
        undefined=jinja2.StrictUndefined,
    )
    rendered = env.get_template("Caddyfile.j2").render(
        _caddy_tls={**defaults, "tls_mode": "internal", "mode": "masquerade", "masquerade_root": "/srv/www"}
    )
    assert "root * /srv/www" in rendered

    rendered_spaced_masq = env.get_template("Caddyfile.j2").render(
        _caddy_tls={**defaults, "tls_mode": "internal", "mode": "masquerade", "masquerade_root": "/srv/my site"}
    )
    assert 'root * "/srv/my site"' in rendered_spaced_masq

    rendered_spaced_both = env.get_template("Caddyfile.j2").render(
        _caddy_tls={**defaults, "tls_mode": "internal", "mode": "both", "masquerade_root": "/srv/my site"}
    )
    assert 'root * "/srv/my site"' in rendered_spaced_both


# ---------------------------------------------------------------------------
# GAP-06: REMOTE_DEEP_CHECK_SCRIPT curl retry & --noproxy '*'
# ---------------------------------------------------------------------------


def test_tier5_gap06_remote_deep_check_retries_transient_tls_and_bypasses_env_proxy(
    tmp_path: Path,
) -> None:
    if os.name == "nt":
        pytest.skip("POSIX sh stub execution is not supported on native Windows")
    sh_bin = shutil.which("sh")
    if not sh_bin:
        pytest.skip("POSIX sh not available")

    mock_bin = tmp_path / "mock_bin"
    mock_bin.mkdir()
    count_file = tmp_path / "curl_count"
    args_file = tmp_path / "curl_args"

    curl_stub = mock_bin / "curl"
    curl_stub.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{args_file}"\n'
        f'cnt=$(cat "{count_file}" 2>/dev/null || echo 0)\n'
        "cnt=$((cnt + 1))\n"
        f'echo "$cnt" > "{count_file}"\n'
        'if [ "$cnt" -eq 1 ] || [ "$cnt" -eq 3 ]; then exit 28; fi\n'
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "--socks5-hostname" ]; then\n'
        '    echo "198.51.100.77"\n'
        "    exit 0\n"
        "  fi\n"
        "done\n"
        'echo "203.0.113.50"\n',
        encoding="utf-8",
    )
    curl_stub.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{mock_bin}:{env.get('PATH', '/usr/bin:/bin')}"
    env["HTTPS_PROXY"] = "http://127.0.0.1:9999"

    res = subprocess.run(
        [sh_bin, "-s"],
        input=f"PROXY_SOCKS_PORT=10808\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n",
        text=True,
        capture_output=True,
        env=env,
        check=False,
    )
    assert res.returncode == 0
    parsed = cli._parse_deep_probe_output(res.stdout)
    assert parsed["EGRESS_DIRECT"] == "ok:203.0.113.50"
    assert parsed["EGRESS_PROXY"] == "ok:198.51.100.77"
    args_text = args_file.read_text(encoding="utf-8")
    assert "--noproxy *" in args_text
    assert "--connect-timeout 3 --max-time 6" in args_text
    assert int(count_file.read_text(encoding="utf-8").strip()) == 4


# ---------------------------------------------------------------------------
# GAP-07: cli apply missing ansible-playbook fails cleanly without traceback
# ---------------------------------------------------------------------------


def test_tier5_gap07_apply_missing_ansible_playbook_friendly_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv, pub = _write_keypair(tmp_path)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(_base_cfg(priv, pub)), encoding="utf-8")
    monkeypatch.setattr(cli, "INVENTORY_FILE", tmp_path / "inventory" / "hosts.yml")
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "keys")
    monkeypatch.setattr(cli.sys, "platform", "linux")

    with (
        patch.object(cli, "_detect_live_ssh_port", return_value=22),
        patch.object(cli.subprocess, "run", side_effect=FileNotFoundError("ansible-playbook")),
    ):
        res = runner.invoke(cli.app, ["apply", "-c", str(cfg_file)])

    assert res.exit_code == 1
    assert res.exception is None or isinstance(res.exception, SystemExit)
    assert "ansible-playbook" in res.stdout


# ---------------------------------------------------------------------------
# GAP-08: Preload cache corruption & Popen OSError resilience
# ---------------------------------------------------------------------------


def test_tier5_gap08_smoke_preload_handles_corrupt_manifest_and_popen_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    cache_dir = tmp_path / "cache"
    cache_dir.mkdir()
    (cache_dir / "images.tar").write_bytes(b"FAKE_TAR")
    (cache_dir / "images.manifest").write_bytes(b"\xff\xfe\xfd\x80")

    monkeypatch.setattr(smoke_test, "_user_cache_dir", lambda: cache_dir)
    monkeypatch.setattr(
        smoke_test,
        "_run_cmd",
        lambda cmd, **kwargs: subprocess.CompletedProcess(cmd, 0, "", ""),
    )
    monkeypatch.setattr(
        smoke_test.subprocess,
        "Popen",
        MagicMock(side_effect=OSError("spawn failed")),
    )
    smoke_test._preload_smoke_images("dummy-cid")


def test_tier5_gap08_e2e_preload_handles_corrupt_manifest_missing_manifest_and_popen_error(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    e2e_support = sys.modules.get("e2e_support")
    if e2e_support is None:
        spec = importlib.util.spec_from_file_location(
            "e2e_support", REPO_ROOT / "tests" / "e2e" / "e2e_support.py"
        )
        assert spec is not None and spec.loader is not None
        e2e_support = importlib.util.module_from_spec(spec)
        sys.modules["e2e_support"] = e2e_support
        spec.loader.exec_module(e2e_support)

    cache_dir = tmp_path / "e2e_cache"
    cache_dir.mkdir()
    tar_path = cache_dir / "images.tar"
    manifest_path = cache_dir / "images.manifest"

    monkeypatch.setattr(e2e_support, "_live_docker_cache_dir", lambda: cache_dir)

    # 1. Missing manifest must NOT trigger cache-hit docker load of stale tar
    tar_path.write_bytes(b"STALE_TAR")
    seen_cmds: list[list[str]] = []

    def _fake_run(cmd: list[str], **kwargs):
        seen_cmds.append(cmd)
        if cmd[:3] == ["docker", "image", "inspect"]:
            return subprocess.CompletedProcess(cmd, 0, "", "")
        if cmd[:2] == ["docker", "save"]:
            return subprocess.CompletedProcess(cmd, 1, "", "save disabled")
        return subprocess.CompletedProcess(cmd, 1, "", "unexpected load")

    monkeypatch.setattr(e2e_support.subprocess, "run", _fake_run)
    monkeypatch.setattr(
        e2e_support.subprocess,
        "Popen",
        MagicMock(side_effect=OSError("popen failed")),
    )
    e2e_support._preload_live_docker_images("dummy-cid")
    assert not any(c[:4] == ["docker", "exec", "-i", "dummy-cid"] for c in seen_cmds)

    # 2. Corrupt manifest bytes must not raise UnicodeDecodeError
    manifest_path.write_bytes(b"\xff\xfe\xfd\x80")
    e2e_support._preload_live_docker_images("dummy-cid")


# ---------------------------------------------------------------------------
# GAP-09: smoke_test _config_expects_proxy_egress & multi-node normalization
# ---------------------------------------------------------------------------


def test_tier5_gap09_config_expects_proxy_egress_guards_non_sequence_modules(
    tmp_path: Path,
) -> None:
    cfg_int = tmp_path / "int.yaml"
    cfg_int.write_text(yaml.safe_dump({"nodes": [{"name": "n1", "modules": 123}]}), encoding="utf-8")
    assert smoke_test._config_expects_proxy_egress(cfg_int) is False

    cfg_str = tmp_path / "str.yaml"
    cfg_str.write_text(
        yaml.safe_dump({"nodes": [{"name": "n1", "modules": "no_proxy_stack_here"}]}),
        encoding="utf-8",
    )
    assert smoke_test._config_expects_proxy_egress(cfg_str) is False


def test_tier5_gap09_normalize_doctor_deep_text_separates_multi_node_rows() -> None:
    multi_table = (
        "┏━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━┓\n"
        "┃ 节点   ┃ SSH 端口 ┃ 容器健康 ┃ 远端出口                ┃\n"
        "┡━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━┩\n"
        "│ node-1 │ 22       │ 2/2 健康 │ ok:1.1.1.1 / NA         │\n"
        "│ node-2 │ 22       │ 4/4 健康 │ ok:2.2.2.2 /            │\n"
        "│        │          │          │ ok:2.2.2.2              │\n"
        "└────────┴──────────┴──────────┴─────────────────────────┘"
    )
    normalized = smoke_test._normalize_doctor_deep_text(multi_table)
    assert "node-1 | 22 | 2/2 健康 | ok:1.1.1.1 / NA" in normalized
    assert "node-2 | 22 | 4/4 健康 | ok:2.2.2.2 / ok:2.2.2.2" in normalized
    assert "node-1 node-2" not in normalized


# ---------------------------------------------------------------------------
# GAP-10: docker/smoke/entrypoint.sh empty $2 and IPv6 ::1 handling
# ---------------------------------------------------------------------------


def test_tier5_gap10_entrypoint_skips_empty_nameserver_and_ipv6_loopback() -> None:
    entrypoint_path = REPO_ROOT / "docker" / "smoke" / "entrypoint.sh"
    raw_bytes = entrypoint_path.read_bytes()
    assert b"\r\n" not in raw_bytes, "entrypoint.sh must preserve LF line endings"

    if shutil.which("awk") is None:
        pytest.skip("awk unavailable")
    entrypoint = raw_bytes.decode("utf-8")
    awk_line = next(line for line in entrypoint.splitlines() if "DIN_DNS=" in line)
    awk_prog = re.search(r"awk\s+'([^']+)'", awk_line).group(1)  # type: ignore[union-attr]

    res_empty = subprocess.run(
        ["awk", awk_prog],
        input=b"nameserver \r\nnameserver 10.123.45.1\r\n",
        capture_output=True,
        check=True,
    )
    assert res_empty.stdout == b"10.123.45.1\n"

    res_v6 = subprocess.run(
        ["awk", awk_prog],
        input=b"nameserver ::1\nnameserver 10.123.45.1\n",
        capture_output=True,
        check=True,
    )
    assert res_v6.stdout == b"10.123.45.1\n"


# ---------------------------------------------------------------------------
# GAP-11: Repeated pre-apply --dry-run deterministic credentials
# ---------------------------------------------------------------------------


def test_tier5_gap11_repeated_dry_run_produces_deterministic_host_vars(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    priv, pub = _write_keypair(tmp_path)
    cfg = _base_cfg(
        priv,
        pub,
        nodes=[
            {
                "name": "dry-1",
                "host": "198.51.100.10",
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "modules": ["proxy_stack"],
            }
        ],
    )
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(cfg), encoding="utf-8")
    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file, dry_run=True)
        hv1 = yaml.safe_load((inv_file.parent / "host_vars" / "dry-1.yml").read_text(encoding="utf-8"))
        cli._load_and_compile(cfg_file, dry_run=True)
        hv2 = yaml.safe_load((inv_file.parent / "host_vars" / "dry-1.yml").read_text(encoding="utf-8"))

    assert not out_dir.exists()
    assert hv1["proxy_stack"]["uuid"] == hv2["proxy_stack"]["uuid"]
    assert hv1["proxy_stack"]["password"] == hv2["proxy_stack"]["password"]


# ---------------------------------------------------------------------------
# GAP-12: REMOTE_DEEP_CHECK_SCRIPT curl budget <= 30s & proxy-env fallback bypass
# ---------------------------------------------------------------------------


def test_tier5_gap12_remote_deep_check_max_time_budget_fits_under_ssh_timeout() -> None:
    """Worst-case 2*direct + 2*proxy curl max-time budget must fit under _deep_probe_node's 30s timeout."""
    max_times = [int(m) for m in re.findall(r"--max-time\s+(\d+)", cli.REMOTE_DEEP_CHECK_SCRIPT)]
    assert len(max_times) >= 2
    worst_case_sec = 2 * sum(max_times)
    assert worst_case_sec <= 24, (
        f"Worst-case curl retry budget {worst_case_sec}s leaves insufficient margin under 30s SSH timeout"
    )


def test_tier5_gap12_python3_fallback_direct_egress_ignores_proxy_env(tmp_path: Path) -> None:
    """When curl is absent, python3 EGRESS_DIRECT fallback must bypass HTTPS_PROXY/HTTP_PROXY."""
    sh_bin = shutil.which("sh")
    if sys.platform == "win32" or not sh_bin:
        pytest.skip("POSIX environment required")

    mock_nocurl = tmp_path / "nocurl"
    mock_nocurl.mkdir()
    for tool in (
        "awk",
        "sed",
        "sort",
        "paste",
        "grep",
        "tr",
        "head",
        "id",
        "printf",
        "free",
        "df",
        "ss",
        "sysctl",
        "systemctl",
        "python3",
    ):
        for bindir in ("/usr/bin", "/bin"):
            candidate = Path(bindir) / tool
            if candidate.exists():
                (mock_nocurl / tool).symlink_to(candidate)
                break

    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(4)
    port = srv.getsockname()[1]
    seen_proxy_hits: list[bytes] = []

    def _accept_once() -> None:
        srv.settimeout(2.0)
        try:
            conn, _ = srv.accept()
            seen_proxy_hits.append(conn.recv(4096))
            conn.sendall(b"HTTP/1.1 200 OK\r\nContent-Length: 7\r\n\r\n9.9.9.9")
            conn.close()
        except OSError:
            pass

    t = threading.Thread(target=_accept_once, daemon=True)
    t.start()
    try:
        res = subprocess.run(
            [sh_bin, "-s"],
            input=f"PROXY_SOCKS_PORT=\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n",
            env={
                "PATH": str(mock_nocurl),
                "HTTPS_PROXY": f"http://127.0.0.1:{port}",
                "https_proxy": f"http://127.0.0.1:{port}",
                "HTTP_PROXY": f"http://127.0.0.1:{port}",
            },
            text=True,
            capture_output=True,
            timeout=15,
            check=False,
        )
    finally:
        srv.close()
        t.join(timeout=2.5)

    assert res.returncode == 0
    assert seen_proxy_hits == [], "python3 EGRESS_DIRECT fallback must not connect to HTTPS_PROXY"


def test_tier5_gap12_wget_fallback_direct_egress_passes_no_proxy(tmp_path: Path) -> None:
    """When curl and python3 are absent, wget EGRESS_DIRECT fallback must pass --no-proxy."""
    sh_bin = shutil.which("sh")
    if sys.platform == "win32" or not sh_bin:
        pytest.skip("POSIX environment required")

    mock_wget_only = tmp_path / "wget_only"
    mock_wget_only.mkdir()
    for tool in (
        "awk",
        "sed",
        "sort",
        "paste",
        "grep",
        "tr",
        "head",
        "id",
        "printf",
        "free",
        "df",
        "ss",
        "sysctl",
        "systemctl",
    ):
        for bindir in ("/usr/bin", "/bin"):
            candidate = Path(bindir) / tool
            if candidate.exists():
                (mock_wget_only / tool).symlink_to(candidate)
                break

    args_file = tmp_path / "wget_args"
    wget_stub = mock_wget_only / "wget"
    wget_stub.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{args_file}"\n'
        'echo "203.0.113.88"\n',
        encoding="utf-8",
    )
    wget_stub.chmod(0o755)

    res = subprocess.run(
        [sh_bin, "-s"],
        input=f"PROXY_SOCKS_PORT=\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n",
        env={
            "PATH": str(mock_wget_only),
            "HTTPS_PROXY": "http://127.0.0.1:9999",
            "HTTP_PROXY": "http://127.0.0.1:9999",
        },
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 0
    parsed = cli._parse_deep_probe_output(res.stdout)
    assert parsed["EGRESS_DIRECT"] == "ok:203.0.113.88"
    assert parsed["EGRESS_PROXY"] == "NA"
    assert "--no-proxy" in args_file.read_text(encoding="utf-8")


def test_tier5_gap12_stalling_egress_completes_under_30s_and_preserves_telemetry(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Stalling direct+proxy curl probes must finish within 30s and report unreachable instead of TimeoutExpired."""
    sh_bin = shutil.which("sh")
    if sys.platform == "win32" or not sh_bin:
        pytest.skip("POSIX environment required")

    mock_bin = tmp_path / "mock_bin"
    mock_bin.mkdir()
    (mock_bin / "sudo").write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    (mock_bin / "sudo").chmod(0o755)
    (mock_bin / "curl").write_text(
        "#!/bin/sh\n"
        'mt=6\n'
        'prev=""\n'
        'for arg in "$@"; do\n'
        '  if [ "$prev" = "--max-time" ]; then mt="$arg"; fi\n'
        '  prev="$arg"\n'
        "done\n"
        'sleep "$mt"\n'
        "exit 28\n",
        encoding="utf-8",
    )
    (mock_bin / "curl").chmod(0o755)

    ssh_stub = mock_bin / "ssh"
    ssh_stub.write_text(
        "#!/bin/sh\n"
        "for last; do true; done\n"
        f'exec env PATH="{mock_bin}:/usr/bin:/bin" {sh_bin} -s <<EOF\n'
        "$last\n"
        "EOF\n",
        encoding="utf-8",
    )
    ssh_stub.chmod(0o755)

    priv = tmp_path / "id_ed25519"
    pub = tmp_path / "id_ed25519.pub"
    priv.write_text("KEY\n", encoding="utf-8")
    pub.write_text("ssh-ed25519 AAAATEST test\n", encoding="utf-8")
    priv.chmod(0o600)

    cfg = ForgeConfig.model_validate(
        {
            "global": {"admin_user": "ops"},
            "nodes": [
                {
                    "name": "stall-node",
                    "host": "127.0.0.1",
                    "initial_ssh_port": 2222,
                    "target_ssh_port": 2222,
                    "ssh_private_key": str(priv),
                    "ssh_public_key": str(pub),
                    "modules": ["proxy_stack"],
                    "proxy_stack": {"local_socks_port": 10808},
                }
            ],
        }
    )

    monkeypatch.setenv("PATH", f"{mock_bin}:{os.environ.get('PATH', '')}")
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "keys")
    with patch.object(cli, "_detect_live_ssh_port", return_value=2222):
        ok, payload = cli._deep_probe_node(cfg.nodes[0], "ops")

    assert ok is True, f"Expected graceful unreachable report, got failure: {payload!r}"
    assert isinstance(payload, dict)
    assert payload["EGRESS_DIRECT"] == "unreachable"
    assert payload["EGRESS_PROXY"] == "unreachable"


# ---------------------------------------------------------------------------
# GAP-13: NodeConfig.expand_path rejects directories as SSH key paths
# ---------------------------------------------------------------------------


def test_tier5_gap13_schema_rejects_directory_as_ssh_key_path(tmp_path: Path) -> None:
    """ssh_private_key and ssh_public_key must be regular files, not directories."""
    key_dir = tmp_path / "key_dir"
    key_dir.mkdir()
    priv, pub = _write_keypair(tmp_path)

    with pytest.raises(ValidationError, match="密钥文件不存在或不是普通文件"):
        ForgeConfig.model_validate(
            {
                "global": {"admin_user": "ops"},
                "nodes": [
                    {
                        "name": "dir-priv",
                        "host": "127.0.0.1",
                        "ssh_private_key": str(key_dir),
                        "ssh_public_key": str(pub),
                    }
                ],
            }
        )

    with pytest.raises(ValidationError, match="密钥文件不存在或不是普通文件"):
        ForgeConfig.model_validate(
            {
                "global": {"admin_user": "ops"},
                "nodes": [
                    {
                        "name": "dir-pub",
                        "host": "127.0.0.1",
                        "ssh_private_key": str(priv),
                        "ssh_public_key": str(key_dir),
                    }
                ],
            }
        )


# ---------------------------------------------------------------------------
# GAP-14: Multi-endpoint IP-echo fallback across direct & proxy egress probes
# ---------------------------------------------------------------------------


def test_tier5_gap14_curl_rotates_endpoints_for_direct_and_proxy_and_strips_whitespace(
    tmp_path: Path,
) -> None:
    """EGRESS_DIRECT and EGRESS_PROXY must fall back to a second distinct endpoint when the first fails."""
    sh_bin = shutil.which("sh")
    if sys.platform == "win32" or not sh_bin:
        pytest.skip("POSIX environment required")

    mock_bin = tmp_path / "mock_bin"
    mock_bin.mkdir()
    args_file = tmp_path / "curl_args"

    curl_stub = mock_bin / "curl"
    curl_stub.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{args_file}"\n'
        'url=""\n'
        'is_proxy=0\n'
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "--socks5-hostname" ]; then is_proxy=1; fi\n'
        '  case "$arg" in\n'
        '    https://*) url="$arg" ;;\n'
        '  esac\n'
        'done\n'
        'case "$url" in\n'
        '  *api.ipify.org*) exit 28 ;;\n'
        'esac\n'
        'if [ "$is_proxy" -eq 1 ]; then\n'
        '  printf "  198.51.100.77 \\r\\n"\n'
        'else\n'
        '  printf "203.0.113.50\\n"\n'
        'fi\n',
        encoding="utf-8",
    )
    curl_stub.chmod(0o755)

    env = os.environ.copy()
    env["PATH"] = f"{mock_bin}:{env.get('PATH', '/usr/bin:/bin')}"
    env["HTTPS_PROXY"] = "http://127.0.0.1:9999"

    res = subprocess.run(
        [sh_bin, "-s"],
        input=f"PROXY_SOCKS_PORT=10808\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n",
        text=True,
        capture_output=True,
        env=env,
        timeout=15,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    parsed = cli._parse_deep_probe_output(res.stdout)
    assert parsed["EGRESS_DIRECT"] == "ok:203.0.113.50"
    assert parsed["EGRESS_PROXY"] == "ok:198.51.100.77"

    lines = [line for line in args_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    direct_urls: list[str] = []
    proxy_urls: list[str] = []
    for line in lines:
        urls = re.findall(r"https://\S+", line)
        assert len(urls) == 1
        if "--socks5-hostname" in line:
            proxy_urls.append(urls[0])
        else:
            assert "--noproxy *" in line
            direct_urls.append(urls[0])

    assert len(set(direct_urls)) >= 2, f"Expected >=2 distinct direct endpoints, got {direct_urls}"
    assert len(set(proxy_urls)) >= 2, f"Expected >=2 distinct proxy endpoints, got {proxy_urls}"


def test_tier5_gap14_python3_fallback_rotates_endpoints_and_ignores_proxy_env(
    tmp_path: Path,
) -> None:
    """When curl is absent, python3 fallback rotates endpoints on failure while preserving ProxyHandler({})."""
    sh_bin = shutil.which("sh")
    if sys.platform == "win32" or not sh_bin:
        pytest.skip("POSIX environment required")

    mock_nocurl = tmp_path / "nocurl"
    mock_nocurl.mkdir()
    for tool in (
        "awk",
        "sed",
        "sort",
        "paste",
        "grep",
        "tr",
        "head",
        "id",
        "printf",
        "free",
        "df",
        "ss",
        "sysctl",
        "systemctl",
        "python3",
    ):
        for bindir in ("/usr/bin", "/bin"):
            candidate = Path(bindir) / tool
            if candidate.exists():
                (mock_nocurl / tool).symlink_to(candidate)
                break

    site_dir = tmp_path / "site_override"
    site_dir.mkdir()
    urls_log = tmp_path / "python3_urls.log"
    proxies_log = tmp_path / "python3_proxies.log"
    (site_dir / "sitecustomize.py").write_text(
        "import io\n"
        "import os\n"
        "import urllib.error\n"
        "import urllib.request\n"
        "\n"
        "_orig_build_opener = urllib.request.build_opener\n"
        "\n"
        "def _patched_build_opener(*handlers):\n"
        "    for h in handlers:\n"
        "        if isinstance(h, urllib.request.ProxyHandler):\n"
        "            with open(os.environ['MOCK_PY_PROXIES_LOG'], 'a', encoding='utf-8') as fp:\n"
        "                fp.write(repr(h.proxies) + '\\n')\n"
        "    class _FakeOpener:\n"
        "        def open(self, url, timeout=None):\n"
        "            with open(os.environ['MOCK_PY_URLS_LOG'], 'a', encoding='utf-8') as fp:\n"
        "                fp.write(str(url) + '\\n')\n"
        "            if 'api.ipify.org' in str(url):\n"
        "                raise urllib.error.URLError('simulated primary endpoint failure')\n"
        "            return io.BytesIO(b' 203.0.113.66\\r\\n')\n"
        "    return _FakeOpener()\n"
        "\n"
        "urllib.request.build_opener = _patched_build_opener\n",
        encoding="utf-8",
    )

    res = subprocess.run(
        [sh_bin, "-s"],
        input=f"PROXY_SOCKS_PORT=\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n",
        env={
            "PATH": str(mock_nocurl),
            "PYTHONPATH": str(site_dir),
            "HTTPS_PROXY": "http://127.0.0.1:9999",
            "https_proxy": "http://127.0.0.1:9999",
            "HTTP_PROXY": "http://127.0.0.1:9999",
            "MOCK_PY_URLS_LOG": str(urls_log),
            "MOCK_PY_PROXIES_LOG": str(proxies_log),
        },
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    parsed = cli._parse_deep_probe_output(res.stdout)
    assert parsed["EGRESS_DIRECT"] == "ok:203.0.113.66"
    assert parsed["EGRESS_PROXY"] == "NA"
    attempted = [u.strip() for u in urls_log.read_text(encoding="utf-8").splitlines() if u.strip()]
    assert len(set(attempted)) >= 2, f"Expected >=2 distinct python3 endpoints, got {attempted}"
    proxy_dicts = [p.strip() for p in proxies_log.read_text(encoding="utf-8").splitlines() if p.strip()]
    assert proxy_dicts == ["{}", "{}"]


def test_tier5_gap14_wget_fallback_rotates_endpoints_and_passes_no_proxy(
    tmp_path: Path,
) -> None:
    """When curl and python3 are absent, wget fallback rotates endpoints on failure with --no-proxy."""
    sh_bin = shutil.which("sh")
    if sys.platform == "win32" or not sh_bin:
        pytest.skip("POSIX environment required")

    mock_wget_only = tmp_path / "wget_only"
    mock_wget_only.mkdir()
    for tool in (
        "awk",
        "sed",
        "sort",
        "paste",
        "grep",
        "tr",
        "head",
        "id",
        "printf",
        "free",
        "df",
        "ss",
        "sysctl",
        "systemctl",
    ):
        for bindir in ("/usr/bin", "/bin"):
            candidate = Path(bindir) / tool
            if candidate.exists():
                (mock_wget_only / tool).symlink_to(candidate)
                break

    args_file = tmp_path / "wget_args"
    wget_stub = mock_wget_only / "wget"
    wget_stub.write_text(
        "#!/bin/sh\n"
        f'printf "%s\\n" "$*" >> "{args_file}"\n'
        'for arg in "$@"; do\n'
        '  case "$arg" in\n'
        '    *api.ipify.org*) exit 4 ;;\n'
        '  esac\n'
        'done\n'
        'printf " 203.0.113.89\\r\\n"\n',
        encoding="utf-8",
    )
    wget_stub.chmod(0o755)

    res = subprocess.run(
        [sh_bin, "-s"],
        input=f"PROXY_SOCKS_PORT=\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n",
        env={
            "PATH": str(mock_wget_only),
            "HTTPS_PROXY": "http://127.0.0.1:9999",
            "HTTP_PROXY": "http://127.0.0.1:9999",
        },
        text=True,
        capture_output=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    parsed = cli._parse_deep_probe_output(res.stdout)
    assert parsed["EGRESS_DIRECT"] == "ok:203.0.113.89"
    assert parsed["EGRESS_PROXY"] == "NA"
    wget_lines = [line for line in args_file.read_text(encoding="utf-8").splitlines() if line.strip()]
    assert len(wget_lines) == 2
    assert all("--no-proxy" in line for line in wget_lines)
    wget_urls = [re.findall(r"https://\S+", line)[0] for line in wget_lines]
    assert len(set(wget_urls)) >= 2, f"Expected >=2 distinct wget endpoints, got {wget_urls}"

