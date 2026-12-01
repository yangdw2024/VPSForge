"""Unit tests for vps-forge schema validation, inventory compilation, and CLI."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
import typer
import yaml
from pydantic import ValidationError
from typer.testing import CliRunner

from vps_forge import cli
from vps_forge.schema import ForgeConfig, UpstreamProxyConfig

runner = CliRunner()


def _write_key_pair(tmp_path: Path) -> tuple[Path, Path]:
    priv = tmp_path / "id_ed25519"
    pub = tmp_path / "id_ed25519.pub"
    priv.write_text("PRIVATE_KEY_DATA", encoding="utf-8")
    pub.write_text("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest test@vps-forge\n", encoding="utf-8")
    return priv, pub


def _sample_config_dict(priv: Path, pub: Path) -> dict:
    return {
        "global": {
            "admin_user": "ops",
            "timezone": "UTC",
            "enable_bbr": True,
            "swap_size_mb": 2048,
            "rollback_timeout_sec": 180,
        },
        "nodes": [
            {
                "name": "tokyo-relay",
                "role": "relay",
                "host": "203.0.113.10",
                "initial_ssh_port": 22,
                "target_ssh_port": 2222,
                "initial_user": "root",
                "ssh_private_key": str(priv),
                "ssh_public_key": str(pub),
                "allow_ports": [
                    {"port": 80, "proto": "tcp"},
                    {"port": 443, "proto": "tcp"},
                    {"port": 443, "proto": "udp"},
                ],
                "modules": ["docker_base"],
            }
        ],
    }


def test_schema_validates_and_resolves_keys(tmp_path: Path) -> None:
    priv, pub = _write_key_pair(tmp_path)
    cfg = ForgeConfig.model_validate(_sample_config_dict(priv, pub))

    assert cfg.global_cfg.admin_user == "ops"
    assert cfg.nodes[0].ssh_private_key == str(priv.resolve())
    assert cfg.nodes[0].ssh_public_key == str(pub.resolve())


def test_schema_rejects_missing_key(tmp_path: Path) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["ssh_private_key"] = str(tmp_path / "nonexistent_key")

    with pytest.raises(ValidationError, match="密钥文件不存在"):
        ForgeConfig.model_validate(data)


def test_schema_rejects_invalid_rollback_timeout(tmp_path: Path) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["global"]["rollback_timeout_sec"] = 10

    with pytest.raises(ValidationError):
        ForgeConfig.model_validate(data)


def test_compile_inventory_uses_target_port_and_admin_user_when_live(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(_sample_config_dict(priv, pub)), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    key_mirror_dir = tmp_path / "mirrored_keys"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", key_mirror_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=2222):
        cli._load_and_compile(cfg_file)

    compiled = yaml.safe_load(inv_file.read_text(encoding="utf-8"))
    host_vars = compiled["all"]["hosts"]["tokyo-relay"]
    assert host_vars["ansible_port"] == 2222
    assert host_vars["ansible_user"] == "ops"
    assert host_vars["target_ssh_port"] == 2222
    assert host_vars["enabled_modules"] == ["docker_base"]


def test_compile_inventory_falls_back_to_initial_user(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(_sample_config_dict(priv, pub)), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    key_mirror_dir = tmp_path / "mirrored_keys"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", key_mirror_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)

    compiled = yaml.safe_load(inv_file.read_text(encoding="utf-8"))
    host_vars = compiled["all"]["hosts"]["tokyo-relay"]
    assert host_vars["ansible_port"] == 22
    assert host_vars["ansible_user"] == "root"


def test_ensure_safe_key_isolates_same_filename_across_nodes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    dir_a = tmp_path / "dir_a"
    dir_b = tmp_path / "dir_b"
    dir_a.mkdir()
    dir_b.mkdir()
    key_a = dir_a / "id_ed25519"
    key_b = dir_b / "id_ed25519"
    key_a.write_text("KEY_CONTENT_A", encoding="utf-8")
    key_b.write_text("KEY_CONTENT_B", encoding="utf-8")

    mirror_dir = tmp_path / "mirrored_keys"
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", mirror_dir)
    # Ensure mirroring branch executes regardless of host OS umask/chmod
    monkeypatch.setattr(cli.sys, "platform", "win32")

    mirrored_a = Path(cli._ensure_safe_key("node-alpha", str(key_a)))
    mirrored_b = Path(cli._ensure_safe_key("node-beta", str(key_b)))

    hash_a = hashlib.sha256(str(key_a.resolve()).encode("utf-8")).hexdigest()[:8]
    hash_b = hashlib.sha256(str(key_b.resolve()).encode("utf-8")).hexdigest()[:8]

    assert mirrored_a != mirrored_b
    assert re.fullmatch(rf"node-alpha_{hash_a}_id_ed25519", mirrored_a.name)
    assert re.fullmatch(rf"node-beta_{hash_b}_id_ed25519", mirrored_b.name)
    assert mirrored_a.read_text(encoding="utf-8") == "KEY_CONTENT_A"
    assert mirrored_b.read_text(encoding="utf-8") == "KEY_CONTENT_B"


def test_ensure_safe_key_skips_mirror_when_posix_0600(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    key = tmp_path / "id_ed25519"
    key.write_text("PRIVATE", encoding="utf-8")

    mirror_dir = tmp_path / "mirrored_keys"
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", mirror_dir)
    monkeypatch.setattr(cli.sys, "platform", "linux")

    fake_stat = MagicMock(st_mode=0o100600)
    with patch.object(Path, "stat", return_value=fake_stat):
        result = cli._ensure_safe_key("node-alpha", str(key))

    assert result == str(key.resolve())
    assert not mirror_dir.exists()


def test_cli_init_and_doctor(tmp_path: Path) -> None:
    target_cfg = tmp_path / "config.yaml"
    res = runner.invoke(cli.app, ["init", "--config", str(target_cfg)])
    assert res.exit_code == 0
    assert target_cfg.exists()

    # Second run skips overwrite
    res2 = runner.invoke(cli.app, ["init", "--config", str(target_cfg)])
    assert res2.exit_code == 0
    assert "已存在" in res2.stdout

    # Doctor with missing config fails cleanly
    missing_cfg = tmp_path / "missing.yaml"
    res_missing = runner.invoke(cli.app, ["doctor", "--config", str(missing_cfg)])
    assert res_missing.exit_code == 1


def test_cli_doctor_renders_probe_table(tmp_path: Path) -> None:
    priv, pub = _write_key_pair(tmp_path)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(_sample_config_dict(priv, pub)), encoding="utf-8")

    with patch.object(cli, "_tcp_probe", side_effect=[True, True, False]):
        res = runner.invoke(cli.app, ["doctor", "--config", str(cfg_file)])

    assert res.exit_code == 0
    assert "tokyo-relay" in res.stdout
    assert "2222" in res.stdout
    assert "443/udp" in res.stdout


def test_parse_deep_probe_output() -> None:
    sample = (
        "SSH_PORTS=2222\n"
        "UFW_STATUS=active\n"
        "UFW_RULES=2222/tcp(ALLOW),80/tcp(ALLOW)\n"
        "BBR=bbr/fq\n"
        "FAIL2BAN=active\n"
        "DOCKER=active\n"
        "MEM=750MB/980MB\n"
        "DISK=18G/25G(28%)\n"
    )
    parsed = cli._parse_deep_probe_output(sample)
    assert parsed["SSH_PORTS"] == "2222"
    assert parsed["UFW_STATUS"] == "active"
    assert parsed["BBR"] == "bbr/fq"
    assert parsed["DOCKER"] == "active"


def test_cli_doctor_deep_renders_remote_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    second_node = dict(data["nodes"][0])
    second_node["name"] = "us-landing"
    second_node["host"] = "198.51.100.25"
    data["nodes"].append(second_node)

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")

    ok_proc = MagicMock(
        returncode=0,
        stdout=(
            "SSH_PORTS=2222\n"
            "UFW_STATUS=active\n"
            "UFW_RULES=2222/tcp(ALLOW)\n"
            "BBR=bbr/fq\n"
            "FAIL2BAN=active\n"
            "DOCKER=active\n"
            "MEM=800MB/1024MB\n"
            "DISK=15G/20G(25%)\n"
        ),
        stderr="",
    )
    fail_proc = MagicMock(returncode=255, stdout="", stderr="ssh: connect to host timed out")

    with (
        patch.object(cli, "_tcp_probe", return_value=True),
        patch.object(cli, "_detect_live_ssh_port", return_value=2222),
        patch.object(cli.subprocess, "run", side_effect=[ok_proc, fail_proc]) as mock_run,
    ):
        res = runner.invoke(
            cli.app,
            ["doctor", "--config", str(cfg_file), "--deep"],
            env={"COLUMNS": "180"},
        )

    assert res.exit_code == 0
    assert "深度体检报告" in res.stdout
    assert "bbr/fq" in res.stdout
    assert "active" in res.stdout
    assert "timed out" in res.stdout
    assert mock_run.call_count == 2


def test_cli_apply_invokes_ansible_playbook(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(_sample_config_dict(priv, pub)), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    key_mirror_dir = tmp_path / "mirrored_keys"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", key_mirror_dir)
    monkeypatch.setattr(cli.sys, "platform", "linux")

    with (
        patch.object(cli, "_detect_live_ssh_port", return_value=22),
        patch.object(cli.subprocess, "run") as mock_run,
    ):
        mock_run.return_value.returncode = 0
        res = runner.invoke(
            cli.app,
            ["apply", "--config", str(cfg_file), "--dry-run", "--tags", "preflight", "--limit", "tokyo-relay"],
        )

    assert res.exit_code == 0
    cmd = mock_run.call_args.args[0]
    assert cmd[0] == "ansible-playbook"
    assert "--check" in cmd
    assert "--diff" in cmd
    assert "--tags" in cmd and "preflight" in cmd
    assert "--limit" in cmd and "tokyo-relay" in cmd


def test_cli_apply_blocks_native_windows(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cfg_file = tmp_path / "config.yaml"
    monkeypatch.setattr(cli.sys, "platform", "win32")

    with patch.object(cli.subprocess, "run") as mock_run:
        res = runner.invoke(
            cli.app,
            ["apply", "--config", str(cfg_file), "--dry-run", "--tags", "hardening"],
        )

    assert res.exit_code == 1
    assert "WSL2" in res.stdout
    assert "--dry-run" in res.stdout
    assert "--tags" in res.stdout
    mock_run.assert_not_called()


def test_ansible_hardening_and_docker_dry_run_guards() -> None:
    root = Path(__file__).resolve().parent.parent
    hardening_text = (root / "ansible" / "roles" / "hardening" / "tasks" / "main.yml").read_text(
        encoding="utf-8"
    )
    docker_text = (root / "ansible" / "roles" / "docker_base" / "tasks" / "main.yml").read_text(
        encoding="utf-8"
    )
    docker_handler_text = (root / "ansible" / "roles" / "docker_base" / "handlers" / "main.yml").read_text(
        encoding="utf-8"
    )

    # Do not validate drop-in fragment in isolation with -f %s; validate full merged config
    assert "-t -f %s" not in hardening_text
    assert "/usr/sbin/sshd -t" in hardening_text
    assert "rescue:" in hardening_text

    # Both roles perform check_mode: false prerequisite probes and guard handlers/tasks
    assert "hardening_prereqs" in hardening_text
    assert "check_mode: false" in hardening_text
    assert "docker_prereqs" in docker_text
    assert "check_mode: false" in docker_text
    assert "not ansible_check_mode" in docker_handler_text


def test_all_yaml_files_parse_cleanly() -> None:
    root = Path(__file__).resolve().parent.parent
    yaml_files = [
        root / "config.example.yaml",
        root / "ansible" / "requirements.yml",
        root / "ansible" / "site.yml",
        root / "ansible" / "roles" / "preflight" / "tasks" / "main.yml",
        root / "ansible" / "roles" / "hardening" / "tasks" / "main.yml",
        root / "ansible" / "roles" / "docker_base" / "tasks" / "main.yml",
        root / "ansible" / "roles" / "docker_base" / "handlers" / "main.yml",
    ]
    for path in yaml_files:
        content = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert content is not None, f"Empty or invalid YAML: {path}"
    assert os.path.exists(root / "Makefile")


# ---------------------------------------------------------------------------
# F1: Extended Schema & Cross-Node Topology Tests
# ---------------------------------------------------------------------------


def test_schema_validates_modules_and_defaults(tmp_path: Path) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "caddy_tls", "proxy_stack", "monitor"]
    data["nodes"][0]["caddy_tls"] = {"tls_mode": "internal", "mode": "masquerade"}
    data["nodes"][0]["module_vars"] = {"custom_flag": True}

    cfg = ForgeConfig.model_validate(data)
    node = cfg.nodes[0]
    assert node.caddy_tls is not None
    assert node.caddy_tls.tls_mode == "internal"
    assert node.proxy_stack is not None
    assert node.proxy_stack.mode == "standalone"
    assert node.monitor is not None
    assert node.monitor.port == 9100
    assert node.module_vars == {"custom_flag": True}


def test_schema_rejects_invalid_module_and_unknown_fields(tmp_path: Path) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "unknown_mod"]
    with pytest.raises(ValidationError, match="不支持的模块"):
        ForgeConfig.model_validate(data)

    data_typo = _sample_config_dict(priv, pub)
    data_typo["nodes"][0]["modules"] = ["docker_base", "monitor"]
    data_typo["nodes"][0]["monitor"] = {"unknown_key": 123}
    with pytest.raises(ValidationError):
        ForgeConfig.model_validate(data_typo)


def test_schema_caddy_tls_requires_config_and_non_localhost_for_acme(tmp_path: Path) -> None:
    priv, pub = _write_key_pair(tmp_path)

    # Missing caddy_tls section when module enabled
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "caddy_tls"]
    with pytest.raises(ValidationError, match="caddy_tls"):
        ForgeConfig.model_validate(data)

    # acme with localhost fails
    data["nodes"][0]["caddy_tls"] = {"tls_mode": "acme", "domain": "localhost"}
    with pytest.raises(ValidationError, match="localhost"):
        ForgeConfig.model_validate(data)

    # Same http_port and https_port fails
    data["nodes"][0]["caddy_tls"] = {
        "tls_mode": "acme",
        "domain": "relay.example.com",
        "http_port": 443,
        "https_port": 443,
    }
    with pytest.raises(ValidationError, match="http_port"):
        ForgeConfig.model_validate(data)


def test_schema_rejects_duplicate_node_names_and_container_collisions(tmp_path: Path) -> None:
    priv, pub = _write_key_pair(tmp_path)

    # Duplicate node names
    data = _sample_config_dict(priv, pub)
    second = dict(data["nodes"][0])
    second["host"] = "198.51.100.25"
    data["nodes"].append(second)
    with pytest.raises(ValidationError, match="重复的节点名称"):
        ForgeConfig.model_validate(data)

    # Path traversal in node name
    bad_name = _sample_config_dict(priv, pub)
    bad_name["nodes"][0]["name"] = "../escape"
    with pytest.raises(ValidationError, match="节点名格式非法"):
        ForgeConfig.model_validate(bad_name)

    # Container name collision within one node
    collision = _sample_config_dict(priv, pub)
    collision["nodes"][0]["modules"] = ["docker_base", "proxy_stack", "monitor"]
    collision["nodes"][0]["proxy_stack"] = {"container_name": "shared-box"}
    collision["nodes"][0]["monitor"] = {"container_name": "shared-box"}
    with pytest.raises(ValidationError, match="container_name"):
        ForgeConfig.model_validate(collision)


def test_schema_relay_topology_validation(tmp_path: Path) -> None:
    priv, pub = _write_key_pair(tmp_path)

    # Valid relay -> landing (relay listed before landing)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    data["nodes"][0]["proxy_stack"] = {"mode": "relay", "landing_node": "us-landing"}
    landing = dict(data["nodes"][0])
    landing["name"] = "us-landing"
    landing["role"] = "landing"
    landing["host"] = "198.51.100.25"
    landing["proxy_stack"] = {"mode": "landing", "protocol": "trojan"}
    data["nodes"].append(landing)
    cfg = ForgeConfig.model_validate(data)
    assert len(cfg.nodes) == 2

    # Self-reference rejected
    self_ref = _sample_config_dict(priv, pub)
    self_ref["nodes"][0]["modules"] = ["proxy_stack"]
    self_ref["nodes"][0]["proxy_stack"] = {"mode": "relay", "landing_node": "tokyo-relay"}
    with pytest.raises(ValidationError, match="指向自身"):
        ForgeConfig.model_validate(self_ref)

    # Missing target rejected
    missing_target = _sample_config_dict(priv, pub)
    missing_target["nodes"][0]["modules"] = ["proxy_stack"]
    missing_target["nodes"][0]["proxy_stack"] = {"mode": "relay", "landing_node": "ghost"}
    with pytest.raises(ValidationError, match="不存在"):
        ForgeConfig.model_validate(missing_target)

    # Target without proxy_stack enabled rejected
    no_proxy = _sample_config_dict(priv, pub)
    no_proxy["nodes"][0]["modules"] = ["proxy_stack"]
    no_proxy["nodes"][0]["proxy_stack"] = {"mode": "relay", "landing_node": "us-landing"}
    plain_landing = _sample_config_dict(priv, pub)["nodes"][0]
    plain_landing["name"] = "us-landing"
    plain_landing["host"] = "198.51.100.25"
    no_proxy["nodes"].append(plain_landing)
    with pytest.raises(ValidationError, match="未启用 proxy_stack"):
        ForgeConfig.model_validate(no_proxy)

    # relay -> relay chain rejected
    chain = _sample_config_dict(priv, pub)
    chain["nodes"][0]["modules"] = ["proxy_stack"]
    chain["nodes"][0]["proxy_stack"] = {"mode": "relay", "landing_node": "mid-relay"}
    mid = _sample_config_dict(priv, pub)["nodes"][0]
    mid["name"] = "mid-relay"
    mid["host"] = "198.51.100.25"
    mid["modules"] = ["proxy_stack"]
    mid["proxy_stack"] = {"mode": "relay", "landing_node": "tokyo-relay"}
    chain["nodes"].append(mid)
    with pytest.raises(ValidationError, match="不能作为 relay 落地目标"):
        ForgeConfig.model_validate(chain)


# ---------------------------------------------------------------------------
# F2: Friendly Error UX & host_vars Compilation Tests
# ---------------------------------------------------------------------------


def test_cli_load_config_friendly_errors_on_bad_yaml_and_validation(tmp_path: Path) -> None:
    bad_yaml = tmp_path / "bad.yaml"
    bad_yaml.write_text("global:\n  admin_user: [unclosed\n", encoding="utf-8")
    res_yaml = runner.invoke(cli.app, ["doctor", "--config", str(bad_yaml)])
    assert res_yaml.exit_code == 1
    assert "YAML 语法解析失败" in res_yaml.stdout

    non_dict = tmp_path / "list.yaml"
    non_dict.write_text("- item1\n- item2\n", encoding="utf-8")
    res_list = runner.invoke(cli.app, ["doctor", "--config", str(non_dict)])
    assert res_list.exit_code == 1
    assert "YAML 映射" in res_list.stdout

    priv, pub = _write_key_pair(tmp_path)
    bad_schema = tmp_path / "bad_schema.yaml"
    data = _sample_config_dict(priv, pub)
    data["global"]["rollback_timeout_sec"] = 5
    bad_schema.write_text(yaml.safe_dump(data), encoding="utf-8")
    res_val = runner.invoke(cli.app, ["doctor", "--config", str(bad_schema)])
    assert res_val.exit_code == 1
    assert "配置校验失败" in res_val.stdout
    assert "rollback_timeout_sec" in res_val.stdout


def test_compile_host_vars_and_module_vars_deep_merge_and_stale_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "caddy_tls", "proxy_stack", "monitor"]
    data["nodes"][0]["caddy_tls"] = {
        "domain": "relay.example.com",
        "tls_mode": "acme",
        "mode": "both",
        "upstream": "127.0.0.1:10443",
    }
    data["nodes"][0]["proxy_stack"] = {
        "mode": "standalone",
        "protocol": "vless_ws",
        "public_host": "relay.example.com",
        "public_port": 443,
    }
    data["nodes"][0]["monitor"] = {"port": 9100, "check_containers": ["vps-forge-proxy"]}
    data["nodes"][0]["module_vars"] = {
        "caddy_tls": {"masquerade_title": "Custom Blog"},
        "custom_extra": "hello",
        "ansible_host": "1.2.3.4",  # reserved key must not overwrite top-level host_vars
    }

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    host_vars_dir = inv_file.parent / "host_vars"
    host_vars_dir.mkdir(parents=True, exist_ok=True)
    stale_file = host_vars_dir / "removed-node.yml"
    stale_file.write_text("stale: true\n", encoding="utf-8")

    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", tmp_path / "output")

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)

    assert not stale_file.exists()
    node_vars_file = host_vars_dir / "tokyo-relay.yml"
    assert node_vars_file.exists()
    node_vars = yaml.safe_load(node_vars_file.read_text(encoding="utf-8"))

    assert node_vars["caddy_tls"]["domain"] == "relay.example.com"
    assert node_vars["caddy_tls"]["masquerade_title"] == "Custom Blog"
    assert node_vars["caddy_tls"]["https_port"] == 443
    assert node_vars["proxy_stack"]["uuid"]
    assert node_vars["proxy_stack"]["password"]
    assert node_vars["monitor"]["check_containers"] == ["vps-forge-proxy"]
    assert node_vars["custom_extra"] == "hello"
    assert "ansible_host" not in node_vars

    if cli.sys.platform != "win32":
        assert stat.S_IMODE(node_vars_file.stat().st_mode) == 0o600


def test_compile_disabled_module_excluded_from_enabled_modules(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "caddy_tls"]
    data["nodes"][0]["caddy_tls"] = {"enabled": False}

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", tmp_path / "output")

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)

    inv = yaml.safe_load(inv_file.read_text(encoding="utf-8"))
    assert inv["all"]["hosts"]["tokyo-relay"]["enabled_modules"] == ["docker_base"]
    node_vars = yaml.safe_load(
        (inv_file.parent / "host_vars" / "tokyo-relay.yml").read_text(encoding="utf-8")
    )
    assert "caddy_tls" not in node_vars
    assert not (tmp_path / "output").exists()


# ---------------------------------------------------------------------------
# F3: proxy_stack Secrets & output/ Artifacts Tests
# ---------------------------------------------------------------------------


def test_proxy_stack_generates_and_reuses_credentials_idempotently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)
        cred_path = out_dir / "tokyo-relay" / "credentials.json"
        first_creds = json.loads(cred_path.read_text(encoding="utf-8"))
        if cli.sys.platform != "win32":
            assert stat.S_IMODE(cred_path.stat().st_mode) == 0o600

        cli._load_and_compile(cfg_file)
        second_creds = json.loads(cred_path.read_text(encoding="utf-8"))

    assert first_creds == second_creds
    assert first_creds["uuid"]
    assert first_creds["password"]
    assert (out_dir / "tokyo-relay" / "client.json").exists()
    assert (out_dir / "tokyo-relay" / "links.txt").exists()
    assert (out_dir / "summary.json").exists()


def test_proxy_stack_config_override_wins_over_existing_credentials(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    out_dir = tmp_path / "output"
    cred_dir = out_dir / "tokyo-relay"
    cred_dir.mkdir(parents=True, exist_ok=True)
    (cred_dir / "credentials.json").write_text(
        json.dumps(
            {
                "node": "tokyo-relay",
                "uuid": "11111111-1111-4111-8111-111111111111",
                "password": "old-persisted-password",
            }
        ),
        encoding="utf-8",
    )

    override_uuid = "22222222-2222-4222-8222-222222222222"
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    data["nodes"][0]["proxy_stack"] = {
        "mode": "standalone",
        "uuid": override_uuid,
        "password": "explicit-config-password",
    }

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)

    updated = json.loads((cred_dir / "credentials.json").read_text(encoding="utf-8"))
    assert updated["uuid"] == override_uuid
    assert updated["password"] == "explicit-config-password"


def test_proxy_stack_dry_run_does_not_create_or_modify_output_dir(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file, dry_run=True)

    assert not out_dir.exists()
    host_vars = yaml.safe_load(
        (inv_file.parent / "host_vars" / "tokyo-relay.yml").read_text(encoding="utf-8")
    )
    assert host_vars["proxy_stack"]["uuid"]
    assert host_vars["proxy_stack"]["password"]

    # If credentials.json already exists, --dry-run reuses it without modifying output/
    persisted_uuid = "33333333-3333-4333-8333-333333333333"
    (out_dir / "tokyo-relay").mkdir(parents=True, exist_ok=True)
    (out_dir / "tokyo-relay" / "credentials.json").write_text(
        json.dumps({"uuid": persisted_uuid, "password": "keep-me"}),
        encoding="utf-8",
    )
    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file, dry_run=True)

    host_vars_2 = yaml.safe_load(
        (inv_file.parent / "host_vars" / "tokyo-relay.yml").read_text(encoding="utf-8")
    )
    assert host_vars_2["proxy_stack"]["uuid"] == persisted_uuid
    assert host_vars_2["proxy_stack"]["password"] == "keep-me"
    assert not (out_dir / "summary.json").exists()


def test_proxy_stack_relay_before_landing_and_tls_consistency(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    # Relay listed before landing
    data["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    data["nodes"][0]["proxy_stack"] = {
        "mode": "relay",
        "protocol": "vless_ws",
        "landing_node": "us-landing",
    }

    landing = _sample_config_dict(priv, pub)["nodes"][0]
    landing["name"] = "us-landing"
    landing["role"] = "landing"
    landing["host"] = "198.51.100.25"
    landing["modules"] = ["docker_base", "caddy_tls", "proxy_stack"]
    landing["caddy_tls"] = {
        "domain": "landing.example.com",
        "tls_mode": "acme",
        "mode": "reverse_proxy",
        "upstream": "127.0.0.1:10443",
        "https_port": 443,
    }
    landing["proxy_stack"] = {
        "mode": "landing",
        "protocol": "vless_ws",
        "listen_port": 10443,
        "public_host": "landing.example.com",
        "public_port": 443,
        "upstream_proxy": {
            "type": "socks",
            "host": "203.0.113.99",
            "port": 1080,
            "username": "res_user",
            "password": "super-secret-res-password",
        },
    }
    data["nodes"].append(landing)

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)

    relay_vars = yaml.safe_load(
        (inv_file.parent / "host_vars" / "tokyo-relay.yml").read_text(encoding="utf-8")
    )
    landing_vars = yaml.safe_load(
        (inv_file.parent / "host_vars" / "us-landing.yml").read_text(encoding="utf-8")
    )

    rt = relay_vars["proxy_stack"]["relay_target"]
    assert rt["host"] == "landing.example.com"
    assert rt["port"] == 443
    assert rt["protocol"] == "vless_ws"
    assert rt["uuid"] == landing_vars["proxy_stack"]["uuid"]
    assert rt["tls"] is True
    assert rt["tls_sni"] == "landing.example.com"

    summary_text = (out_dir / "summary.json").read_text(encoding="utf-8")
    assert "super-secret-res-password" not in summary_text
    summary = json.loads(summary_text)
    assert summary["nodes"]["tokyo-relay"]["chain"] == [
        "client",
        "tokyo-relay",
        "us-landing",
        "upstream:socks:203.0.113.99:1080",
    ]
    assert summary["nodes"]["us-landing"]["upstream_proxy"]["has_auth"] is True


def test_proxy_stack_client_configs_and_share_links_for_all_protocols(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)

    n1 = data["nodes"][0]
    n1["name"] = "node-vless"
    n1["modules"] = ["caddy_tls", "proxy_stack"]
    n1["caddy_tls"] = {"domain": "vless.example.com", "tls_mode": "acme", "https_port": 443}
    n1["proxy_stack"] = {
        "protocol": "vless_ws",
        "public_host": "vless.example.com",
        "public_port": 443,
        "ws_path": "/tunnel",
        "local_socks_port": 10808,
    }

    n2 = _sample_config_dict(priv, pub)["nodes"][0]
    n2["name"] = "node-trojan"
    n2["host"] = "198.51.100.20"
    n2["modules"] = ["caddy_tls", "proxy_stack"]
    n2["caddy_tls"] = {"tls_mode": "internal", "mode": "masquerade", "https_port": 443}
    n2["proxy_stack"] = {
        "protocol": "trojan",
        "listen_port": 8443,
        "password": "trj/pass+1",
        "local_socks_port": 10809,
    }

    n3 = _sample_config_dict(priv, pub)["nodes"][0]
    n3["name"] = "node-ss"
    n3["host"] = "198.51.100.30"
    n3["modules"] = ["caddy_tls", "proxy_stack"]
    n3["caddy_tls"] = {"tls_mode": "internal", "https_port": 443}
    n3["proxy_stack"] = {
        "protocol": "shadowsocks",
        "listen_port": 10443,  # differs from caddy https_port=443 -> tls=False
        "password": "ss-password-123",
    }

    n4 = _sample_config_dict(priv, pub)["nodes"][0]
    n4["name"] = "node-vless-internal"
    n4["host"] = "198.51.100.40"
    n4["modules"] = ["caddy_tls", "proxy_stack"]
    n4["caddy_tls"] = {"tls_mode": "internal", "https_port": 8443}
    n4["proxy_stack"] = {
        "protocol": "vless_ws",
        "public_port": 8443,
        "local_socks_port": 10810,
    }

    data["nodes"] = [n1, n2, n3, n4]
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)

    c1 = json.loads((out_dir / "node-vless" / "client.json").read_text(encoding="utf-8"))
    assert c1["outbounds"][0]["type"] == "vless"
    assert c1["outbounds"][0]["tls"]["enabled"] is True
    assert c1["outbounds"][0]["tls"]["server_name"] == "vless.example.com"
    l1 = (out_dir / "node-vless" / "links.txt").read_text(encoding="utf-8").strip()
    assert l1.startswith("vless://") and "security=tls" in l1 and "sni=vless.example.com" in l1

    c2 = json.loads((out_dir / "node-trojan" / "client.json").read_text(encoding="utf-8"))
    assert c2["outbounds"][0]["type"] == "trojan"
    assert c2["outbounds"][0]["tls"]["enabled"] is False
    l2 = (out_dir / "node-trojan" / "links.txt").read_text(encoding="utf-8").strip()
    assert l2.startswith("trojan://trj%2Fpass%2B1@198.51.100.20:8443?")
    assert "security=none" in l2

    c4 = json.loads((out_dir / "node-vless-internal" / "client.json").read_text(encoding="utf-8"))
    assert c4["outbounds"][0]["tls"]["insecure"] is True
    l4 = (out_dir / "node-vless-internal" / "links.txt").read_text(encoding="utf-8").strip()
    assert "allowInsecure=1" in l4

    c3 = json.loads((out_dir / "node-ss" / "client.json").read_text(encoding="utf-8"))
    assert c3["outbounds"][0]["type"] == "shadowsocks"
    assert c3["outbounds"][0]["method"] == "aes-256-gcm"
    l3 = (out_dir / "node-ss" / "links.txt").read_text(encoding="utf-8").strip()
    expected_b64 = base64.urlsafe_b64encode(b"aes-256-gcm:ss-password-123").decode().rstrip("=")
    assert l3.startswith(f"ss://{expected_b64}@198.51.100.30:10443#")


# ---------------------------------------------------------------------------
# F4: doctor --deep Container Health & Remote Egress Tests
# ---------------------------------------------------------------------------


def test_parse_deep_probe_output_with_containers_and_egress() -> None:
    sample = (
        "Welcome banner ignored\n"
        "bad_lowercase_key=ignore\n"
        "SSH_PORTS=2222\n"
        "CONTAINERS_RUNNING=2\n"
        "CONTAINERS_TOTAL=2\n"
        "CONTAINERS_UNHEALTHY=0\n"
        "CONTAINER_DETAILS=vps-forge-proxy:running(Up 2 hours (healthy)),vps-forge-caddy:running(Up 2 hours)\n"
        "EGRESS_DIRECT=ok:203.0.113.10\n"
        "EGRESS_PROXY=ok:198.51.100.99\n"
    )
    parsed = cli._parse_deep_probe_output(sample)
    assert "bad_lowercase_key" not in parsed
    assert parsed["CONTAINERS_RUNNING"] == "2"
    assert parsed["CONTAINERS_TOTAL"] == "2"
    assert parsed["CONTAINERS_UNHEALTHY"] == "0"
    assert parsed["EGRESS_DIRECT"] == "ok:203.0.113.10"
    assert parsed["EGRESS_PROXY"] == "ok:198.51.100.99"


def test_deep_probe_node_injects_proxy_socks_port(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    cfg_plain = ForgeConfig.model_validate(data)

    data_proxy = _sample_config_dict(priv, pub)
    data_proxy["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    data_proxy["nodes"][0]["proxy_stack"] = {"local_socks_port": 10888}
    cfg_proxy = ForgeConfig.model_validate(data_proxy)

    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")

    ok_proc = MagicMock(returncode=0, stdout="SSH_PORTS=2222\n", stderr="")
    with (
        patch.object(cli, "_detect_live_ssh_port", return_value=2222),
        patch.object(cli.subprocess, "run", return_value=ok_proc) as mock_run,
    ):
        cli._deep_probe_node(cfg_plain.nodes[0], cfg_plain.global_cfg.admin_user)
        cmd_plain = mock_run.call_args.args[0]
        assert cmd_plain[-1].startswith("PROXY_SOCKS_PORT=\n")
        assert mock_run.call_args.kwargs["timeout"] == 30

        cli._deep_probe_node(cfg_proxy.nodes[0], cfg_proxy.global_cfg.admin_user)
        cmd_proxy = mock_run.call_args.args[0]
        assert cmd_proxy[-1].startswith("PROXY_SOCKS_PORT=10888\n")


def test_cli_doctor_deep_renders_containers_and_egress(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    second = dict(data["nodes"][0])
    second["name"] = "us-landing"
    second["host"] = "198.51.100.25"
    data["nodes"].append(second)

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")

    proc_ok = MagicMock(
        returncode=0,
        stdout=(
            "SSH_PORTS=2222\n"
            "UFW_STATUS=active\n"
            "UFW_RULES=2222/tcp(ALLOW)\n"
            "BBR=bbr/fq\n"
            "FAIL2BAN=active\n"
            "DOCKER=active\n"
            "MEM=800MB/1024MB\n"
            "DISK=15G/20G(25%)\n"
            "CONTAINERS_RUNNING=2\n"
            "CONTAINERS_TOTAL=2\n"
            "CONTAINERS_UNHEALTHY=0\n"
            "CONTAINER_DETAILS=vps-forge-caddy:running(Up 1h),vps-forge-proxy:running(Up 1h)\n"
            "EGRESS_DIRECT=ok:203.0.113.10\n"
            "EGRESS_PROXY=NA\n"
        ),
        stderr="",
    )
    proc_unhealthy = MagicMock(
        returncode=0,
        stdout=(
            "SSH_PORTS=2222\n"
            "UFW_STATUS=active\n"
            "UFW_RULES=2222/tcp(ALLOW)\n"
            "BBR=bbr/fq\n"
            "FAIL2BAN=active\n"
            "DOCKER=active\n"
            "MEM=700MB/1024MB\n"
            "DISK=12G/20G(40%)\n"
            "CONTAINERS_RUNNING=1\n"
            "CONTAINERS_TOTAL=2\n"
            "CONTAINERS_UNHEALTHY=1\n"
            "CONTAINER_DETAILS=vps-forge-proxy:exited(Exited (1))\n"
            "EGRESS_DIRECT=unreachable\n"
            "EGRESS_PROXY=ok:198.51.100.99\n"
        ),
        stderr="",
    )

    with (
        patch.object(cli, "_tcp_probe", return_value=True),
        patch.object(cli, "_detect_live_ssh_port", return_value=2222),
        patch.object(cli.subprocess, "run", side_effect=[proc_ok, proc_unhealthy]),
    ):
        res = runner.invoke(
            cli.app,
            ["doctor", "--config", str(cfg_file), "--deep"],
            env={"COLUMNS": "220"},
        )

    assert res.exit_code == 0
    assert "2/2 健康" in res.stdout
    assert "1/2 (异常:1)" in res.stdout
    assert "ok:203.0.113.10" in res.stdout
    assert "ok:198.51.100.99" in res.stdout
    assert "容器明细 (tokyo-relay)" in res.stdout


def test_remote_deep_check_script_posix_syntax() -> None:
    sh_bin = shutil.which("sh")
    if not sh_bin:
        pytest.skip("POSIX sh not available on host")
    script = f"PROXY_SOCKS_PORT=10808\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n"
    proc = subprocess.run([sh_bin, "-n"], input=script, text=True, capture_output=True, check=False)
    assert proc.returncode == 0, proc.stderr


def test_remote_deep_check_script_runtime_egress_and_containers(tmp_path: Path) -> None:
    if os.name == "nt":
        pytest.skip("POSIX sh stub execution is not supported on native Windows")
    sh_bin = shutil.which("sh")
    if not sh_bin:
        pytest.skip("POSIX sh not available on host")

    mock_bin = tmp_path / "mock_bin"
    mock_bin.mkdir()

    sudo_stub = mock_bin / "sudo"
    sudo_stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    sudo_stub.chmod(0o755)

    docker_stub = mock_bin / "docker"
    docker_stub.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "ps" ]; then\n'
        "  printf '%s\\n' \\\n"
        '    "vps-forge-caddy|running|Up 2 hours (healthy), 0.0.0.0:443->443/tcp" \\\n'
        '    "vps-forge-proxy|exited|Exited (1) 5 minutes ago, port 10443" \\\n'
        '    "vps-forge-monitor|running|Up 2 hours (unhealthy)"\n'
        "  exit 0\n"
        "fi\n"
        "exit 0\n",
        encoding="utf-8",
    )
    docker_stub.chmod(0o755)

    curl_stub = mock_bin / "curl"
    curl_stub.write_text(
        "#!/bin/sh\n"
        'if [ -n "${MOCK_CURL_LOG:-}" ]; then\n'
        '  printf "%s\\n" "$*" >> "$MOCK_CURL_LOG"\n'
        "fi\n"
        'for arg in "$@"; do\n'
        '  if [ "$arg" = "--socks5-hostname" ]; then\n'
        '    if [ "${MOCK_PROXY_FAIL:-0}" = "1" ]; then\n'
        "      exit 7\n"
        "    fi\n"
        '    printf "%s\\n" "${MOCK_PROXY_IP:-198.51.100.77}"\n'
        "    exit 0\n"
        "  fi\n"
        "done\n"
        'printf "%s\\n" "${MOCK_DIRECT_IP:-203.0.113.10}"\n'
        "exit 0\n",
        encoding="utf-8",
    )
    curl_stub.chmod(0o755)

    base_env = os.environ.copy()
    base_env["PATH"] = f"{mock_bin}:{base_env.get('PATH', '/usr/bin:/bin')}"

    # Case 1: PROXY_SOCKS_PORT set and curl --socks5-hostname returns valid IP
    curl_log = tmp_path / "curl_args.log"
    env_ok = dict(base_env, MOCK_CURL_LOG=str(curl_log), MOCK_PROXY_FAIL="0")
    res_ok = subprocess.run(
        [sh_bin, "-s"],
        input=f"PROXY_SOCKS_PORT=10808\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n",
        text=True,
        capture_output=True,
        env=env_ok,
        check=False,
    )
    assert res_ok.returncode == 0, res_ok.stderr
    parsed_ok = cli._parse_deep_probe_output(res_ok.stdout)
    assert parsed_ok["CONTAINERS_TOTAL"] == "3"
    assert parsed_ok["CONTAINERS_RUNNING"] == "2"
    assert parsed_ok["CONTAINERS_UNHEALTHY"] == "2"
    assert parsed_ok["CONTAINER_DETAILS"] == (
        "vps-forge-caddy:running(Up 2 hours (healthy); 0.0.0.0:443->443/tcp),"
        "vps-forge-proxy:exited(Exited (1) 5 minutes ago; port 10443),"
        "vps-forge-monitor:running(Up 2 hours (unhealthy))"
    )
    assert parsed_ok["EGRESS_DIRECT"] == "ok:203.0.113.10"
    assert parsed_ok["EGRESS_PROXY"] == "ok:198.51.100.77"
    assert "--socks5-hostname 127.0.0.1:10808" in curl_log.read_text(encoding="utf-8")

    # Case 2: PROXY_SOCKS_PORT set and curl --socks5-hostname fails
    env_fail = dict(base_env, MOCK_PROXY_FAIL="1")
    res_fail = subprocess.run(
        [sh_bin, "-s"],
        input=f"PROXY_SOCKS_PORT=10808\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n",
        text=True,
        capture_output=True,
        env=env_fail,
        check=False,
    )
    assert res_fail.returncode == 0, res_fail.stderr
    parsed_fail = cli._parse_deep_probe_output(res_fail.stdout)
    assert parsed_fail["EGRESS_DIRECT"] == "ok:203.0.113.10"
    assert parsed_fail["EGRESS_PROXY"] == "unreachable"

    # Case 3: Empty PROXY_SOCKS_PORT emits EGRESS_PROXY=NA
    res_na = subprocess.run(
        [sh_bin, "-s"],
        input=f"PROXY_SOCKS_PORT=\n{cli.REMOTE_DEEP_CHECK_SCRIPT}\n",
        text=True,
        capture_output=True,
        env=base_env,
        check=False,
    )
    assert res_na.returncode == 0, res_na.stderr
    parsed_na = cli._parse_deep_probe_output(res_na.stdout)
    assert parsed_na["EGRESS_DIRECT"] == "ok:203.0.113.10"
    assert parsed_na["EGRESS_PROXY"] == "NA"


def test_module_vars_proxy_stack_overrides_consistent_across_outputs_and_probe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    data["nodes"][0]["proxy_stack"] = {
        "mode": "relay",
        "protocol": "vless_ws",
        "landing_node": "us-landing",
    }

    landing = _sample_config_dict(priv, pub)["nodes"][0]
    landing["name"] = "us-landing"
    landing["role"] = "landing"
    landing["host"] = "198.51.100.25"
    landing["modules"] = ["docker_base", "caddy_tls", "proxy_stack"]
    landing["caddy_tls"] = {
        "domain": "landing.example.com",
        "tls_mode": "acme",
        "mode": "reverse_proxy",
        "upstream": "127.0.0.1:10443",
        "https_port": 443,
    }
    landing["proxy_stack"] = {
        "mode": "landing",
        "protocol": "vless_ws",
        "listen_port": 10443,
        "public_host": "landing.example.com",
        "public_port": 443,
        "uuid": "11111111-1111-4111-8111-111111111111",
        "password": "initial-password",
        "local_socks_port": 10808,
        "upstream_proxy": {
            "type": "socks",
            "host": "203.0.113.99",
            "port": 1080,
            "username": "res_user",
            "password": "res_password",
        },
    }
    landing["module_vars"] = {
        "caddy_tls": {"tls_mode": "internal", "https_port": 8443},
        "proxy_stack": {
            "uuid": "22222222-2222-4222-8222-222222222222",
            "password": "overridden-password",
            "public_port": 8443,
            "local_socks_port": 10899,
            "upstream_proxy": {"port": 2080},
        },
        "ansible_host": "9.9.9.9",
        "monitor": {"port": 9100},
    }
    data["nodes"].append(landing)

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    key_mirror_dir = tmp_path / "mirrored_keys"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", key_mirror_dir)
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cfg = cli._load_and_compile(cfg_file)

    relay_vars = yaml.safe_load(
        (inv_file.parent / "host_vars" / "tokyo-relay.yml").read_text(encoding="utf-8")
    )
    landing_vars = yaml.safe_load(
        (inv_file.parent / "host_vars" / "us-landing.yml").read_text(encoding="utf-8")
    )

    assert "ansible_host" not in landing_vars
    assert "monitor" not in landing_vars
    assert landing_vars["proxy_stack"]["uuid"] == "22222222-2222-4222-8222-222222222222"
    assert landing_vars["proxy_stack"]["password"] == "overridden-password"
    assert landing_vars["proxy_stack"]["local_socks_port"] == 10899
    assert landing_vars["proxy_stack"]["public_port"] == 8443
    assert landing_vars["proxy_stack"]["upstream_proxy"]["host"] == "203.0.113.99"
    assert landing_vars["proxy_stack"]["upstream_proxy"]["port"] == 2080

    rt = relay_vars["proxy_stack"]["relay_target"]
    assert rt["uuid"] == "22222222-2222-4222-8222-222222222222"
    assert rt["password"] == "overridden-password"
    assert rt["port"] == 8443
    assert rt["tls"] is True
    assert rt["tls_insecure"] is True

    creds = json.loads((out_dir / "us-landing" / "credentials.json").read_text(encoding="utf-8"))
    assert creds["uuid"] == "22222222-2222-4222-8222-222222222222"
    assert creds["password"] == "overridden-password"

    client_cfg = json.loads((out_dir / "us-landing" / "client.json").read_text(encoding="utf-8"))
    assert client_cfg["inbounds"][0]["listen_port"] == 10899
    assert client_cfg["outbounds"][0]["server_port"] == 8443
    assert client_cfg["outbounds"][0]["uuid"] == "22222222-2222-4222-8222-222222222222"
    assert client_cfg["outbounds"][0]["tls"]["insecure"] is True

    share_link = (out_dir / "us-landing" / "links.txt").read_text(encoding="utf-8").strip()
    assert "22222222-2222-4222-8222-222222222222@landing.example.com:8443?" in share_link
    assert "allowInsecure=1" in share_link

    summary_text = (out_dir / "summary.json").read_text(encoding="utf-8")
    assert "res_password" not in summary_text
    summary = json.loads(summary_text)
    assert summary["nodes"]["us-landing"]["endpoint"] == "landing.example.com:8443"
    assert summary["nodes"]["tokyo-relay"]["chain"][-1] == "upstream:socks:203.0.113.99:2080"

    ok_proc = MagicMock(returncode=0, stdout="SSH_PORTS=2222\n", stderr="")
    with (
        patch.object(cli, "_detect_live_ssh_port", return_value=2222),
        patch.object(cli.subprocess, "run", return_value=ok_proc) as mock_run,
    ):
        cli._deep_probe_node(cfg.nodes[1], cfg.global_cfg.admin_user)
        cmd = mock_run.call_args.args[0]
        assert cmd[-1].startswith("PROXY_SOCKS_PORT=10899\n")


@pytest.mark.parametrize(
    "module_vars_payload",
    [
        {"proxy_stack": {"upstream_proxy": {"port": "bad"}}},
        {"proxy_stack": {"upstream_proxy": {"port": True}}},
        {"proxy_stack": {"upstream_proxy": "not_a_dict"}},
        {"proxy_stack": {"local_socks_port": "bad"}},
        {"proxy_stack": {"local_socks_port": True}},
        {"proxy_stack": {"local_socks_port": False}},
        {"proxy_stack": {"local_socks_port": 0}},
        {"proxy_stack": {"local_socks_port": 70000}},
        {"proxy_stack": {"protocol": "bogus_proto"}},
        {"caddy_tls": {"https_port": True}},
        {"monitor": {"port": True}},
    ],
)
def test_module_vars_invalid_typed_overrides_fail_cleanly_in_cli(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    module_vars_payload: dict,
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "caddy_tls", "proxy_stack", "monitor"]
    data["nodes"][0]["caddy_tls"] = {"tls_mode": "internal"}
    data["nodes"][0]["proxy_stack"] = {
        "mode": "standalone",
        "upstream_proxy": {"type": "socks", "host": "203.0.113.99", "port": 1080},
    }
    data["nodes"][0]["monitor"] = {"port": 9100, "health_port": 9101}
    data["nodes"][0]["module_vars"] = module_vars_payload

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)
    monkeypatch.setattr(cli.sys, "platform", "linux")

    with (
        patch.object(cli, "_detect_live_ssh_port", return_value=22),
        patch.object(cli.subprocess, "run") as mock_run,
    ):
        res = runner.invoke(cli.app, ["apply", "--config", str(cfg_file), "--dry-run"])

    assert res.exit_code == 1
    assert res.exception is None or isinstance(res.exception, SystemExit)
    assert "配置校验失败" in res.stdout
    assert not out_dir.exists()
    assert not inv_file.exists()
    mock_run.assert_not_called()

    with pytest.raises(typer.Exit) as exc_info:
        cli._load_and_compile(cfg_file)
    assert exc_info.value.exit_code == 1
    assert not out_dir.exists()


def test_module_vars_local_socks_none_and_custom_extra_keys(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", "caddy_tls", "proxy_stack"]
    data["nodes"][0]["caddy_tls"] = {"tls_mode": "internal"}
    data["nodes"][0]["proxy_stack"] = {"mode": "standalone", "local_socks_port": 10808}
    data["nodes"][0]["module_vars"] = {
        "caddy_tls": {"custom_note": "ok", "masquerade_title": "Custom"},
        "proxy_stack": {"local_socks_port": None},
    }

    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cfg = cli._load_and_compile(cfg_file)

    node_vars = yaml.safe_load(
        (inv_file.parent / "host_vars" / "tokyo-relay.yml").read_text(encoding="utf-8")
    )
    assert node_vars["caddy_tls"]["custom_note"] == "ok"
    assert node_vars["caddy_tls"]["masquerade_title"] == "Custom"
    assert node_vars["proxy_stack"]["local_socks_port"] is None

    client_cfg = json.loads((out_dir / "tokyo-relay" / "client.json").read_text(encoding="utf-8"))
    assert client_cfg["inbounds"][0]["listen_port"] == 10808

    ok_proc = MagicMock(returncode=0, stdout="SSH_PORTS=2222\n", stderr="")
    with (
        patch.object(cli, "_detect_live_ssh_port", return_value=2222),
        patch.object(cli.subprocess, "run", return_value=ok_proc) as mock_run,
    ):
        cli._deep_probe_node(cfg.nodes[0], cfg.global_cfg.admin_user)
        cmd = mock_run.call_args.args[0]
        assert cmd[-1].startswith("PROXY_SOCKS_PORT=\n")


def test_upstream_info_and_deep_probe_defensive_edge_inputs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert cli._upstream_info(None) is None
    assert cli._upstream_info("not_a_dict") is None
    assert cli._upstream_info({"port": None}) == ("", "", 0, False)
    assert cli._upstream_info({"port": "bad"}) == ("", "", 0, False)
    assert cli._upstream_info({"port": True}) == ("", "", 0, False)
    assert cli._upstream_info(
        UpstreamProxyConfig(type="http", host="198.51.100.50", port=3128, username="u")
    ) == ("http", "198.51.100.50", 3128, True)

    priv, pub = _write_key_pair(tmp_path)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    ok_proc = MagicMock(returncode=0, stdout="SSH_PORTS=2222\n", stderr="")

    for edge_port in (None, "not_a_dict", {"port": None}, True, False, 0, 70000):
        data = _sample_config_dict(priv, pub)
        data["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
        cfg = ForgeConfig.model_validate(data)
        cfg.nodes[0].module_vars = {"proxy_stack": {"local_socks_port": edge_port}}
        with (
            patch.object(cli, "_detect_live_ssh_port", return_value=2222),
            patch.object(cli.subprocess, "run", return_value=ok_proc) as mock_run,
        ):
            cli._deep_probe_node(cfg.nodes[0], cfg.global_cfg.admin_user)
            cmd = mock_run.call_args.args[0]
            assert cmd[-1].startswith("PROXY_SOCKS_PORT=\n")


# ---------------------------------------------------------------------------
# Post-merge module_vars Validation (Schema, doctor, and compile)
# ---------------------------------------------------------------------------


def _assert_rejected_everywhere(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    data: dict,
    *,
    match: str | None = None,
) -> None:
    """Assert config fails cleanly in ForgeConfig.model_validate, doctor, and apply --dry-run."""
    with pytest.raises(ValidationError, match=match):
        ForgeConfig.model_validate(data)

    cfg_file = tmp_path / "invalid_config.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    res_doc = runner.invoke(cli.app, ["doctor", "--config", str(cfg_file)])
    assert res_doc.exit_code == 1
    assert "配置校验失败" in res_doc.stdout

    monkeypatch.setattr(cli.sys, "platform", "linux")
    with (
        patch.object(cli, "_detect_live_ssh_port", return_value=22),
        patch.object(cli.subprocess, "run") as mock_run,
    ):
        res_app = runner.invoke(cli.app, ["apply", "--config", str(cfg_file), "--dry-run"])
    assert res_app.exit_code == 1
    assert "配置校验失败" in res_app.stdout
    assert not inv_file.exists()
    assert not out_dir.exists()
    mock_run.assert_not_called()


def test_module_vars_proxy_stack_topology_bypasses_rejected(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)

    # 1. relay -> nonexistent via module_vars
    c_missing = _sample_config_dict(priv, pub)
    c_missing["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    c_missing["nodes"][0]["proxy_stack"] = {"mode": "standalone", "protocol": "vless_ws"}
    c_missing["nodes"][0]["module_vars"] = {
        "proxy_stack": {"mode": "relay", "landing_node": "does-not-exist"}
    }
    _assert_rejected_everywhere(tmp_path, monkeypatch, c_missing, match="不存在")

    # 2. relay -> disabled landing via module_vars
    c_disabled = _sample_config_dict(priv, pub)
    c_disabled["nodes"][0]["name"] = "r1"
    c_disabled["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    c_disabled["nodes"][0]["proxy_stack"] = {"mode": "relay", "landing_node": "l1"}
    l1 = _sample_config_dict(priv, pub)["nodes"][0]
    l1["name"] = "l1"
    l1["host"] = "198.51.100.25"
    l1["modules"] = ["docker_base", "proxy_stack"]
    l1["proxy_stack"] = {"mode": "landing"}
    l1["module_vars"] = {"proxy_stack": {"enabled": False}}
    c_disabled["nodes"].append(l1)
    _assert_rejected_everywhere(tmp_path, monkeypatch, c_disabled, match="未启用 proxy_stack")

    # 3. relay -> self via module_vars
    c_self = _sample_config_dict(priv, pub)
    c_self["nodes"][0]["name"] = "r1"
    c_self["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    c_self["nodes"][0]["proxy_stack"] = {"mode": "standalone"}
    c_self["nodes"][0]["module_vars"] = {
        "proxy_stack": {"mode": "relay", "landing_node": "r1"}
    }
    _assert_rejected_everywhere(tmp_path, monkeypatch, c_self, match="指向自身")

    # 4. circular relay <-> relay via module_vars
    c_cycle = _sample_config_dict(priv, pub)
    c_cycle["nodes"][0]["name"] = "r1"
    c_cycle["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    c_cycle["nodes"][0]["proxy_stack"] = {"mode": "relay", "landing_node": "l1"}
    l1_cycle = _sample_config_dict(priv, pub)["nodes"][0]
    l1_cycle["name"] = "l1"
    l1_cycle["host"] = "198.51.100.25"
    l1_cycle["modules"] = ["docker_base", "proxy_stack"]
    l1_cycle["proxy_stack"] = {"mode": "landing"}
    l1_cycle["module_vars"] = {"proxy_stack": {"mode": "relay", "landing_node": "r1"}}
    c_cycle["nodes"].append(l1_cycle)
    _assert_rejected_everywhere(tmp_path, monkeypatch, c_cycle, match="不能作为 relay 落地目标")


@pytest.mark.parametrize("mod_name", ["caddy_tls", "proxy_stack", "monitor"])
@pytest.mark.parametrize("bad_val", ["bad-string", 123, ["a"], True, None])
def test_module_vars_non_dict_typed_module_rejected(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    mod_name: str,
    bad_val: object,
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["modules"] = ["docker_base", mod_name]
    if mod_name == "caddy_tls":
        data["nodes"][0]["caddy_tls"] = {"tls_mode": "internal"}
    data["nodes"][0]["module_vars"] = {mod_name: bad_val}
    _assert_rejected_everywhere(tmp_path, monkeypatch, data, match="必须为字典对象")

    # Also rejected even when the module is not listed in node.modules
    data_inactive = _sample_config_dict(priv, pub)
    data_inactive["nodes"][0]["modules"] = ["docker_base"]
    data_inactive["nodes"][0]["module_vars"] = {mod_name: bad_val}
    _assert_rejected_everywhere(tmp_path, monkeypatch, data_inactive, match="必须为字典对象")


def test_module_vars_invalid_caddy_tls_and_container_collision_rejected_in_doctor_and_compile(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)

    # acme + localhost via module_vars rejected by schema, doctor, and apply --dry-run
    bad_acme = _sample_config_dict(priv, pub)
    bad_acme["nodes"][0]["modules"] = ["docker_base", "caddy_tls"]
    bad_acme["nodes"][0]["caddy_tls"] = {"tls_mode": "internal", "domain": "localhost"}
    bad_acme["nodes"][0]["module_vars"] = {"caddy_tls": {"tls_mode": "acme"}}
    _assert_rejected_everywhere(tmp_path, monkeypatch, bad_acme, match="localhost")

    # http_port == https_port via module_vars rejected
    bad_ports = _sample_config_dict(priv, pub)
    bad_ports["nodes"][0]["modules"] = ["docker_base", "caddy_tls"]
    bad_ports["nodes"][0]["caddy_tls"] = {"tls_mode": "internal", "http_port": 80, "https_port": 443}
    bad_ports["nodes"][0]["module_vars"] = {"caddy_tls": {"https_port": 80}}
    _assert_rejected_everywhere(tmp_path, monkeypatch, bad_ports, match="http_port")

    # container_name collision via module_vars rejected
    bad_cname = _sample_config_dict(priv, pub)
    bad_cname["nodes"][0]["modules"] = ["docker_base", "proxy_stack", "monitor"]
    bad_cname["nodes"][0]["proxy_stack"] = {"container_name": "vps-forge-proxy"}
    bad_cname["nodes"][0]["monitor"] = {"container_name": "vps-forge-monitor"}
    bad_cname["nodes"][0]["module_vars"] = {
        "monitor": {"container_name": "vps-forge-proxy"}
    }
    _assert_rejected_everywhere(tmp_path, monkeypatch, bad_cname, match="container_name")


def test_module_vars_valid_relay_landing_and_unreferenced_disabled_proxy_succeed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    priv, pub = _write_key_pair(tmp_path)
    data = _sample_config_dict(priv, pub)
    data["nodes"][0]["name"] = "edge-relay"
    data["nodes"][0]["modules"] = ["docker_base", "proxy_stack"]
    data["nodes"][0]["proxy_stack"] = {"mode": "standalone", "protocol": "trojan"}
    data["nodes"][0]["module_vars"] = {
        "proxy_stack": {
            "mode": "relay",
            "landing_node": "core-landing",
            "protocol": "vless_ws",
            "ws_path": "/relay-ws",
        }
    }

    landing = _sample_config_dict(priv, pub)["nodes"][0]
    landing["name"] = "core-landing"
    landing["host"] = "198.51.100.25"
    landing["modules"] = ["docker_base", "caddy_tls", "proxy_stack"]
    landing["caddy_tls"] = {
        "tls_mode": "internal",
        "domain": "localhost",
        "mode": "reverse_proxy",
        "upstream": "127.0.0.1:10443",
    }
    landing["proxy_stack"] = {"mode": "landing", "protocol": "vless_ws", "listen_port": 10443}
    landing["module_vars"] = {
        "caddy_tls": {"tls_mode": "acme", "domain": "land.example.com", "https_port": 8443},
        "proxy_stack": {"public_host": "land.example.com", "public_port": 8443},
    }

    disabled_extra = _sample_config_dict(priv, pub)["nodes"][0]
    disabled_extra["name"] = "idle-node"
    disabled_extra["host"] = "198.51.100.30"
    disabled_extra["modules"] = ["docker_base", "proxy_stack"]
    disabled_extra["proxy_stack"] = {"mode": "standalone"}
    disabled_extra["module_vars"] = {"proxy_stack": {"enabled": False}}

    data["nodes"].extend([landing, disabled_extra])

    cfg = ForgeConfig.model_validate(data)
    assert len(cfg.nodes) == 3

    cfg_file = tmp_path / "valid_override.yaml"
    cfg_file.write_text(yaml.safe_dump(data), encoding="utf-8")

    inv_file = tmp_path / "inventory" / "hosts.yml"
    out_dir = tmp_path / "output"
    monkeypatch.setattr(cli, "INVENTORY_FILE", inv_file)
    monkeypatch.setattr(cli, "KEY_MIRROR_DIR", tmp_path / "mirrored_keys")
    monkeypatch.setattr(cli, "OUTPUT_DIR", out_dir)

    with patch.object(cli, "_tcp_probe", return_value=True):
        res_doc = runner.invoke(cli.app, ["doctor", "--config", str(cfg_file)])
    assert res_doc.exit_code == 0

    with patch.object(cli, "_detect_live_ssh_port", return_value=22):
        cli._load_and_compile(cfg_file)

    relay_vars = yaml.safe_load(
        (inv_file.parent / "host_vars" / "edge-relay.yml").read_text(encoding="utf-8")
    )
    assert relay_vars["proxy_stack"]["mode"] == "relay"
    assert relay_vars["proxy_stack"]["ws_path"] == "/relay-ws"
    assert relay_vars["proxy_stack"]["relay_target"]["host"] == "land.example.com"
    assert relay_vars["proxy_stack"]["relay_target"]["port"] == 8443
    assert relay_vars["proxy_stack"]["relay_target"]["tls"] is True

    inv = yaml.safe_load(inv_file.read_text(encoding="utf-8"))
    assert inv["all"]["hosts"]["idle-node"]["enabled_modules"] == ["docker_base"]


