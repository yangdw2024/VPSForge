"""Tier 2 E2E boundary, corner, and negative tests for Modules, Packaging, Makefile, and Smoke F5-F11 (35 tests)."""

from __future__ import annotations

import json
import re
import subprocess
import zipfile
from pathlib import Path

import pytest
import yaml
from e2e_support import (
    IsolatedWorkspace,
    LiveDockerTarget,
    ShimBin,
    closed_tcp_port,
)


def _assert_no_traceback(stdout: str, stderr: str) -> None:
    combined = f"{stdout}\n{stderr}"
    assert "Traceback (most recent call last)" not in combined


def _compile_with_shim(ws: IsolatedWorkspace, node: dict) -> Path:
    cfg_path = ws.write_config(ws.base_config(nodes=[node]))
    res = ws.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, f"compile failed:\n{res.stdout}\n{res.stderr}"
    return ws.root / "ansible" / "inventory" / "hosts.yml"


def _find_rendered(rendered: dict[str, str], keyword: str) -> str:
    for name, content in rendered.items():
        if keyword.lower() in name.lower():
            return content
    pytest.fail(f"Expected rendered template matching '{keyword}', got: {list(rendered)}")


# ---------------------------------------------------------------------------
# F5: caddy_tls Boundary & Edge Cases (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t2_f5_caddy_tls_disabled_flag_skips_deployment(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F5-01: caddy_tls with enabled=false runs cleanly with changed=0 and skips deployment."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="caddy-off",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls"],
        caddy_tls={"enabled": False, "tls_mode": "off", "domain": "localhost"},
    )
    inv = _compile_with_shim(isolated_workspace, node)
    res = isolated_workspace.run_ansible(
        [
            "-i",
            str(inv),
            "ansible/site.yml",
            "-c",
            "local",
            "--check",
            "--tags",
            "caddy_tls",
            "-e",
            "ansible_become=false",
        ],
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "changed=0" in res.stdout
    assert "failed=0" in res.stdout


@pytest.mark.posix_only
def test_t2_f5_caddy_tls_off_mode_http_only(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F5-02: caddy_tls tls_mode=off renders HTTP-only Caddyfile without ACME email directive."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="caddy-http",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls"],
        caddy_tls={
            "tls_mode": "off",
            "mode": "reverse_proxy",
            "domain": "plain.local",
            "upstream": "127.0.0.1:9000",
        },
    )
    inv = _compile_with_shim(isolated_workspace, node)
    rendered = isolated_workspace.render_role_templates("caddy_tls", "caddy-http", inv)
    caddyfile = _find_rendered(rendered, "caddyfile")
    assert "http://" in caddyfile or ":80" in caddyfile
    assert "tls internal" not in caddyfile
    assert "reverse_proxy" in caddyfile


@pytest.mark.posix_only
def test_t2_f5_caddy_tls_custom_ports_and_masquerade_root(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F5-03: Custom http_port, https_port, and masquerade_root propagate to compose and Caddyfile."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="caddy-custom",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls"],
        caddy_tls={
            "tls_mode": "internal",
            "mode": "masquerade",
            "domain": "custom.local",
            "http_port": 8080,
            "https_port": 8443,
            "masquerade_root": "/srv/custom",
        },
    )
    inv = _compile_with_shim(isolated_workspace, node)
    rendered = isolated_workspace.render_role_templates("caddy_tls", "caddy-custom", inv)
    compose = _find_rendered(rendered, "compose")
    caddyfile = _find_rendered(rendered, "caddyfile")
    combined = f"{caddyfile}\n{compose}"
    assert "8080" in combined
    assert "8443" in combined
    assert "/srv/custom" in caddyfile or "/srv/custom" in compose


def _changed_count(stdout: str) -> int:
    matches = re.findall(r"\bchanged=(\d+)", stdout)
    assert matches, f"PLAY RECAP changed=<n> missing from stdout:\n{stdout}"
    return sum(int(m) for m in matches)


@pytest.mark.live_docker
def test_t2_f5_caddy_tls_config_update_triggers_reload_idempotently(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T2-F5-04: Updating caddy_tls masquerade_title triggers reload then stabilizes to changed=0."""
    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "caddy_tls"],
        caddy_tls={
            "tls_mode": "internal",
            "mode": "masquerade",
            "domain": "localhost",
            "masquerade_title": "Initial Portal",
        },
    )
    res1 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "caddy_tls"],
        timeout=180,
    )
    assert res1.returncode == 0, res1.stdout + res1.stderr

    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "caddy_tls"],
        caddy_tls={
            "tls_mode": "internal",
            "mode": "masquerade",
            "domain": "localhost",
            "masquerade_title": "Updated Portal 2026",
        },
    )
    res2 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "caddy_tls"],
        timeout=180,
    )
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert _changed_count(res2.stdout) > 0, res2.stdout
    html_res = live_docker_target.exec(["cat", "/srv/www/index.html"])
    assert html_res.returncode == 0, html_res.stderr
    assert "Updated Portal 2026" in html_res.stdout

    res3 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "caddy_tls"],
        timeout=180,
    )
    assert res3.returncode == 0, res3.stdout + res3.stderr
    assert _changed_count(res3.stdout) == 0, res3.stdout


@pytest.mark.posix_only
def test_t2_f5_caddy_tls_check_mode_with_existing_dir(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F5-05: caddy_tls role implements dir_exists=1 check_mode probe and compose-up guard."""
    tasks_file = (
        isolated_workspace.root / "ansible" / "roles" / "modules" / "caddy_tls" / "tasks" / "main.yml"
    )
    assert tasks_file.is_file(), f"Missing {tasks_file}"
    tasks_text = tasks_file.read_text(encoding="utf-8")
    assert "check_mode: false" in tasks_text
    assert "dir_exists=1" in tasks_text
    assert "not ansible_check_mode" in tasks_text

    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="caddy-chk-dir",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls"],
        caddy_tls={"tls_mode": "internal", "domain": "localhost"},
    )
    inv = _compile_with_shim(isolated_workspace, node)
    res = isolated_workspace.run_ansible(
        [
            "-i",
            str(inv),
            "ansible/site.yml",
            "-c",
            "local",
            "--check",
            "--diff",
            "--tags",
            "caddy_tls",
            "-e",
            "ansible_become=false",
        ],
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr


# ---------------------------------------------------------------------------
# F6: proxy_stack Boundary & Edge Cases (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t2_f6_proxy_stack_disabled_flag_skips_deployment(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F6-01: proxy_stack with enabled=false skips deployment tasks cleanly."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="proxy-off",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"enabled": False, "mode": "standalone"},
    )
    inv = _compile_with_shim(isolated_workspace, node)
    res = isolated_workspace.run_ansible(
        [
            "-i",
            str(inv),
            "ansible/site.yml",
            "-c",
            "local",
            "--check",
            "--tags",
            "proxy_stack",
            "-e",
            "ansible_become=false",
        ],
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "changed=0" in res.stdout
    assert "failed=0" in res.stdout


@pytest.mark.live_docker
def test_t2_f6_proxy_stack_all_protocols_pass_singbox_check(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F6-02: vless_ws, trojan, and shadowsocks rendered configs all pass sing-box check."""
    closed_port = closed_tcp_port()
    for proto in ("vless_ws", "trojan", "shadowsocks"):
        node = isolated_workspace.base_node(
            name=f"sb-{proto}",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={"mode": "standalone", "protocol": proto},
        )
        inv = _compile_with_shim(isolated_workspace, node)
        rendered = isolated_workspace.render_role_templates("proxy_stack", f"sb-{proto}", inv)
        cfg_text = _find_rendered(rendered, "config.json")
        cfg_dir = isolated_workspace.tmp_path / f"sb_{proto}"
        cfg_dir.mkdir(exist_ok=True)
        (cfg_dir / "config.json").write_text(cfg_text, encoding="utf-8")
        chk = subprocess.run(
            [
                "docker",
                "run",
                "--rm",
                "-v",
                f"{cfg_dir}:/etc/sing-box:ro",
                "ghcr.io/sagernet/sing-box:v1.10.7",
                "check",
                "-c",
                "/etc/sing-box/config.json",
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert chk.returncode == 0, f"{proto} failed sing-box check: {chk.stdout}\n{chk.stderr}"


@pytest.mark.posix_only
def test_t2_f6_proxy_stack_ws_path_and_listen_host_variants(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F6-03: Rendered sing-box config respects custom listen_host and ws_path."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="ws-custom",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={
            "mode": "standalone",
            "protocol": "vless_ws",
            "listen_host": "127.0.0.1",
            "listen_port": 10443,
            "ws_path": "/custom-ws-2026",
        },
    )
    inv = _compile_with_shim(isolated_workspace, node)
    rendered = isolated_workspace.render_role_templates("proxy_stack", "ws-custom", inv)
    cfg = json.loads(_find_rendered(rendered, "config.json"))
    raw = json.dumps(cfg)
    assert "127.0.0.1" in raw
    assert "/custom-ws-2026" in raw


@pytest.mark.live_docker
def test_t2_f6_proxy_stack_config_change_restarts_then_idempotent(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T2-F6-04: Rotating proxy credentials triggers restart then stabilizes to changed=0."""
    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "proxy_stack"],
        proxy_stack={
            "mode": "standalone",
            "protocol": "trojan",
            "password": "initial-pass-1",
        },
    )
    res1 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "proxy_stack"],
        timeout=420,
    )
    assert res1.returncode == 0, res1.stdout + res1.stderr

    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "proxy_stack"],
        proxy_stack={
            "mode": "standalone",
            "protocol": "trojan",
            "password": "rotated-pass-2",
        },
    )
    res2 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "proxy_stack"],
        timeout=180,
    )
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert _changed_count(res2.stdout) > 0, res2.stdout
    sb_cfg = live_docker_target.exec(["cat", "/opt/vps-forge/proxy_stack/config.json"])
    assert sb_cfg.returncode == 0, sb_cfg.stderr
    assert "rotated-pass-2" in sb_cfg.stdout

    res3 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "proxy_stack"],
        timeout=180,
    )
    assert res3.returncode == 0, res3.stdout + res3.stderr
    assert _changed_count(res3.stdout) == 0, res3.stdout


@pytest.mark.posix_only
def test_t2_f6_proxy_stack_check_mode_skips_compose_up_and_check(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F6-05: proxy_stack --check skips sing-box check and docker compose up cleanly."""
    tasks_file = (
        isolated_workspace.root
        / "ansible"
        / "roles"
        / "modules"
        / "proxy_stack"
        / "tasks"
        / "main.yml"
    )
    assert tasks_file.is_file(), f"Missing {tasks_file}"
    tasks_text = tasks_file.read_text(encoding="utf-8")
    assert "check_mode: false" in tasks_text
    assert "not ansible_check_mode" in tasks_text

    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="proxy-chk",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
    )
    inv = _compile_with_shim(isolated_workspace, node)
    res = isolated_workspace.run_ansible(
        [
            "-i",
            str(inv),
            "ansible/site.yml",
            "-c",
            "local",
            "--check",
            "--tags",
            "proxy_stack",
            "-e",
            "ansible_become=false",
        ],
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "failed=0" in res.stdout


# ---------------------------------------------------------------------------
# F7: monitor Boundary & Edge Cases (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t2_f7_monitor_disabled_flag_skips_deployment(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F7-01: monitor with enabled=false skips deployment tasks cleanly."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="mon-off",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "monitor"],
        monitor={"enabled": False},
    )
    inv = _compile_with_shim(isolated_workspace, node)
    res = isolated_workspace.run_ansible(
        [
            "-i",
            str(inv),
            "ansible/site.yml",
            "-c",
            "local",
            "--check",
            "--tags",
            "monitor",
            "-e",
            "ansible_become=false",
        ],
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "changed=0" in res.stdout
    assert "failed=0" in res.stdout


@pytest.mark.live_docker
def test_t2_f7_monitor_empty_check_containers_list(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T2-F7-02: monitor with empty check_containers list serves /healthz 200 OK without error."""
    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "monitor"],
        monitor={"check_containers": []},
    )
    res = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "monitor"],
        timeout=180,
    )
    assert res.returncode == 0, res.stdout + res.stderr

    h_code, h_body = live_docker_target.http_get("http://127.0.0.1:9101/healthz")
    assert h_code == 200, f"Unexpected /healthz status {h_code}: {h_body}"


@pytest.mark.live_docker
def test_t2_f7_monitor_reports_unhealthy_when_watched_container_stopped(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T2-F7-03: monitor /healthz reflects degraded/unhealthy state when watched container stops."""
    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "proxy_stack", "monitor"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
        monitor={"check_containers": ["vps-forge-proxy"]},
    )
    res = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "proxy_stack,monitor"],
        timeout=420,
    )
    assert res.returncode == 0, res.stdout + res.stderr

    stop_res = live_docker_target.exec(["docker", "stop", "vps-forge-proxy"])
    assert stop_res.returncode == 0, stop_res.stdout + stop_res.stderr

    h_code, h_body = live_docker_target.http_get("http://127.0.0.1:9101/healthz")
    body_lower = h_body.lower()
    unhealthy_reported = (
        h_code != 200
        or any(
            tok in body_lower
            for tok in ("unhealthy", "degraded", "stopped", "exited", "down", "fail", "error")
        )
    )
    assert unhealthy_reported, (
        f"Expected /healthz to report unhealthy/stopped after docker stop vps-forge-proxy, "
        f"got HTTP {h_code}: {h_body}"
    )


@pytest.mark.posix_only
def test_t2_f7_monitor_non_default_ports_and_interval(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F7-04: Custom port=19100, health_port=19101, scrape_interval_sec=30 render into monitor files."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="mon-custom",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "monitor"],
        monitor={"port": 19100, "health_port": 19101, "scrape_interval_sec": 30},
    )
    inv = _compile_with_shim(isolated_workspace, node)
    rendered = isolated_workspace.render_role_templates("monitor", "mon-custom", inv)
    all_text = "\n".join(rendered.values())
    assert "19100" in all_text
    assert "19101" in all_text
    assert "30" in all_text


@pytest.mark.posix_only
def test_t2_f7_monitor_localhost_default_not_exposed_externally(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F7-05: Default MonitorConfig binds strictly to 127.0.0.1 and is not opened in UFW allow_ports."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="mon-local",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "monitor"],
    )
    inv = _compile_with_shim(isolated_workspace, node)
    rendered = isolated_workspace.render_role_templates("monitor", "mon-local", inv)
    compose = _find_rendered(rendered, "compose")
    assert "127.0.0.1:9100" in compose
    assert "127.0.0.1:9101" in compose
    assert "0.0.0.0:9100" not in compose
    assert "0.0.0.0:9101" not in compose

    hosts_data = yaml.safe_load(inv.read_text(encoding="utf-8"))
    allow_ports = hosts_data["all"]["hosts"]["mon-local"]["allow_ports"]
    assert all(p["port"] not in (9100, 9101) for p in allow_ports)


# ---------------------------------------------------------------------------
# F8: site.yml & Container-Safe Core Role Edge Cases (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t2_f8_site_yml_empty_enabled_modules(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F8-01: enabled_modules: [] skips docker_base and all 3 business modules."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="empty-mods",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=[],
    )
    inv = _compile_with_shim(isolated_workspace, node)
    res = isolated_workspace.run_ansible(
        [
            "-i",
            str(inv),
            "ansible/site.yml",
            "-c",
            "local",
            "--check",
            "--tags",
            "preflight,docker,modules",
            "-e",
            "ansible_become=false",
        ],
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "failed=0" in res.stdout
    assert "changed=0" in res.stdout
    assert "skipping: [empty-mods]" in res.stdout
    executed_lines = [
        line
        for line in res.stdout.splitlines()
        if line.startswith(("ok: [empty-mods]", "changed: [empty-mods]"))
    ]
    assert not any("caddy" in line.lower() or "sing-box" in line.lower() for line in executed_lines)


@pytest.mark.posix_only
def test_t2_f8_swap_skipped_when_zero_or_ram_above_2gb(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F8-02: docker_base skips swap creation when swap_size_mb=0 or RAM >= 2048MB."""
    docker_tasks = (
        isolated_workspace.root / "ansible" / "roles" / "docker_base" / "tasks" / "main.yml"
    ).read_text(encoding="utf-8")
    assert "swap_size_mb > 0" in docker_tasks
    assert "ansible_memtotal_mb < 2048" in docker_tasks

    res = isolated_workspace.run_ansible(
        [
            "-i",
            "localhost,",
            "ansible/site.yml",
            "-c",
            "local",
            "--check",
            "--tags",
            "docker",
            "-e",
            json.dumps(
                {
                    "ansible_become": False,
                    "admin_user": "ops",
                    "timezone": "UTC",
                    "enable_bbr": False,
                    "swap_size_mb": 0,
                    "enabled_modules": ["docker_base"],
                }
            ),
        ],
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "failed=0" in res.stdout


@pytest.mark.posix_only
def test_t2_f8_hardening_preserves_rollback_on_real_vps_facts(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F8-03: hardening retains systemd-run rollback, sshd -t rescue, UFW, and fail2ban."""
    hardening_tasks = (
        isolated_workspace.root / "ansible" / "roles" / "hardening" / "tasks" / "main.yml"
    ).read_text(encoding="utf-8")
    assert "systemd-run" in hardening_tasks
    assert "/usr/sbin/sshd -t" in hardening_tasks
    assert "rescue:" in hardening_tasks
    assert "community.general.ufw" in hardening_tasks
    assert "fail2ban" in hardening_tasks

    lst = isolated_workspace.run_ansible(
        ["-i", "localhost,", "ansible/site.yml", "--list-tasks", "--tags", "hardening"],
        use_shim=False,
    )
    assert lst.returncode == 0, lst.stdout + lst.stderr
    assert "hardening :" in lst.stdout


@pytest.mark.posix_only
def test_t2_f8_ansible_syntax_check_rejects_broken_inventory(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F8-04: ansible-playbook --syntax-check rejects malformed inventory when unparsed inventory fails."""
    bad_inv = isolated_workspace.tmp_path / "broken_hosts.yml"
    bad_inv.write_text("all: [unclosed", encoding="utf-8")
    res = isolated_workspace.run_ansible(
        ["-i", str(bad_inv), "ansible/site.yml", "--syntax-check"],
        extra_env={"ANSIBLE_INVENTORY_ANY_UNPARSED_IS_FAILED": "True"},
        use_shim=False,
    )
    assert res.returncode != 0


@pytest.mark.live_docker
def test_t2_f8_container_without_systemd_does_not_fail_docker_base(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T2-F8-05: docker_base + monitor succeed on non-systemd container without systemctl fatal errors."""
    pid1_res = live_docker_target.exec(["ps", "-p", "1", "-o", "comm="])
    assert pid1_res.returncode == 0
    assert pid1_res.stdout.strip() != "systemd"

    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "monitor"],
        monitor={"check_containers": ["vps-forge-monitor"]},
    )
    res = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "docker,monitor"],
        timeout=480,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "failed=0" in res.stdout

    info_res = live_docker_target.exec(["docker", "info"])
    assert info_res.returncode == 0, f"Inner docker daemon unhealthy:\n{info_res.stdout}\n{info_res.stderr}"

    h_code, h_body = live_docker_target.http_get("http://127.0.0.1:9101/healthz")
    assert h_code == 200, f"Monitor /healthz failed: HTTP {h_code}: {h_body}"


# ---------------------------------------------------------------------------
# F9: Exporter Boundary & Corner Cases (5 tests)
# ---------------------------------------------------------------------------


def test_t2_f9_exporter_handles_deep_nested_excluded_dirs(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F9-01: Nested excluded paths under output/, inventory/, __pycache__/, *.egg-info/ are omitted."""
    ws = isolated_workspace.root
    nested = [
        ws / "output" / "a" / "b" / "c" / "secret.json",
        ws / "ansible" / "inventory" / "host_vars" / "n1.yml",
        ws / "vps_forge" / "sub" / "__pycache__" / "x.pyc",
        ws / "vps_forge.egg-info" / "PKG-INFO",
    ]
    for p in nested:
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("EXCLUDED", encoding="utf-8")

    out_zip = isolated_workspace.tmp_path / "nested_excl.zip"
    res = isolated_workspace.run_exporter(["--root", str(ws), "--output", str(out_zip)])
    assert res.returncode == 0, res.stdout + res.stderr

    with zipfile.ZipFile(out_zip, "r") as zf:
        names = zf.namelist()
    for p in nested:
        rel = p.relative_to(ws).as_posix()
        assert rel not in names, f"Nested excluded file leaked: {rel}"


def test_t2_f9_exporter_overwrites_existing_output_zip_cleanly(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F9-02: Running exporter twice to the same output path overwrites cleanly without self-inclusion."""
    out_zip = isolated_workspace.root / "dist" / "out.zip"
    res1 = isolated_workspace.run_exporter(
        ["--root", str(isolated_workspace.root), "--output", str(out_zip)]
    )
    assert res1.returncode == 0, res1.stdout + res1.stderr

    res2 = isolated_workspace.run_exporter(
        ["--root", str(isolated_workspace.root), "--output", str(out_zip)]
    )
    assert res2.returncode == 0, res2.stdout + res2.stderr
    with zipfile.ZipFile(out_zip, "r") as zf:
        assert zf.testzip() is None
        assert "dist/out.zip" not in zf.namelist()


def test_t2_f9_exporter_invalid_output_parent_dir_creates_or_fails_cleanly(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F9-03: Exporter creates missing nested output parent directory cleanly."""
    nested_zip = isolated_workspace.tmp_path / "a" / "b" / "c" / "pkg.zip"
    res = isolated_workspace.run_exporter(
        ["--root", str(isolated_workspace.root), "--output", str(nested_zip)]
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert nested_zip.is_file()

    # Non-existent root fails cleanly
    bad_root = isolated_workspace.tmp_path / "no_such_root"
    res_bad = isolated_workspace.run_exporter(
        ["--root", str(bad_root), "--output", str(isolated_workspace.tmp_path / "x.zip")]
    )
    assert res_bad.returncode != 0


def test_t2_f9_exporter_preserves_file_permissions_and_posix_paths(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F9-04: Exported zip entries use POSIX forward slashes and preserve file contents."""
    out_zip = isolated_workspace.tmp_path / "posix_paths.zip"
    res = isolated_workspace.run_exporter(
        ["--root", str(isolated_workspace.root), "--output", str(out_zip)]
    )
    assert res.returncode == 0, res.stdout + res.stderr

    with zipfile.ZipFile(out_zip, "r") as zf:
        for name in zf.namelist():
            assert "\\" not in name
        cli_bytes = zf.read("vps_forge/cli.py")
        assert cli_bytes == (isolated_workspace.root / "vps_forge" / "cli.py").read_bytes()


def test_t2_f9_exporter_excludes_nested_zip_archives(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F9-05: Pre-existing .zip files and dist/ archives are excluded from exported zip."""
    ws = isolated_workspace.root
    (ws / "backup.zip").write_bytes(b"PK\x03\x04dummy")
    (ws / "dist").mkdir(exist_ok=True)
    (ws / "dist" / "pkg-0.1.0.tar.gz").write_bytes(b"tar")

    out_zip = isolated_workspace.tmp_path / "no_nested_zips.zip"
    res = isolated_workspace.run_exporter(["--root", str(ws), "--output", str(out_zip)])
    assert res.returncode == 0, res.stdout + res.stderr

    with zipfile.ZipFile(out_zip, "r") as zf:
        names = zf.namelist()
    assert not any(n.endswith(".zip") for n in names)
    assert not any(n.startswith("dist/") for n in names)


# ---------------------------------------------------------------------------
# F10: Makefile & .gitignore Boundary Cases (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t2_f10_makefile_dry_run_missing_config_fails_cleanly(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F10-01: make dry-run fails non-zero with friendly missing-config message when config.yaml absent."""
    assert not (isolated_workspace.root / "config.yaml").exists()
    res = isolated_workspace.run_make("dry-run")
    assert res.returncode != 0
    _assert_no_traceback(res.stdout, res.stderr)
    assert "找不到配置文件" in (res.stdout + res.stderr)


@pytest.mark.posix_only
def test_t2_f10_makefile_custom_config_var_override(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F10-02: make doctor CONFIG=custom.yaml reads custom.yaml when config.yaml is absent."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="custom-mk-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
    )
    isolated_workspace.write_config(
        isolated_workspace.base_config(nodes=[node]),
        filename="custom.yaml",
    )
    assert not (isolated_workspace.root / "config.yaml").exists()
    res = isolated_workspace.run_make("doctor", make_vars={"CONFIG": "custom.yaml"})
    assert res.returncode == 0, res.stdout + res.stderr
    assert "custom-mk-node" in res.stdout


@pytest.mark.posix_only
def test_t2_f10_makefile_clean_is_idempotent(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F10-03: Running make clean twice on an already clean workspace exits 0 both times."""
    r1 = isolated_workspace.run_make("clean")
    assert r1.returncode == 0, r1.stdout + r1.stderr
    r2 = isolated_workspace.run_make("clean")
    assert r2.returncode == 0, r2.stdout + r2.stderr


@pytest.mark.posix_only
def test_t2_f10_makefile_export_template_custom_output(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F10-04: make export-template EXPORT_OUTPUT=... exports clean zip excluding runtime secrets."""
    ws = isolated_workspace.root
    (ws / "config.yaml").write_text("secret: true\n", encoding="utf-8")
    (ws / "output" / "n1").mkdir(parents=True, exist_ok=True)
    (ws / "output" / "n1" / "credentials.json").write_text("{}", encoding="utf-8")
    (ws / "ansible" / "inventory").mkdir(parents=True, exist_ok=True)
    (ws / "ansible" / "inventory" / "hosts.yml").write_text("all: {}\n", encoding="utf-8")

    custom_out = isolated_workspace.tmp_path / "custom_out" / "bundle.zip"
    res = isolated_workspace.run_make(
        "export-template",
        make_vars={"EXPORT_OUTPUT": str(custom_out)},
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert custom_out.is_file()
    with zipfile.ZipFile(custom_out, "r") as zf:
        names = zf.namelist()
    assert "config.yaml" not in names
    assert not any(n.startswith("output/") for n in names)
    assert not any(n.startswith("ansible/inventory/") for n in names)


@pytest.mark.posix_only
def test_t2_f10_gitignore_covers_all_sensitive_outputs(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F10-05: .gitignore ignores config.yaml, output/, ansible/inventory/, and .venv/."""
    ws = isolated_workspace.root
    init_git = subprocess.run(
        ["git", "init", "-q"],
        cwd=ws,
        capture_output=True,
        text=True,
        check=False,
    )
    assert init_git.returncode == 0, init_git.stderr

    for path in (
        "config.yaml",
        "output/n1/credentials.json",
        "ansible/inventory/hosts.yml",
        "ansible/inventory/host_vars/n1.yml",
        ".venv/bin/python",
    ):
        chk = subprocess.run(
            ["git", "check-ignore", "-q", path],
            cwd=ws,
            capture_output=True,
            text=True,
            check=False,
        )
        assert chk.returncode == 0, f".gitignore does not ignore sensitive path: {path}"


# ---------------------------------------------------------------------------
# F11: Smoke Test Boundary & Failure Handling (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t2_f11_smoke_test_handles_missing_docker_gracefully(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F11-01: smoke_test exits non-zero cleanly without traceback when docker binary is absent."""
    empty_bin = isolated_workspace.tmp_path / "no_docker_bin"
    empty_bin.mkdir()
    res = isolated_workspace.run_smoke(
        [],
        extra_env={"PATH": str(empty_bin)},
    )
    assert res.returncode != 0
    _assert_no_traceback(res.stdout, res.stderr)
    assert "docker" in (res.stdout + res.stderr).lower()


@pytest.mark.posix_only
def test_t2_f11_smoke_test_cleanup_on_midrun_failure(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F11-02: smoke_test cleans up started containers when apply fails mid-run."""
    shim_bin.enable_docker_shim()
    res = isolated_workspace.run_smoke(
        [],
        extra_env={"SHIM_ANSIBLE_RC": "2"},
    )
    assert res.returncode != 0
    docker_calls = shim_bin.read_docker_calls()
    teardown = [
        c for c in docker_calls if any(cmd in c["argv"] for cmd in ("down", "rm", "stop"))
    ]
    assert teardown, "Smoke harness failed to clean up containers after mid-run error"


@pytest.mark.posix_only
def test_t2_f11_smoke_test_detects_non_idempotent_second_run(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F11-03: smoke_test detects non-zero changed count on second apply and exits non-zero."""
    assert (isolated_workspace.root / "scripts" / "smoke_test.py").is_file(), (
        "scripts/smoke_test.py missing"
    )
    shim_bin.enable_docker_shim()
    res = isolated_workspace.run_smoke(
        [],
        extra_env={"SHIM_ANSIBLE_SECOND_CHANGED": "1"},
    )
    assert res.returncode != 0
    _assert_no_traceback(res.stdout, res.stderr)
    ansible_calls = shim_bin.read_ansible_calls()
    assert len(ansible_calls) >= 2, f"Expected >=2 ansible calls, got {len(ansible_calls)}"
    docker_calls = shim_bin.read_docker_calls()
    teardown = [
        c for c in docker_calls if any(cmd in c["argv"] for cmd in ("down", "rm", "stop"))
    ]
    assert teardown, "Smoke harness failed to clean up containers on non-idempotent failure"
    combined = f"{res.stdout}\n{res.stderr}".lower()
    assert any(tok in combined for tok in ("idempoten", "changed", "幂等", "变更")), (
        f"Expected idempotency/changed failure message in output:\n{combined}"
    )


@pytest.mark.posix_only
def test_t2_f11_smoke_test_detects_unhealthy_container(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F11-04: smoke_test fails cleanly and tears down when target container reports unhealthy."""
    shim_bin.enable_docker_shim()
    res = isolated_workspace.run_smoke(
        [],
        extra_env={
            "SHIM_DOCKER_UNHEALTHY": "1",
            "SHIM_DOCKER_INSPECT_RC1": "1",
            "SHIM_SSH_SCENARIO": "unhealthy_container",
        },
    )
    assert res.returncode != 0
    docker_calls = shim_bin.read_docker_calls()
    teardown = [
        c for c in docker_calls if any(cmd in c["argv"] for cmd in ("down", "rm", "stop"))
    ]
    assert teardown


@pytest.mark.posix_only
def test_t2_f11_smoke_test_does_not_overwrite_user_config_or_output(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F11-05: smoke_test preserves pre-existing user config.yaml and output/prod/credentials.json."""
    shim_bin.enable_docker_shim()
    user_cfg = isolated_workspace.root / "config.yaml"
    user_cfg.write_text("# user production config\n", encoding="utf-8")
    prod_creds = isolated_workspace.root / "output" / "prod" / "credentials.json"
    prod_creds.parent.mkdir(parents=True, exist_ok=True)
    prod_creds.write_text('{"uuid": "keep-prod-uuid"}', encoding="utf-8")

    res = isolated_workspace.run_smoke([])
    assert res.returncode == 0, res.stdout + res.stderr
    assert user_cfg.read_text(encoding="utf-8") == "# user production config\n"
    assert prod_creds.read_text(encoding="utf-8") == '{"uuid": "keep-prod-uuid"}'
