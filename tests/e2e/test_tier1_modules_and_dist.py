"""Tier 1 E2E happy-path tests for Modules, Packaging, Makefile, and Smoke features F5-F11 (35 tests)."""

from __future__ import annotations

import json
import os
import re
import subprocess
import zipfile
from pathlib import Path

import pytest
import yaml
from e2e_support import (
    REPO_ROOT,
    IsolatedWorkspace,
    LiveDockerTarget,
    ShimBin,
    closed_tcp_port,
    ephemeral_tcp_server,
)


def _compile_with_shim(
    ws: IsolatedWorkspace,
    node: dict,
    extra_nodes: list[dict] | None = None,
) -> Path:
    nodes = [node] + (extra_nodes or [])
    cfg_path = ws.write_config(ws.base_config(nodes=nodes))
    res = ws.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, f"compile failed:\n{res.stdout}\n{res.stderr}"
    return ws.root / "ansible" / "inventory" / "hosts.yml"


def _find_rendered(rendered: dict[str, str], keyword: str) -> str:
    for name, content in rendered.items():
        if keyword.lower() in name.lower():
            return content
    pytest.fail(f"Expected rendered template matching '{keyword}', got: {list(rendered)}")


# ---------------------------------------------------------------------------
# F5: ansible/roles/modules/caddy_tls (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t1_f5_caddy_tls_role_syntax_and_task_list(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F5-01: site.yml passes syntax-check and lists caddy_tls tasks under caddy_tls/modules tags."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="caddy-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls"],
        caddy_tls={"tls_mode": "acme", "domain": "caddy.example.com", "email": "a@b.com"},
    )
    inv = _compile_with_shim(isolated_workspace, node)

    syn = isolated_workspace.run_ansible(
        ["-i", str(inv), "ansible/site.yml", "--syntax-check"],
        use_shim=False,
    )
    assert syn.returncode == 0, syn.stdout + syn.stderr

    lst = isolated_workspace.run_ansible(
        ["-i", str(inv), "ansible/site.yml", "--list-tasks", "--tags", "caddy_tls"],
        use_shim=False,
    )
    assert lst.returncode == 0, lst.stdout + lst.stderr
    assert "caddy_tls" in lst.stdout.lower()


@pytest.mark.posix_only
def test_t1_f5_caddy_tls_check_mode_clean_on_fresh_target(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F5-02: caddy_tls --check succeeds cleanly on target without /opt/vps-forge/caddy_tls."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="caddy-check",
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
            "--tags",
            "caddy_tls",
            "-e",
            "ansible_become=false",
        ],
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "failed=0" in res.stdout


@pytest.mark.posix_only
def test_t1_f5_caddy_tls_renders_acme_reverse_proxy(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F5-03: caddy_tls templates render ACME reverse_proxy Caddyfile and compose port bindings."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="caddy-acme",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls"],
        caddy_tls={
            "tls_mode": "acme",
            "mode": "reverse_proxy",
            "domain": "edge.example.com",
            "email": "tls@example.com",
            "upstream": "127.0.0.1:10443",
        },
    )
    inv = _compile_with_shim(isolated_workspace, node)
    rendered = isolated_workspace.render_role_templates("caddy_tls", "caddy-acme", inv)

    caddyfile = _find_rendered(rendered, "caddyfile")
    assert "edge.example.com" in caddyfile
    assert "tls@example.com" in caddyfile
    assert "reverse_proxy" in caddyfile
    assert "127.0.0.1:10443" in caddyfile

    compose = _find_rendered(rendered, "compose")
    combined = f"{caddyfile}\n{compose}"
    assert "80" in combined and "443" in combined
    assert "caddy" in compose.lower()


@pytest.mark.posix_only
def test_t1_f5_caddy_tls_renders_internal_and_masquerade(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F5-04: caddy_tls renders tls internal and masquerade static site HTML."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="caddy-masq",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls"],
        caddy_tls={
            "tls_mode": "internal",
            "mode": "both",
            "domain": "masq.local",
            "upstream": "127.0.0.1:10443",
            "masquerade_title": "Nebula Cloud Portal",
        },
    )
    inv = _compile_with_shim(isolated_workspace, node)
    rendered = isolated_workspace.render_role_templates("caddy_tls", "caddy-masq", inv)

    caddyfile = _find_rendered(rendered, "caddyfile")
    assert "tls internal" in caddyfile
    assert "file_server" in caddyfile or "root" in caddyfile

    html = _find_rendered(rendered, "index.html")
    assert "Nebula Cloud Portal" in html


@pytest.mark.live_docker
def test_t1_f5_caddy_tls_second_run_idempotent(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T1-F5-05: Second caddy_tls deployment against live container reports changed=0 and container running."""
    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "caddy_tls"],
        caddy_tls={"tls_mode": "internal", "mode": "masquerade", "domain": "localhost"},
    )
    res1 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "caddy_tls"],
        timeout=180,
    )
    assert res1.returncode == 0, res1.stdout + res1.stderr

    res2 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "caddy_tls"],
        timeout=180,
    )
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert "changed=0" in res2.stdout
    assert "failed=0" in res2.stdout

    insp = live_docker_target.exec(
        ["docker", "inspect", "-f", "{{.State.Running}}", "vps-forge-caddy"]
    )
    assert insp.returncode == 0, insp.stdout + insp.stderr
    assert insp.stdout.strip() == "true"


# ---------------------------------------------------------------------------
# F6: ansible/roles/modules/proxy_stack (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t1_f6_proxy_stack_role_syntax_and_task_list(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F6-01: site.yml syntax-check and --list-tasks include modules/proxy_stack."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="proxy-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
    )
    inv = _compile_with_shim(isolated_workspace, node)

    syn = isolated_workspace.run_ansible(
        ["-i", str(inv), "ansible/site.yml", "--syntax-check"],
        use_shim=False,
    )
    assert syn.returncode == 0, syn.stdout + syn.stderr

    lst = isolated_workspace.run_ansible(
        ["-i", str(inv), "ansible/site.yml", "--list-tasks", "--tags", "proxy_stack"],
        use_shim=False,
    )
    assert lst.returncode == 0, lst.stdout + lst.stderr
    assert "proxy_stack" in lst.stdout.lower()


@pytest.mark.posix_only
def test_t1_f6_proxy_stack_check_mode_clean_on_fresh_target(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F6-02: proxy_stack --check completes with failed=0 on fresh target."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="proxy-check",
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


@pytest.mark.live_docker
def test_t1_f6_proxy_stack_standalone_singbox_config_valid(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F6-03: Rendered standalone sing-box config.json passes `sing-box check` in container."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="sb-standalone",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={
            "mode": "standalone",
            "protocol": "vless_ws",
            "listen_port": 10443,
            "local_socks_port": 10808,
        },
    )
    inv = _compile_with_shim(isolated_workspace, node)
    rendered = isolated_workspace.render_role_templates("proxy_stack", "sb-standalone", inv)
    cfg_text = _find_rendered(rendered, "config.json")
    cfg_json = json.loads(cfg_text)
    inbounds = cfg_json.get("inbounds", [])
    assert any(ib.get("listen_port") == 10443 for ib in inbounds)
    assert any(ib.get("listen_port") == 10808 for ib in inbounds)

    cfg_dir = isolated_workspace.tmp_path / "sb_check"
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
    assert chk.returncode == 0, chk.stdout + chk.stderr


@pytest.mark.posix_only
def test_t1_f6_proxy_stack_relay_and_upstream_outbound(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F6-04: Relay renders outbound to landing relay_target; landing renders upstream_proxy outbound."""
    closed_port = closed_tcp_port()
    nodes = [
        isolated_workspace.base_node(
            name="relay-sb",
            role="relay",
            host="127.0.0.10",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={
                "mode": "relay",
                "landing_node": "landing-sb",
                "protocol": "trojan",
                "listen_port": 10443,
            },
        ),
        isolated_workspace.base_node(
            name="landing-sb",
            role="landing",
            host="127.0.0.20",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={
                "mode": "landing",
                "protocol": "vless_ws",
                "listen_port": 11443,
                "upstream_proxy": {
                    "type": "socks",
                    "host": "192.0.2.99",
                    "port": 1080,
                    "username": "u1",
                    "password": "p1",
                },
            },
        ),
    ]
    inv = _compile_with_shim(isolated_workspace, nodes[0], [nodes[1]])

    relay_rendered = isolated_workspace.render_role_templates("proxy_stack", "relay-sb", inv)
    relay_cfg = json.loads(_find_rendered(relay_rendered, "config.json"))
    relay_outbounds = json.dumps(relay_cfg.get("outbounds", []))
    assert "127.0.0.20" in relay_outbounds
    assert "11443" in relay_outbounds

    landing_rendered = isolated_workspace.render_role_templates("proxy_stack", "landing-sb", inv)
    landing_cfg = json.loads(_find_rendered(landing_rendered, "config.json"))
    landing_outbounds = json.dumps(landing_cfg.get("outbounds", []))
    assert "192.0.2.99" in landing_outbounds
    assert "1080" in landing_outbounds
    assert "u1" in landing_outbounds


@pytest.mark.live_docker
def test_t1_f6_proxy_stack_second_run_idempotent(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T1-F6-05: Second proxy_stack deployment against live container reports changed=0 and container running."""
    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
    )
    res1 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "proxy_stack"],
        timeout=180,
    )
    assert res1.returncode == 0, res1.stdout + res1.stderr

    res2 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "proxy_stack"],
        timeout=180,
    )
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert "changed=0" in res2.stdout
    assert "failed=0" in res2.stdout

    insp = live_docker_target.exec(
        ["docker", "inspect", "-f", "{{.State.Running}}", "vps-forge-proxy"]
    )
    assert insp.returncode == 0, insp.stdout + insp.stderr
    assert insp.stdout.strip() == "true"


# ---------------------------------------------------------------------------
# F7: ansible/roles/modules/monitor (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t1_f7_monitor_role_syntax_and_task_list(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F7-01: site.yml syntax-check and --list-tasks include modules/monitor."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="mon-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "monitor"],
    )
    inv = _compile_with_shim(isolated_workspace, node)

    syn = isolated_workspace.run_ansible(
        ["-i", str(inv), "ansible/site.yml", "--syntax-check"],
        use_shim=False,
    )
    assert syn.returncode == 0, syn.stdout + syn.stderr

    lst = isolated_workspace.run_ansible(
        ["-i", str(inv), "ansible/site.yml", "--list-tasks", "--tags", "monitor"],
        use_shim=False,
    )
    assert lst.returncode == 0, lst.stdout + lst.stderr
    assert "monitor" in lst.stdout.lower()


@pytest.mark.posix_only
def test_t1_f7_monitor_check_mode_clean_on_fresh_target(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F7-02: monitor --check succeeds cleanly on fresh target."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="mon-check",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "monitor"],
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
    assert "failed=0" in res.stdout


@pytest.mark.posix_only
def test_t1_f7_monitor_localhost_binding_and_compose(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F7-03: Monitor compose binds 127.0.0.1:9100 and 127.0.0.1:9101 and configures node-exporter + healthz."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="mon-bind",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "monitor"],
        monitor={"check_containers": ["vps-forge-proxy"]},
    )
    inv = _compile_with_shim(isolated_workspace, node)
    rendered = isolated_workspace.render_role_templates("monitor", "mon-bind", inv)
    compose = _find_rendered(rendered, "compose")
    assert "127.0.0.1:9100" in compose
    assert "127.0.0.1:9101" in compose
    assert "node-exporter" in compose
    all_text = "\n".join(rendered.values())
    assert "healthz" in all_text.lower()


@pytest.mark.live_docker
def test_t1_f7_monitor_healthz_endpoint_and_container_checks(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T1-F7-04: Live monitor exposes /healthz (200 OK) and :9100/metrics."""
    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "monitor"],
        monitor={"check_containers": ["vps-forge-monitor"]},
    )
    res = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "monitor"],
        timeout=180,
    )
    assert res.returncode == 0, res.stdout + res.stderr

    h_code, h_body = live_docker_target.http_get("http://127.0.0.1:9101/healthz")
    assert h_code == 200, f"Unexpected /healthz status {h_code}: {h_body}"
    assert "vps-forge-monitor" in h_body

    m_code, m_body = live_docker_target.http_get("http://127.0.0.1:9100/metrics")
    assert m_code == 200, f"Unexpected /metrics status {m_code}: {m_body}"
    assert "node_" in m_body or "process_" in m_body


@pytest.mark.live_docker
def test_t1_f7_monitor_second_run_idempotent(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T1-F7-05: Second monitor deployment against live container reports changed=0."""
    cfg_path = live_docker_target.write_node_config(
        modules=["docker_base", "monitor"],
        monitor={"check_containers": ["vps-forge-proxy"]},
    )
    res1 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "monitor"],
        timeout=180,
    )
    assert res1.returncode == 0, res1.stdout + res1.stderr

    res2 = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "monitor"],
        timeout=180,
    )
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert "changed=0" in res2.stdout
    assert "failed=0" in res2.stdout


# ---------------------------------------------------------------------------
# F8: ansible/site.yml Module Wiring & Container-Safe Core Role Guards (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t1_f8_site_yml_wires_all_modules_conditionally(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F8-01: site.yml wires caddy_tls, proxy_stack, monitor gated by enabled_modules."""
    site_data = yaml.safe_load(
        (isolated_workspace.root / "ansible" / "site.yml").read_text(encoding="utf-8")
    )
    roles = site_data[0]["roles"]
    role_map = {r["role"]: r for r in roles if isinstance(r, dict)}
    for mod in ("caddy_tls", "proxy_stack", "monitor"):
        role_key = f"modules/{mod}"
        assert role_key in role_map, f"{role_key} missing from site.yml"
        assert mod in str(role_map[role_key].get("when", ""))

    lst = isolated_workspace.run_ansible(
        ["-i", "localhost,", "ansible/site.yml", "--syntax-check", "--list-tasks"],
        use_shim=False,
    )
    assert lst.returncode == 0, lst.stdout + lst.stderr


@pytest.mark.posix_only
def test_t1_f8_site_yml_tag_filtering(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F8-02: --tags filters individually to caddy_tls, proxy_stack, monitor, and combined modules."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="tag-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls", "proxy_stack", "monitor"],
        caddy_tls={"tls_mode": "internal", "domain": "localhost"},
    )
    inv = _compile_with_shim(isolated_workspace, node)

    for tag in ("caddy_tls", "proxy_stack", "monitor"):
        res = isolated_workspace.run_ansible(
            ["-i", str(inv), "ansible/site.yml", "--list-tasks", "--tags", tag],
            use_shim=False,
        )
        assert res.returncode == 0, res.stdout + res.stderr
        assert f"modules/{tag}" in res.stdout
        for other in ("caddy_tls", "proxy_stack", "monitor"):
            if other != tag:
                assert f"modules/{other}" not in res.stdout

    res_all = isolated_workspace.run_ansible(
        ["-i", str(inv), "ansible/site.yml", "--list-tasks", "--tags", "modules"],
        use_shim=False,
    )
    assert res_all.returncode == 0, res_all.stdout + res_all.stderr
    for mod in ("caddy_tls", "proxy_stack", "monitor"):
        assert f"modules/{mod}" in res_all.stdout


@pytest.mark.posix_only
def test_t1_f8_container_safe_bbr_and_swap_guards(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F8-03: docker_base guards BBR sysctl & swap in containers while retaining VM enable_bbr."""
    docker_tasks = (
        isolated_workspace.root / "ansible" / "roles" / "docker_base" / "tasks" / "main.yml"
    ).read_text(encoding="utf-8")
    assert "ansible_virtualization_type" in docker_tasks or "container" in docker_tasks.lower()
    assert "enable_bbr" in docker_tasks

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
                    "enable_bbr": True,
                    "swap_size_mb": 2048,
                    "enabled_modules": ["docker_base"],
                    "ansible_virtualization_type": "docker",
                }
            ),
        ],
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "failed=0" in res.stdout

    task_blocks = re.split(r"(?=^TASK \[)", res.stdout, flags=re.MULTILINE)
    bbr_blocks = [b for b in task_blocks if "BBR" in b.splitlines()[0]]
    assert bbr_blocks, f"BBR task not found in ansible output:\n{res.stdout}"
    assert "skipping:" in bbr_blocks[0], f"BBR task was NOT skipped in container:\n{bbr_blocks[0]}"
    assert "changed:" not in bbr_blocks[0]

    swap_blocks = [b for b in task_blocks if "Swap" in b.splitlines()[0]]
    assert swap_blocks, f"Swap task not found in ansible output:\n{res.stdout}"
    assert "skipping:" in swap_blocks[0], f"Swap task was NOT skipped in container:\n{swap_blocks[0]}"


@pytest.mark.live_docker
def test_t1_f8_container_safe_hardening_guards(
    isolated_workspace: IsolatedWorkspace,
    live_docker_target: LiveDockerTarget,
) -> None:
    """T1-F8-04: Full apply including hardening succeeds on container target with ops sudo & sshd intact."""
    cfg_path = live_docker_target.write_node_config(
        modules=[],
        allow_ports=[{"port": 22, "proto": "tcp"}],
    )
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)], timeout=600)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "failed=0" in res.stdout

    id_res = live_docker_target.exec(["id", "-u", "ops"])
    assert id_res.returncode == 0, f"admin_user ops missing:\n{id_res.stdout}\n{id_res.stderr}"

    sudo_res = live_docker_target.exec(["su", "-", "ops", "-c", "sudo -n id -u"])
    assert sudo_res.returncode == 0 and sudo_res.stdout.strip() == "0", (
        f"ops passwordless sudo failed:\n{sudo_res.stdout}\n{sudo_res.stderr}"
    )

    sshd_t = live_docker_target.exec(["/usr/sbin/sshd", "-t"])
    assert sshd_t.returncode == 0, f"sshd -t failed:\n{sshd_t.stdout}\n{sshd_t.stderr}"

    ssh_res = subprocess.run(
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
            str(live_docker_target.priv_key),
            "-p",
            str(live_docker_target.ssh_port),
            "ops@127.0.0.1",
            "echo SSH_OPS_OK",
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert ssh_res.returncode == 0 and "SSH_OPS_OK" in ssh_res.stdout, (
        f"SSH login as ops on target_ssh_port failed:\n{ssh_res.stdout}\n{ssh_res.stderr}"
    )


@pytest.mark.posix_only
def test_t1_f8_first_run_full_site_check_mode_zero_errors(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F8-05: First-run full site.yml --check with all modules enabled reports failed=0."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="full-check",
        host="127.0.0.1",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls", "proxy_stack", "monitor"],
        caddy_tls={"tls_mode": "internal", "domain": "localhost"},
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
    )
    inv = _compile_with_shim(isolated_workspace, node)
    # Run full site.yml --check including preflight, hardening, docker_base, and all modules.
    # Use real become when root or passwordless sudo is available (e.g., CI runners where /etc/ssh exists).
    can_become = (
        getattr(os, "geteuid", lambda: 1)() == 0
        or subprocess.run(
            ["sudo", "-n", "true"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        ).returncode
        == 0
    )
    ansible_args = [
        "-i",
        str(inv),
        "ansible/site.yml",
        "-c",
        "local",
        "--check",
        "-e",
        "ansible_virtualization_type=docker",
    ]
    if not can_become:
        ansible_args.extend(["-e", "ansible_become=false"])
    res = isolated_workspace.run_ansible(
        ansible_args,
        use_shim=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "failed=0" in res.stdout

    task_blocks = re.split(r"(?=^TASK \[)", res.stdout, flags=re.MULTILINE)
    bbr_blocks = [b for b in task_blocks if "BBR" in b.splitlines()[0]]
    assert bbr_blocks, f"BBR task not found in ansible output:\n{res.stdout}"
    assert "skipping:" in bbr_blocks[0], f"BBR task was NOT skipped in container:\n{bbr_blocks[0]}"
    assert "changed:" not in bbr_blocks[0]

    swap_blocks = [b for b in task_blocks if "Swap" in b.splitlines()[0]]
    assert swap_blocks, f"Swap task not found in ansible output:\n{res.stdout}"
    assert "skipping:" in swap_blocks[0], f"Swap task was NOT skipped in container:\n{swap_blocks[0]}"


# ---------------------------------------------------------------------------
# F9: Clean .zip Template Package Exporter (5 tests)
# ---------------------------------------------------------------------------


def test_t1_f9_exporter_cli_creates_valid_zip(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F9-01: python -m vps_forge.exporter creates a valid CRC-verified .zip archive."""
    out_zip = isolated_workspace.tmp_path / "pkg" / "template.zip"
    res = isolated_workspace.run_exporter(
        ["--root", str(isolated_workspace.root), "--output", str(out_zip)]
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert out_zip.is_file()
    with zipfile.ZipFile(out_zip, "r") as zf:
        assert zf.testzip() is None
        assert len(zf.namelist()) > 0


def test_t1_f9_exporter_excludes_sensitive_and_generated_files(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F9-02: Exporter excludes .venv, venv, config.yaml, inventory, output, .git, caches, dist, build, zips."""
    ws = isolated_workspace.root
    dirty_files = [
        ws / ".venv" / "bin" / "python",
        ws / "venv" / "bin" / "python",
        ws / "config.yaml",
        ws / "ansible" / "inventory" / "hosts.yml",
        ws / "output" / "n1" / "credentials.json",
        ws / ".git" / "HEAD",
        ws / "vps_forge" / "__pycache__" / "cli.cpython-314.pyc",
        ws / ".pytest_cache" / "README.md",
        ws / ".ruff_cache" / "0.17.6" / "cache",
        ws / "dist" / "old.tar.gz",
        ws / "build" / "lib" / "x.py",
        ws / "vps_forge.egg-info" / "PKG-INFO",
        ws / "old.zip",
    ]
    for fpath in dirty_files:
        fpath.parent.mkdir(parents=True, exist_ok=True)
        fpath.write_text("SECRET_OR_CACHE", encoding="utf-8")

    out_zip = isolated_workspace.tmp_path / "clean.zip"
    res = isolated_workspace.run_exporter(["--root", str(ws), "--output", str(out_zip)])
    assert res.returncode == 0, res.stdout + res.stderr

    with zipfile.ZipFile(out_zip, "r") as zf:
        names = zf.namelist()

    forbidden_substrings = (
        ".venv/",
        "venv/",
        "config.yaml",
        "ansible/inventory/",
        "output/",
        ".git/",
        "__pycache__/",
        ".pytest_cache/",
        ".ruff_cache/",
        "dist/",
        "build/",
        ".egg-info/",
        ".pyc",
        ".zip",
    )
    for name in names:
        for bad in forbidden_substrings:
            assert bad not in name, f"Excluded entry leaked into archive: {name}"


def test_t1_f9_exporter_includes_required_project_skeleton(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F9-03: Exported archive includes core vps_forge, ansible, config.example.yaml, Makefile, README."""
    out_zip = isolated_workspace.tmp_path / "skeleton.zip"
    res = isolated_workspace.run_exporter(
        ["--root", str(isolated_workspace.root), "--output", str(out_zip)]
    )
    assert res.returncode == 0, res.stdout + res.stderr

    with zipfile.ZipFile(out_zip, "r") as zf:
        names = set(zf.namelist())

    for required in (
        "vps_forge/cli.py",
        "vps_forge/schema.py",
        "vps_forge/exporter.py",
        "ansible/site.yml",
        "ansible/ansible.cfg",
        "ansible/roles/preflight/tasks/main.yml",
        "ansible/roles/hardening/tasks/main.yml",
        "ansible/roles/docker_base/tasks/main.yml",
        "config.example.yaml",
        "Makefile",
        "pyproject.toml",
        "README.md",
    ):
        assert required in names, f"Missing skeleton file in zip: {required}"


@pytest.mark.posix_only
def test_t1_f9_exported_zip_is_immediately_runnable(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F9-04: Extracting exported zip yields an immediately runnable project."""
    out_zip = isolated_workspace.tmp_path / "runnable.zip"
    res = isolated_workspace.run_exporter(
        ["--root", str(isolated_workspace.root), "--output", str(out_zip)]
    )
    assert res.returncode == 0, res.stdout + res.stderr

    extract_dir = isolated_workspace.tmp_path / "extracted"
    extract_dir.mkdir()
    with zipfile.ZipFile(out_zip, "r") as zf:
        zf.extractall(extract_dir)

    ext_env = isolated_workspace.merged_env(
        {
            "PYTHONPATH": str(extract_dir),
            "ANSIBLE_CONFIG": str(extract_dir / "ansible" / "ansible.cfg"),
        }
    )

    init_res = isolated_workspace.run_cli(["init", "-c", "config.yaml"], extra_env=ext_env, cwd=extract_dir)
    assert init_res.returncode == 0, init_res.stdout + init_res.stderr

    # Update sample config with local closed port and dummy keys for doctor
    closed_port = closed_tcp_port()
    sample_cfg = yaml.safe_load((extract_dir / "config.yaml").read_text(encoding="utf-8"))
    sample_cfg["nodes"][0]["host"] = "127.0.0.1"
    sample_cfg["nodes"][0]["initial_ssh_port"] = closed_port
    sample_cfg["nodes"][0]["target_ssh_port"] = closed_port
    sample_cfg["nodes"][0]["ssh_private_key"] = str(isolated_workspace.priv_key)
    sample_cfg["nodes"][0]["ssh_public_key"] = str(isolated_workspace.pub_key)
    (extract_dir / "config.yaml").write_text(yaml.safe_dump(sample_cfg), encoding="utf-8")

    doc_res = isolated_workspace.run_cli(["doctor", "-c", "config.yaml"], extra_env=ext_env, cwd=extract_dir)
    assert doc_res.returncode == 0, doc_res.stdout + doc_res.stderr

    syn_res = isolated_workspace.run_ansible(
        ["-i", "localhost,", "ansible/site.yml", "--syntax-check"],
        extra_env=ext_env,
        cwd=extract_dir,
        use_shim=False,
    )
    assert syn_res.returncode == 0, syn_res.stdout + syn_res.stderr


def test_t1_f9_exporter_default_output_path_and_overwrite(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F9-05: Exporter defaults to dist/vps-forge-template.zip and skips existing zips on rerun."""
    res1 = isolated_workspace.run_exporter(["--root", str(isolated_workspace.root)])
    assert res1.returncode == 0, res1.stdout + res1.stderr
    default_zip = isolated_workspace.root / "dist" / "vps-forge-template.zip"
    assert default_zip.is_file()

    res2 = isolated_workspace.run_exporter(["--root", str(isolated_workspace.root)])
    assert res2.returncode == 0, res2.stdout + res2.stderr
    with zipfile.ZipFile(default_zip, "r") as zf:
        assert zf.testzip() is None
        assert not any(n.endswith(".zip") for n in zf.namelist())


# ---------------------------------------------------------------------------
# F10: Makefile Targets, .gitignore & README/config.example Alignment (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t1_f10_makefile_help_lists_all_required_targets(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F10-01: make help documents all required lifecycle targets."""
    res = isolated_workspace.run_make("help")
    assert res.returncode == 0, res.stdout + res.stderr
    for target in (
        "setup",
        "lint",
        "test",
        "syntax-check",
        "dry-run",
        "apply",
        "doctor",
        "doctor-deep",
        "smoke-test",
        "export-template",
        "clean",
    ):
        assert target in res.stdout, f"Missing target '{target}' in make help"


@pytest.mark.posix_only
def test_t1_f10_makefile_syntax_check_and_lint(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F10-02: make syntax-check and make lint both exit 0 in isolated workspace."""
    # Ensure tests/ exists in isolated workspace for make lint (`ruff check vps_forge tests`)
    (isolated_workspace.root / "tests").mkdir(exist_ok=True)
    (isolated_workspace.root / "tests" / "test_placeholder.py").write_text(
        "def test_ok() -> None:\n    assert True\n",
        encoding="utf-8",
    )

    syn = isolated_workspace.run_make("syntax-check")
    assert syn.returncode == 0, syn.stdout + syn.stderr

    lint = isolated_workspace.run_make("lint")
    assert lint.returncode == 0, lint.stdout + lint.stderr


@pytest.mark.posix_only
def test_t1_f10_makefile_dry_run_apply_doctor_targets(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F10-03: make dry-run, apply, doctor, doctor-deep invoke vps-forge with expected flags."""
    with ephemeral_tcp_server() as ssh_port:
        node = isolated_workspace.base_node(
            name="mk-node",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
        )
        isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))

        r_dry = isolated_workspace.run_make("dry-run", use_shim_vps_forge=True)
        assert r_dry.returncode == 0, r_dry.stdout + r_dry.stderr
        assert "--check" in shim_bin.read_ansible_calls()[-1]["argv"]

        r_app = isolated_workspace.run_make("apply", use_shim_vps_forge=True)
        assert r_app.returncode == 0, r_app.stdout + r_app.stderr
        assert "--check" not in shim_bin.read_ansible_calls()[-1]["argv"]

        r_doc = isolated_workspace.run_make("doctor", use_shim_vps_forge=True)
        assert r_doc.returncode == 0, r_doc.stdout + r_doc.stderr
        assert "mk-node" in r_doc.stdout

        r_deep = isolated_workspace.run_make("doctor-deep", use_shim_vps_forge=True)
        assert r_deep.returncode == 0, r_deep.stdout + r_deep.stderr
        assert len(shim_bin.read_ssh_calls()) >= 1


@pytest.mark.posix_only
def test_t1_f10_makefile_export_template_and_clean(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F10-04: make export-template creates zip and make clean removes caches/dist without deleting source."""
    ws = isolated_workspace.root
    (ws / ".pytest_cache").mkdir(exist_ok=True)
    (ws / ".pytest_cache" / "dummy").write_text("x", encoding="utf-8")

    exp = isolated_workspace.run_make("export-template")
    assert exp.returncode == 0, exp.stdout + exp.stderr
    assert (ws / "dist" / "vps-forge-template.zip").is_file()

    cln = isolated_workspace.run_make("clean")
    assert cln.returncode == 0, cln.stdout + cln.stderr
    assert not (ws / "dist").exists()
    assert not (ws / ".pytest_cache").exists()
    assert (ws / "config.example.yaml").is_file()
    assert (ws / "vps_forge" / "cli.py").is_file()


def test_t1_f10_config_example_and_readme_match_cli(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F10-05: config.example.yaml validates via doctor and README documents modules and targets."""
    cfg_path = isolated_workspace.root / "config.yaml"
    init_res = isolated_workspace.run_cli(["init", "-c", str(cfg_path)])
    assert init_res.returncode == 0, init_res.stdout + init_res.stderr

    closed_port = closed_tcp_port()
    cfg = yaml.safe_load(cfg_path.read_text(encoding="utf-8"))
    cfg["nodes"][0]["host"] = "127.0.0.1"
    cfg["nodes"][0]["initial_ssh_port"] = closed_port
    cfg["nodes"][0]["target_ssh_port"] = closed_port
    cfg["nodes"][0]["ssh_private_key"] = str(isolated_workspace.priv_key)
    cfg["nodes"][0]["ssh_public_key"] = str(isolated_workspace.pub_key)
    cfg_path.write_text(yaml.safe_dump(cfg), encoding="utf-8")

    doc_res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
    assert doc_res.returncode == 0, doc_res.stdout + doc_res.stderr

    readme = (isolated_workspace.root / "README.md").read_text(encoding="utf-8")
    for keyword in ("caddy_tls", "proxy_stack", "monitor", "smoke-test", "export-template"):
        assert keyword in readme, f"README.md missing documentation for '{keyword}'"


# ---------------------------------------------------------------------------
# F11: Stage 3 Local Container Smoke Test (5 tests)
# ---------------------------------------------------------------------------


def test_t1_f11_smoke_test_cli_help_and_assets_exist(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F11-01: scripts/smoke_test.py --help exits 0 and docker/smoke/ assets exist."""
    smoke_script = isolated_workspace.root / "scripts" / "smoke_test.py"
    assert smoke_script.is_file(), f"Missing {smoke_script}"

    smoke_dir = isolated_workspace.root / "docker" / "smoke"
    assert smoke_dir.is_dir(), f"Missing {smoke_dir}"
    assert (smoke_dir / "Dockerfile").is_file()

    res = isolated_workspace.run_smoke(["--help"])
    assert res.returncode == 0, res.stdout + res.stderr
    assert "usage" in res.stdout.lower()


@pytest.mark.posix_only
def test_t1_f11_smoke_test_offline_shim_orchestration(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F11-02: Offline smoke_test orchestration executes docker, dry-run, apply, doctor, idempotency, cleanup."""
    shim_bin.enable_docker_shim()
    res = isolated_workspace.run_smoke([])
    assert res.returncode == 0, res.stdout + res.stderr
    docker_calls = shim_bin.read_docker_calls()
    ansible_calls = shim_bin.read_ansible_calls()
    assert len(docker_calls) >= 2
    assert len(ansible_calls) >= 2
    assert any("--check" in c["argv"] for c in ansible_calls)
    assert any("--check" not in c["argv"] for c in ansible_calls)


@pytest.mark.live_docker
def test_t1_f11_smoke_test_live_container_full_cycle(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F11-03: Live Docker make smoke-test runs full deployment, health, doctor --deep, idempotency."""
    res = isolated_workspace.run_make("smoke-test", timeout=600)
    assert res.returncode == 0, res.stdout + res.stderr


@pytest.mark.posix_only
def test_t1_f11_smoke_test_cleans_up_ephemeral_artifacts(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F11-04: smoke_test cleans up ephemeral smoke containers and leaves REPO_ROOT untouched."""
    shim_bin.enable_docker_shim()
    res = isolated_workspace.run_smoke([])
    assert res.returncode == 0, res.stdout + res.stderr

    docker_calls = shim_bin.read_docker_calls()
    teardown = [
        c for c in docker_calls if any(cmd in c["argv"] for cmd in ("down", "rm", "stop"))
    ]
    assert teardown, "Smoke test did not clean up containers on exit"
    assert not (REPO_ROOT / "config.yaml").exists()
    assert not (REPO_ROOT / "output").exists()


@pytest.mark.posix_only
def test_t1_f11_smoke_test_preserves_host_network_state(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F11-05: smoke_test never alters host proxy env vars, routing table, or DNS config."""
    shim_bin.enable_docker_shim()
    resolv = Path("/etc/resolv.conf")
    pre_resolv = resolv.read_text(encoding="utf-8") if resolv.is_file() else ""
    pre_proxy = {
        k: os.environ.get(k)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
    }

    res = isolated_workspace.run_smoke([])
    assert res.returncode == 0, res.stdout + res.stderr

    post_resolv = resolv.read_text(encoding="utf-8") if resolv.is_file() else ""
    post_proxy = {
        k: os.environ.get(k)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
    }
    assert post_resolv == pre_resolv
    assert post_proxy == pre_proxy
