"""Tier 3 E2E cross-feature pairwise combination tests (14 tests: T3-01..T3-14)."""

from __future__ import annotations

import json
import os
import zipfile

import pytest
import yaml
from e2e_support import (
    IsolatedWorkspace,
    ShimBin,
    closed_tcp_port,
    ephemeral_tcp_server,
)


def _find_rendered(rendered: dict[str, str], keyword: str) -> str:
    for name, content in rendered.items():
        if keyword.lower() in name.lower():
            return content
    pytest.fail(f"Expected rendered template matching '{keyword}', got: {list(rendered)}")


@pytest.mark.posix_only
def test_t3_01_caddy_tls_dry_run_compile_and_ansible_check(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-01 (F1+F2+F5): caddy_tls --dry-run compiles host_vars, passes --check/--diff and syntax-check."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="t3-caddy",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls"],
        caddy_tls={
            "tls_mode": "acme",
            "mode": "both",
            "domain": "t3.example.com",
            "email": "ops@t3.example.com",
            "upstream": "127.0.0.1:10443",
        },
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path), "--dry-run"])
    assert res.returncode == 0, res.stdout + res.stderr

    calls = shim_bin.read_ansible_calls()
    assert "--check" in calls[-1]["argv"] and "--diff" in calls[-1]["argv"]
    assert not (isolated_workspace.root / "output").exists()

    hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "t3-caddy.yml"
        ).read_text(encoding="utf-8")
    )
    assert hv["caddy_tls"]["domain"] == "t3.example.com"

    inv = isolated_workspace.root / "ansible" / "inventory" / "hosts.yml"
    chk = isolated_workspace.run_ansible(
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
    assert chk.returncode == 0, chk.stdout + chk.stderr


@pytest.mark.posix_only
def test_t3_02_proxy_stack_standalone_dry_run_no_output_write(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-02 (F1+F2+F3+F6): Standalone proxy_stack --dry-run populates host_vars without writing output/."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="t3-proxy-dry",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path), "--dry-run"])
    assert res.returncode == 0, res.stdout + res.stderr
    assert not (isolated_workspace.root / "output").exists()

    hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "t3-proxy-dry.yml"
        ).read_text(encoding="utf-8")
    )
    assert hv["proxy_stack"]["uuid"]
    assert hv["proxy_stack"]["password"]

    inv = isolated_workspace.root / "ansible" / "inventory" / "hosts.yml"
    chk = isolated_workspace.run_ansible(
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
    assert chk.returncode == 0, chk.stdout + chk.stderr


@pytest.mark.posix_only
def test_t3_03_relay_landing_compile_and_artifacts_consistency(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-03 (F2+F3+F6): relay (trojan) -> landing (vless_ws) keeps relay_target, credentials, summary consistent."""
    closed_port = closed_tcp_port()
    nodes = [
        isolated_workspace.base_node(
            name="r-node",
            role="relay",
            host="127.0.0.10",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={
                "mode": "relay",
                "landing_node": "l-node",
                "protocol": "trojan",
                "listen_port": 10443,
            },
        ),
        isolated_workspace.base_node(
            name="l-node",
            role="landing",
            host="127.0.0.20",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={
                "mode": "landing",
                "protocol": "vless_ws",
                "listen_port": 12443,
                "ws_path": "/hop",
            },
        ),
    ]
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    r_hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "r-node.yml"
        ).read_text(encoding="utf-8")
    )
    l_hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "l-node.yml"
        ).read_text(encoding="utf-8")
    )
    l_creds = json.loads(
        (isolated_workspace.root / "output" / "l-node" / "credentials.json").read_text(
            encoding="utf-8"
        )
    )
    assert r_hv["proxy_stack"]["relay_target"]["uuid"] == l_creds["uuid"]
    assert r_hv["proxy_stack"]["relay_target"]["uuid"] == l_hv["proxy_stack"]["uuid"]
    assert r_hv["proxy_stack"]["relay_target"]["port"] == 12443
    assert r_hv["proxy_stack"]["relay_target"]["ws_path"] == "/hop"

    rendered_relay = isolated_workspace.render_role_templates("proxy_stack", "r-node")
    sb_relay = _find_rendered(rendered_relay, "config.json")
    assert l_creds["uuid"] in sb_relay
    assert "127.0.0.20" in sb_relay


@pytest.mark.posix_only
def test_t3_04_upstream_residential_proxy_e2e_config_chain(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-04 (F3+F6): landing + HTTP upstream_proxy routes sing-box outbound to upstream while client targets VPS."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="up-land",
        host="127.0.0.77",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={
            "mode": "landing",
            "protocol": "vless_ws",
            "listen_port": 10443,
            "upstream_proxy": {
                "type": "http",
                "host": "192.0.2.222",
                "port": 3128,
                "username": "res_user",
                "password": "res_password",
            },
        },
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    client_text = (
        isolated_workspace.root / "output" / "up-land" / "client.json"
    ).read_text(encoding="utf-8")
    assert "127.0.0.77" in client_text
    assert "192.0.2.222" not in client_text

    rendered = isolated_workspace.render_role_templates("proxy_stack", "up-land")
    sb_text = _find_rendered(rendered, "config.json")
    assert "192.0.2.222" in sb_text
    assert "3128" in sb_text


@pytest.mark.posix_only
def test_t3_05_caddy_tls_reverse_proxy_to_proxy_stack_ws(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-05 (F5+F6): caddy_tls reverse_proxy upstream matches proxy_stack 127.0.0.1:10443 WS inbound."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="tls-ws",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls", "proxy_stack"],
        caddy_tls={
            "tls_mode": "acme",
            "mode": "both",
            "domain": "ws.example.com",
            "email": "ops@ws.example.com",
            "upstream": "127.0.0.1:10443",
        },
        proxy_stack={
            "mode": "standalone",
            "protocol": "vless_ws",
            "listen_host": "127.0.0.1",
            "listen_port": 10443,
            "ws_path": "/ws",
            "public_host": "ws.example.com",
            "public_port": 443,
        },
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    caddy_rendered = isolated_workspace.render_role_templates("caddy_tls", "tls-ws")
    caddyfile = _find_rendered(caddy_rendered, "caddyfile")
    assert "127.0.0.1:10443" in caddyfile
    assert "ws.example.com" in caddyfile

    proxy_rendered = isolated_workspace.render_role_templates("proxy_stack", "tls-ws")
    sb_cfg = _find_rendered(proxy_rendered, "config.json")
    assert "127.0.0.1" in sb_cfg
    assert "10443" in sb_cfg


@pytest.mark.posix_only
def test_t3_06_caddy_tls_plus_monitor_container_watching(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-06 (F5+F7): caddy_tls + monitor watches vps-forge-caddy while binding monitor to 127.0.0.1."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="caddy-mon",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls", "monitor"],
        caddy_tls={"tls_mode": "internal", "domain": "localhost"},
        monitor={"check_containers": ["vps-forge-caddy"]},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    mon_rendered = isolated_workspace.render_role_templates("monitor", "caddy-mon")
    mon_text = "\n".join(mon_rendered.values())
    assert "vps-forge-caddy" in mon_text
    assert "127.0.0.1:9100" in mon_text
    assert "127.0.0.1:9101" in mon_text


@pytest.mark.posix_only
def test_t3_07_proxy_stack_plus_monitor_health_sidecar(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-07 (F6+F7): proxy_stack + monitor watches vps-forge-proxy without exposing 9100/9101 in UFW."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="proxy-mon",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        allow_ports=[{"port": 443, "proto": "tcp"}],
        modules=["docker_base", "proxy_stack", "monitor"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
        monitor={"check_containers": ["vps-forge-proxy"]},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    hosts = yaml.safe_load(
        (isolated_workspace.root / "ansible" / "inventory" / "hosts.yml").read_text(
            encoding="utf-8"
        )
    )
    allow_ports = hosts["all"]["hosts"]["proxy-mon"]["allow_ports"]
    assert all(p["port"] not in (9100, 9101) for p in allow_ports)

    mon_rendered = isolated_workspace.render_role_templates("monitor", "proxy-mon")
    assert "vps-forge-proxy" in "\n".join(mon_rendered.values())


@pytest.mark.posix_only
def test_t3_08_doctor_deep_probes_proxy_stack_local_socks(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-08 (F4+F6): doctor --deep probes custom local_socks_port on proxy node and outputs NA on non-proxy."""
    with ephemeral_tcp_server() as ssh_port:
        nodes = [
            isolated_workspace.base_node(
                name="has-proxy",
                host="127.0.0.1",
                initial_ssh_port=ssh_port,
                target_ssh_port=ssh_port,
                modules=["docker_base", "proxy_stack"],
                proxy_stack={"mode": "standalone", "local_socks_port": 10809},
            ),
            isolated_workspace.base_node(
                name="no-proxy",
                host="127.0.0.2",
                initial_ssh_port=ssh_port,
                target_ssh_port=ssh_port,
                modules=["docker_base"],
            ),
        ]
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
        scenarios = json.dumps({"1": "healthy", "2": "non_proxy"})
        res = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIOS_JSON": scenarios},
        )

    assert res.returncode == 0, res.stdout + res.stderr
    calls = shim_bin.read_ssh_calls()
    assert len(calls) == 2
    assert "10809" in calls[0]["remote_script"]
    assert "NA" in res.stdout
    assert "OK" in res.stdout


@pytest.mark.posix_only
def test_t3_09_doctor_deep_reports_all_three_module_containers(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-09 (F4+F5+F6+F7): doctor --deep displays container health for all 3 module containers."""
    with ephemeral_tcp_server() as ssh_port:
        node = isolated_workspace.base_node(
            name="full-node",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            modules=["docker_base", "caddy_tls", "proxy_stack", "monitor"],
            caddy_tls={"tls_mode": "internal", "domain": "localhost"},
            proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
        )
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
        res = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIO": "healthy"},
        )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "3/3" in res.stdout
    assert "full-node" in res.stdout
    for cname in ("vps-forge-caddy", "vps-forge-proxy", "vps-forge-monitor"):
        assert cname in res.stdout, f"Missing container detail {cname} in stdout:\n{res.stdout}"
    assert len(shim_bin.read_ssh_calls()) == 1


@pytest.mark.posix_only
def test_t3_10_cli_apply_tags_and_limit_gate_site_yml(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-10 (F2+F8): apply --tags monitor --limit node2 forwards flags and site.yml gates modules/monitor."""
    closed_port = closed_tcp_port()
    nodes = [
        isolated_workspace.base_node(
            name="node1",
            host="127.0.0.1",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "caddy_tls"],
            caddy_tls={"tls_mode": "internal", "domain": "localhost"},
        ),
        isolated_workspace.base_node(
            name="node2",
            host="127.0.0.2",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "monitor"],
        ),
    ]
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
    res = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--tags", "monitor", "--limit", "node2"]
    )
    assert res.returncode == 0, res.stdout + res.stderr
    argv = shim_bin.read_ansible_calls()[-1]["argv"]
    assert "--tags" in argv and "monitor" in argv
    assert "--limit" in argv and "node2" in argv

    inv = isolated_workspace.root / "ansible" / "inventory" / "hosts.yml"
    lst = isolated_workspace.run_ansible(
        ["-i", str(inv), "ansible/site.yml", "--list-tasks", "--tags", "monitor", "--limit", "node2"],
        use_shim=False,
    )
    assert lst.returncode == 0, lst.stdout + lst.stderr
    assert "modules/monitor" in lst.stdout
    assert "modules/caddy_tls" not in lst.stdout


@pytest.mark.posix_only
def test_t3_11_exporter_excludes_live_apply_artifacts(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-11 (F3+F9): Running apply then exporter produces zip with zero config.yaml, inventory/, or output/."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="live-art",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    app_res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert app_res.returncode == 0, app_res.stdout + app_res.stderr
    assert (isolated_workspace.root / "output" / "live-art" / "credentials.json").is_file()

    out_zip = isolated_workspace.tmp_path / "post_apply.zip"
    exp_res = isolated_workspace.run_exporter(
        ["--root", str(isolated_workspace.root), "--output", str(out_zip)]
    )
    assert exp_res.returncode == 0, exp_res.stdout + exp_res.stderr
    with zipfile.ZipFile(out_zip, "r") as zf:
        names = zf.namelist()
    assert "config.yaml" not in names
    assert not any(n.startswith("output/") for n in names)
    assert not any(n.startswith("ansible/inventory/") for n in names)


@pytest.mark.posix_only
def test_t3_12_makefile_export_template_extract_and_syntax_check(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T3-12 (F9+F10): make export-template -> extract -> make syntax-check & vps-forge init succeed."""
    out_zip = isolated_workspace.root / "dist" / "vps-forge-template.zip"
    exp = isolated_workspace.run_make("export-template")
    assert exp.returncode == 0, exp.stdout + exp.stderr
    assert out_zip.is_file()

    ext = isolated_workspace.tmp_path / "ext_mk"
    ext.mkdir()
    with zipfile.ZipFile(out_zip, "r") as zf:
        zf.extractall(ext)

    ext_env = {
        "PYTHONPATH": str(ext),
        "ANSIBLE_CONFIG": str(ext / "ansible" / "ansible.cfg"),
    }
    syn = isolated_workspace.run_make("syntax-check", extra_env=ext_env, cwd=ext)
    assert syn.returncode == 0, syn.stdout + syn.stderr

    init_res = isolated_workspace.run_cli(["init", "-c", "config.yaml"], extra_env=ext_env, cwd=ext)
    assert init_res.returncode == 0, init_res.stdout + init_res.stderr


@pytest.mark.posix_only
def test_t3_13_smoke_test_exercises_container_safe_guards(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T3-13 (F8+F11): smoke_test exercises container-safe docker_base/hardening guards cleanly."""
    docker_tasks = (
        isolated_workspace.root / "ansible" / "roles" / "docker_base" / "tasks" / "main.yml"
    ).read_text(encoding="utf-8")
    assert "ansible_virtualization_type" in docker_tasks or "container" in docker_tasks.lower()

    shim_bin.enable_docker_shim()
    res = isolated_workspace.run_smoke([])
    assert res.returncode == 0, res.stdout + res.stderr
    assert os.path.exists(isolated_workspace.root / "scripts" / "smoke_test.py")


@pytest.mark.live_docker
def test_t3_14_make_smoke_test_runs_doctor_deep_on_live_container(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T3-14 (F4+F11): make smoke-test runs doctor --deep against live smoke container."""
    res = isolated_workspace.run_make("smoke-test", timeout=600)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "doctor" in res.stdout.lower() or "深度" in res.stdout or "EGRESS" in res.stdout
