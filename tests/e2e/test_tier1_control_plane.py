"""Tier 1 E2E happy-path tests for Control Plane features F1-F4 (20 tests)."""

from __future__ import annotations

import json
import os
import stat
from pathlib import Path

import pytest
import yaml
from e2e_support import (
    IsolatedWorkspace,
    ShimBin,
    closed_tcp_port,
    ephemeral_tcp_server,
)


def _assert_no_traceback(stdout: str, stderr: str) -> None:
    combined = f"{stdout}\n{stderr}"
    assert "Traceback (most recent call last)" not in combined


# ---------------------------------------------------------------------------
# F1: NodeConfig & ForgeConfig Module Schema (5 tests)
# ---------------------------------------------------------------------------


def test_t1_f1_minimal_legacy_config_validates(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F1-01: Legacy config with modules: [docker_base] only validates cleanly."""
    with ephemeral_tcp_server() as ssh_port:
        cfg = isolated_workspace.base_config(
            nodes=[
                isolated_workspace.base_node(
                    name="legacy-node",
                    initial_ssh_port=ssh_port,
                    target_ssh_port=ssh_port,
                    modules=["docker_base"],
                )
            ]
        )
        cfg_path = isolated_workspace.write_config(cfg)
        res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])

    assert res.returncode == 0, res.stdout + res.stderr
    _assert_no_traceback(res.stdout, res.stderr)
    assert "legacy-node" in res.stdout


def test_t1_f1_caddy_tls_all_modes_validate(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F1-02: caddy_tls with acme/internal/off and reverse_proxy/masquerade/both validates."""
    closed_port = closed_tcp_port()
    for tls_mode, mode, extra in (
        ("acme", "both", {"domain": "edge.example.com", "email": "ops@example.com"}),
        ("internal", "masquerade", {"domain": "localhost"}),
        ("off", "reverse_proxy", {"domain": "localhost", "upstream": "127.0.0.1:8080"}),
    ):
        node = isolated_workspace.base_node(
            name=f"caddy-{tls_mode}",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "caddy_tls"],
            caddy_tls={"tls_mode": tls_mode, "mode": mode, **extra},
        )
        cfg_path = isolated_workspace.write_config(
            isolated_workspace.base_config(nodes=[node])
        )
        res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
        assert res.returncode == 0, f"{tls_mode}/{mode} failed: {res.stdout}\n{res.stderr}"
        _assert_no_traceback(res.stdout, res.stderr)


def test_t1_f1_proxy_stack_standalone_and_protocols(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F1-03: proxy_stack validates for vless_ws, trojan, shadowsocks and omitted block."""
    closed_port = closed_tcp_port()
    for proto in ("vless_ws", "trojan", "shadowsocks"):
        node = isolated_workspace.base_node(
            name=f"proxy-{proto}",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={"mode": "standalone", "protocol": proto},
        )
        cfg_path = isolated_workspace.write_config(
            isolated_workspace.base_config(nodes=[node])
        )
        res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
        assert res.returncode == 0, f"{proto} failed: {res.stdout}\n{res.stderr}"
        _assert_no_traceback(res.stdout, res.stderr)

    # Omitted proxy_stack block defaults to standalone
    default_node = isolated_workspace.base_node(
        name="proxy-default",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
    )
    cfg_path = isolated_workspace.write_config(
        isolated_workspace.base_config(nodes=[default_node])
    )
    res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr
    _assert_no_traceback(res.stdout, res.stderr)


def test_t1_f1_proxy_stack_relay_landing_topology(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F1-04: Valid 2-node relay -> landing topology passes schema validation."""
    closed_port = closed_tcp_port()
    nodes = [
        isolated_workspace.base_node(
            name="node-a",
            role="relay",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={"mode": "relay", "landing_node": "node-b", "protocol": "vless_ws"},
        ),
        isolated_workspace.base_node(
            name="node-b",
            role="landing",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={"mode": "landing", "protocol": "vless_ws"},
        ),
    ]
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
    res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr
    _assert_no_traceback(res.stdout, res.stderr)
    assert "node-a" in res.stdout and "node-b" in res.stdout


def test_t1_f1_monitor_and_module_vars_validate(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F1-05: monitor (defaulted and explicit) + module_vars validate cleanly."""
    closed_port = closed_tcp_port()
    nodes = [
        isolated_workspace.base_node(
            name="mon-default",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "monitor"],
        ),
        isolated_workspace.base_node(
            name="mon-explicit",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "monitor"],
            monitor={"check_containers": ["vps-forge-proxy"], "scrape_interval_sec": 30},
            module_vars={"custom_flag": True, "custom_label": "edge"},
        ),
    ]
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
    res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr
    _assert_no_traceback(res.stdout, res.stderr)


# ---------------------------------------------------------------------------
# F2: cli.py host_vars Compilation & Error UX (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t1_f2_compile_hosts_and_host_vars_all_modules(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F2-01: apply compiles hosts.yml and host_vars/<node>.yml with all modules + module_vars."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="all-mods",
        initial_ssh_port=closed_port,
        target_ssh_port=2222,
        modules=["docker_base", "caddy_tls", "proxy_stack", "monitor"],
        allow_ports=[{"port": 443, "proto": "tcp"}],
        caddy_tls={
            "tls_mode": "acme",
            "domain": "all.example.com",
            "email": "admin@example.com",
            "mode": "reverse_proxy",
            "upstream": "127.0.0.1:10443",
        },
        proxy_stack={
            "mode": "standalone",
            "protocol": "vless_ws",
            "listen_host": "127.0.0.1",
            "listen_port": 10443,
        },
        monitor={"check_containers": ["vps-forge-caddy", "vps-forge-proxy"]},
        module_vars={"custom_flag": True},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    hosts_file = isolated_workspace.root / "ansible" / "inventory" / "hosts.yml"
    host_vars_file = (
        isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "all-mods.yml"
    )
    assert hosts_file.is_file()
    assert host_vars_file.is_file()

    hosts_data = yaml.safe_load(hosts_file.read_text(encoding="utf-8"))
    assert hosts_data["all"]["vars"]["admin_user"] == "ops"
    host_entry = hosts_data["all"]["hosts"]["all-mods"]
    assert host_entry["enabled_modules"] == ["docker_base", "caddy_tls", "proxy_stack", "monitor"]
    assert host_entry["target_ssh_port"] == 2222
    assert host_entry["allow_ports"] == [{"port": 443, "proto": "tcp"}]

    hv = yaml.safe_load(host_vars_file.read_text(encoding="utf-8"))
    assert hv["caddy_tls"]["domain"] == "all.example.com"
    assert hv["proxy_stack"]["listen_port"] == 10443
    assert hv["monitor"]["check_containers"] == ["vps-forge-caddy", "vps-forge-proxy"]
    assert hv.get("custom_flag") is True or hv.get("module_vars", {}).get("custom_flag") is True


@pytest.mark.posix_only
def test_t1_f2_compile_relay_injects_relay_target(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F2-02: Relay host_vars receives resolved relay_target pointing to landing node."""
    closed_port = closed_tcp_port()
    nodes = [
        isolated_workspace.base_node(
            name="relay-1",
            role="relay",
            host="127.0.0.1",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={"mode": "relay", "landing_node": "landing-1", "protocol": "trojan"},
        ),
        isolated_workspace.base_node(
            name="landing-1",
            role="landing",
            host="127.0.0.2",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={
                "mode": "landing",
                "protocol": "vless_ws",
                "listen_port": 14443,
                "ws_path": "/landing-ws",
            },
        ),
    ]
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    relay_hv = yaml.safe_load(
        (isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "relay-1.yml").read_text(
            encoding="utf-8"
        )
    )
    landing_hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "landing-1.yml"
        ).read_text(encoding="utf-8")
    )

    rt = relay_hv["proxy_stack"]["relay_target"]
    assert rt["host"] == "127.0.0.2"
    assert rt["port"] == 14443
    assert rt["protocol"] == "vless_ws"
    assert rt["ws_path"] == "/landing-ws"
    assert rt["uuid"] == landing_hv["proxy_stack"]["uuid"]
    assert rt["password"] == landing_hv["proxy_stack"]["password"]


@pytest.mark.posix_only
def test_t1_f2_live_port_and_user_detection(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F2-03: Target SSH port open uses admin_user; fallback uses initial_ssh_port/initial_user."""
    closed_init = closed_tcp_port()
    with ephemeral_tcp_server() as open_target:
        node_target_live = isolated_workspace.base_node(
            name="target-live",
            host="127.0.0.1",
            initial_ssh_port=closed_init,
            target_ssh_port=open_target,
            initial_user="root",
        )
        cfg1 = isolated_workspace.write_config(
            isolated_workspace.base_config(nodes=[node_target_live])
        )
        res1 = isolated_workspace.run_cli(["apply", "-c", str(cfg1)])
        assert res1.returncode == 0, res1.stdout + res1.stderr
        hosts1 = yaml.safe_load(
            (isolated_workspace.root / "ansible" / "inventory" / "hosts.yml").read_text(
                encoding="utf-8"
            )
        )
        h1 = hosts1["all"]["hosts"]["target-live"]
        assert h1["ansible_port"] == open_target
        assert h1["ansible_user"] == "ops"

    closed_target = closed_tcp_port()
    with ephemeral_tcp_server() as open_init:
        node_init_live = isolated_workspace.base_node(
            name="init-live",
            host="127.0.0.1",
            initial_ssh_port=open_init,
            target_ssh_port=closed_target,
            initial_user="ubuntu",
        )
        cfg2 = isolated_workspace.write_config(
            isolated_workspace.base_config(nodes=[node_init_live])
        )
        res2 = isolated_workspace.run_cli(["apply", "-c", str(cfg2)])
        assert res2.returncode == 0, res2.stdout + res2.stderr
        hosts2 = yaml.safe_load(
            (isolated_workspace.root / "ansible" / "inventory" / "hosts.yml").read_text(
                encoding="utf-8"
            )
        )
        h2 = hosts2["all"]["hosts"]["init-live"]
        assert h2["ansible_port"] == open_init
        assert h2["ansible_user"] == "ubuntu"


@pytest.mark.posix_only
def test_t1_f2_apply_forwards_dry_run_tags_limit(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F2-04: apply forwards --check --diff, --tags, --limit and ANSIBLE_CONFIG."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="n1",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "caddy_tls"],
        caddy_tls={"tls_mode": "internal", "domain": "localhost"},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    isolated_workspace.env.pop("ANSIBLE_CONFIG", None)
    res = isolated_workspace.run_cli(
        ["apply", "-c", str(cfg_path), "--dry-run", "--tags", "caddy_tls", "--limit", "n1"]
    )
    assert res.returncode == 0, res.stdout + res.stderr

    calls = shim_bin.read_ansible_calls()
    assert len(calls) == 1
    call = calls[0]
    argv = call["argv"]
    assert "--check" in argv
    assert "--diff" in argv
    assert "--tags" in argv and "caddy_tls" in argv
    assert "--limit" in argv and "n1" in argv
    assert call["ansible_config"] == str(isolated_workspace.root / "ansible" / "ansible.cfg")


@pytest.mark.posix_only
def test_t1_f2_key_mirroring_and_init_idempotency(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F2-05: init skips overwrite on 2nd run; 0644 key is mirrored with 0600 inside isolated HOME."""
    cfg_path = isolated_workspace.root / "config.yaml"
    init1 = isolated_workspace.run_cli(["init", "-c", str(cfg_path)])
    assert init1.returncode == 0
    assert cfg_path.is_file()

    marker_text = cfg_path.read_text(encoding="utf-8") + "\n# keep-me\n"
    cfg_path.write_text(marker_text, encoding="utf-8")
    init2 = isolated_workspace.run_cli(["init", "-c", str(cfg_path)])
    assert init2.returncode == 0
    assert cfg_path.read_text(encoding="utf-8") == marker_text

    priv_loose, pub_loose = isolated_workspace.make_keypair(
        name="loose_key", subdir="loose", mode=0o644
    )
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="mirror-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        priv_key=priv_loose,
        pub_key=pub_loose,
    )
    isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    hosts_data = yaml.safe_load(
        (isolated_workspace.root / "ansible" / "inventory" / "hosts.yml").read_text(
            encoding="utf-8"
        )
    )
    mirrored_key = Path(
        hosts_data["all"]["hosts"]["mirror-node"]["ansible_ssh_private_key_file"]
    )
    assert mirrored_key.is_file()
    assert str(isolated_workspace.home) in str(mirrored_key)
    assert stat.S_IMODE(mirrored_key.stat().st_mode) == 0o600


# ---------------------------------------------------------------------------
# F3: proxy_stack Secrets & output/ Client Artifacts (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t1_f3_standalone_generates_credentials_and_clients(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F3-01: Standalone proxy_stack generates credentials.json, client.json, links.txt, summary.json."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="edge-1",
        host="127.0.0.10",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws", "listen_port": 10443},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    out_dir = isolated_workspace.root / "output"
    creds_file = out_dir / "edge-1" / "credentials.json"
    client_file = out_dir / "edge-1" / "client.json"
    links_file = out_dir / "edge-1" / "links.txt"
    summary_file = out_dir / "summary.json"

    for p in (creds_file, client_file, links_file, summary_file):
        assert p.is_file(), f"Missing expected artifact: {p}"

    creds = json.loads(creds_file.read_text(encoding="utf-8"))
    assert creds["protocol"] == "vless_ws"
    assert creds["mode"] == "standalone"
    assert creds["uuid"]
    assert creds["password"]

    client_cfg = json.loads(client_file.read_text(encoding="utf-8"))
    assert isinstance(client_cfg, dict)
    assert "outbounds" in client_cfg or "inbounds" in client_cfg

    links_text = links_file.read_text(encoding="utf-8").strip()
    assert "vless://" in links_text
    assert creds["uuid"] in links_text

    summary = json.loads(summary_file.read_text(encoding="utf-8"))
    assert isinstance(summary, dict)


@pytest.mark.posix_only
def test_t1_f3_second_run_reuses_credentials_idempotently(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F3-02: Two sequential applies reuse identical uuid/password in credentials.json and host_vars."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="idem-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "trojan"},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))

    res1 = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res1.returncode == 0, res1.stdout + res1.stderr
    creds_file = isolated_workspace.root / "output" / "idem-node" / "credentials.json"
    hv_file = isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "idem-node.yml"
    creds1 = json.loads(creds_file.read_text(encoding="utf-8"))
    hv1 = yaml.safe_load(hv_file.read_text(encoding="utf-8"))

    res2 = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res2.returncode == 0, res2.stdout + res2.stderr
    creds2 = json.loads(creds_file.read_text(encoding="utf-8"))
    hv2 = yaml.safe_load(hv_file.read_text(encoding="utf-8"))

    assert creds1["uuid"] == creds2["uuid"]
    assert creds1["password"] == creds2["password"]
    assert hv1["proxy_stack"]["uuid"] == hv2["proxy_stack"]["uuid"]
    assert hv1["proxy_stack"]["password"] == hv2["proxy_stack"]["password"]


@pytest.mark.posix_only
def test_t1_f3_relay_landing_generates_chained_client_artifacts(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F3-03: Relay -> landing outputs client artifacts targeting relay and consistent summary.json."""
    closed_port = closed_tcp_port()
    nodes = [
        isolated_workspace.base_node(
            name="relay-a",
            role="relay",
            host="127.0.0.10",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={
                "mode": "relay",
                "landing_node": "landing-b",
                "protocol": "vless_ws",
                "listen_port": 10443,
            },
        ),
        isolated_workspace.base_node(
            name="landing-b",
            role="landing",
            host="127.0.0.25",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={
                "mode": "landing",
                "protocol": "vless_ws",
                "listen_port": 11443,
            },
        ),
    ]
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    out_dir = isolated_workspace.root / "output"
    relay_links = (out_dir / "relay-a" / "links.txt").read_text(encoding="utf-8")
    relay_client = (out_dir / "relay-a" / "client.json").read_text(encoding="utf-8")
    assert "127.0.0.10" in relay_links
    assert "127.0.0.10" in relay_client

    landing_creds = json.loads((out_dir / "landing-b" / "credentials.json").read_text(encoding="utf-8"))
    relay_hv = yaml.safe_load(
        (isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "relay-a.yml").read_text(
            encoding="utf-8"
        )
    )
    assert relay_hv["proxy_stack"]["relay_target"]["uuid"] == landing_creds["uuid"]

    summary_text = (out_dir / "summary.json").read_text(encoding="utf-8")
    assert "relay-a" in summary_text and "landing-b" in summary_text


@pytest.mark.posix_only
def test_t1_f3_upstream_proxy_artifacts_and_redaction(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F3-04: upstream_proxy is compiled into host_vars, summary.json records topology, .gitignore ignores output/."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="res-landing",
        host="127.0.0.55",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={
            "mode": "landing",
            "protocol": "vless_ws",
            "upstream_proxy": {
                "type": "socks",
                "host": "192.0.2.88",
                "port": 1080,
                "username": "res_user",
                "password": "res_secret_password",
            },
        },
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "res-landing.yml"
        ).read_text(encoding="utf-8")
    )
    assert hv["proxy_stack"]["upstream_proxy"]["type"] == "socks"
    assert hv["proxy_stack"]["upstream_proxy"]["host"] == "192.0.2.88"
    assert hv["proxy_stack"]["upstream_proxy"]["port"] == 1080
    assert hv["proxy_stack"]["upstream_proxy"]["username"] == "res_user"

    summary_file = isolated_workspace.root / "output" / "summary.json"
    assert summary_file.is_file()
    summary_text = summary_file.read_text(encoding="utf-8")
    assert "res-landing" in summary_text
    assert "res_secret_password" not in summary_text

    client_file = isolated_workspace.root / "output" / "res-landing" / "client.json"
    links_file = isolated_workspace.root / "output" / "res-landing" / "links.txt"
    assert client_file.is_file()
    assert links_file.is_file()
    assert "res_secret_password" not in client_file.read_text(encoding="utf-8")
    assert "res_secret_password" not in links_file.read_text(encoding="utf-8")

    gitignore = (isolated_workspace.root / ".gitignore").read_text(encoding="utf-8")
    assert "output/" in gitignore


@pytest.mark.posix_only
def test_t1_f3_dry_run_does_not_mutate_output_dir(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F3-05: --dry-run neither creates output/ when absent nor mutates existing credentials.json."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="dry-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))

    out_dir = isolated_workspace.root / "output"
    assert not out_dir.exists()

    res1 = isolated_workspace.run_cli(["apply", "-c", str(cfg_path), "--dry-run"])
    assert res1.returncode == 0, res1.stdout + res1.stderr
    assert not out_dir.exists(), "--dry-run must not create output/ on disk"

    # Pre-populate credentials.json and ensure --dry-run reuses it without modifying output/
    creds_dir = out_dir / "dry-node"
    creds_dir.mkdir(parents=True, exist_ok=True)
    creds_path = creds_dir / "credentials.json"
    existing_payload = json.dumps(
        {
            "uuid": "11111111-2222-3333-4444-555555555555",
            "password": "preset-dry-password",
            "protocol": "vless_ws",
            "mode": "standalone",
        }
    )
    creds_path.write_text(existing_payload, encoding="utf-8")
    os.utime(creds_path, (1700000000, 1700000000))
    before_mtime = creds_path.stat().st_mtime

    res2 = isolated_workspace.run_cli(["apply", "-c", str(cfg_path), "--dry-run"])
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert creds_path.read_text(encoding="utf-8") == existing_payload
    assert creds_path.stat().st_mtime == before_mtime
    assert not (creds_dir / "client.json").exists()

    hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "dry-node.yml"
        ).read_text(encoding="utf-8")
    )
    assert hv["proxy_stack"]["uuid"] == "11111111-2222-3333-4444-555555555555"


# ---------------------------------------------------------------------------
# F4: doctor --deep Container Health & Remote Read-Only Egress (5 tests)
# ---------------------------------------------------------------------------


def test_t1_f4_doctor_tcp_probe_basic(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T1-F4-01: doctor probes ephemeral TCP ports and skips UDP cleanly."""
    with ephemeral_tcp_server() as ssh_port, ephemeral_tcp_server() as svc_port:
        node = isolated_workspace.base_node(
            name="probe-node",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            allow_ports=[
                {"port": svc_port, "proto": "tcp"},
                {"port": 443, "proto": "udp"},
            ],
        )
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
        res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])

    assert res.returncode == 0, res.stdout + res.stderr
    assert "probe-node" in res.stdout
    assert f"OK ({ssh_port})" in res.stdout
    assert f"{svc_port}/tcp" in res.stdout
    assert "443/udp" in res.stdout


@pytest.mark.posix_only
def test_t1_f4_doctor_deep_healthy_containers_and_egress(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F4-02: doctor --deep renders base host fields plus container counts and egress fields."""
    with ephemeral_tcp_server() as ssh_port:
        node = isolated_workspace.base_node(
            name="deep-node",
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
            extra_env={"SHIM_SSH_SCENARIO": "healthy", "SHIM_SSH_EGRESS_PROXY": "OK"},
        )

    assert res.returncode == 0, res.stdout + res.stderr
    assert "deep-node" in res.stdout
    assert "bbr/fq" in res.stdout
    assert "active" in res.stdout
    assert "3/3" in res.stdout or "3" in res.stdout
    assert "OK" in res.stdout
    # Check egress indicators appear in deep output
    assert "Egress" in res.stdout or "出口" in res.stdout or "代理" in res.stdout


@pytest.mark.posix_only
def test_t1_f4_doctor_deep_non_proxy_node_egress_na(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F4-03: Non-proxy node displays NA for proxy egress without marking node failed."""
    with ephemeral_tcp_server() as ssh_port:
        node = isolated_workspace.base_node(
            name="base-only",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            modules=["docker_base"],
        )
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
        res = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIO": "non_proxy"},
        )

    assert res.returncode == 0, res.stdout + res.stderr
    assert "base-only" in res.stdout
    assert "NA" in res.stdout
    assert "巡检失败" not in res.stdout


@pytest.mark.posix_only
def test_t1_f4_doctor_deep_multi_node_mixed_health(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F4-04: Multi-node doctor --deep renders healthy node-1 and degraded node-2 accurately."""
    with ephemeral_tcp_server() as ssh_port:
        nodes = [
            isolated_workspace.base_node(
                name="node-healthy",
                host="127.0.0.1",
                initial_ssh_port=ssh_port,
                target_ssh_port=ssh_port,
                modules=["docker_base", "proxy_stack"],
            ),
            isolated_workspace.base_node(
                name="node-degraded",
                host="127.0.0.2",
                initial_ssh_port=ssh_port,
                target_ssh_port=ssh_port,
                modules=["docker_base", "proxy_stack"],
            ),
        ]
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
        scenarios = json.dumps({"1": "healthy", "2": "unhealthy_container"})
        res = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIOS_JSON": scenarios, "SHIM_SSH_EGRESS_PROXY": "OK"},
        )

    assert res.returncode == 0, res.stdout + res.stderr
    assert "node-healthy" in res.stdout
    assert "node-degraded" in res.stdout
    assert "1/2" in res.stdout or "unhealthy" in res.stdout.lower()


@pytest.mark.posix_only
def test_t1_f4_doctor_deep_is_strictly_readonly(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T1-F4-05: doctor --deep executes strictly read-only probes over SSH without altering routing/proxy/DNS."""
    with ephemeral_tcp_server() as ssh_port:
        node = isolated_workspace.base_node(
            name="ro-node",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            modules=["docker_base", "caddy_tls", "proxy_stack", "monitor"],
            caddy_tls={"tls_mode": "internal", "domain": "localhost"},
            proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
        )
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
        res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path), "--deep"])

    assert res.returncode == 0, res.stdout + res.stderr
    calls = shim_bin.read_ssh_calls()
    assert len(calls) >= 1
    remote_script = calls[0]["remote_script"]
    for forbidden in (
        "ip route",
        "route add",
        "resolv.conf",
        "export HTTP_PROXY=",
        "export HTTPS_PROXY=",
        "iptables",
        "ufw allow",
        "systemctl restart",
    ):
        assert forbidden not in remote_script, f"Mutating command found in deep probe: {forbidden}"
    assert "CONTAINERS_" in remote_script
    assert "EGRESS_DIRECT" in remote_script
    assert "EGRESS_PROXY" in remote_script
