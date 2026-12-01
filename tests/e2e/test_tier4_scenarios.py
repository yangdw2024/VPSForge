"""Tier 4 E2E real-world application workflow scenarios (7 tests: T4-01..T4-07)."""

from __future__ import annotations

import json
import os
import zipfile
from pathlib import Path

import pytest
import yaml
from e2e_support import (
    IsolatedWorkspace,
    ShimBin,
    closed_tcp_port,
    ephemeral_tcp_server,
)


@pytest.mark.posix_only
def test_t4_01_greenfield_multi_node_relay_landing_caddy_monitor_lifecycle(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T4-01: Greenfield init -> dry-run -> apply -> doctor --deep -> 2nd apply -> export-template."""
    cfg_path = isolated_workspace.root / "config.yaml"
    assert isolated_workspace.run_cli(["init", "-c", str(cfg_path)]).returncode == 0

    with ephemeral_tcp_server() as ssh_port:
        nodes = [
            isolated_workspace.base_node(
                name="tokyo-relay",
                role="relay",
                host="127.0.0.1",
                initial_ssh_port=ssh_port,
                target_ssh_port=ssh_port,
                allow_ports=[{"port": 80, "proto": "tcp"}, {"port": 443, "proto": "tcp"}],
                modules=["docker_base", "caddy_tls", "proxy_stack", "monitor"],
                caddy_tls={
                    "tls_mode": "acme",
                    "mode": "both",
                    "domain": "relay.example.com",
                    "email": "ops@example.com",
                    "upstream": "127.0.0.1:10443",
                },
                proxy_stack={
                    "mode": "relay",
                    "landing_node": "us-landing",
                    "protocol": "vless_ws",
                    "listen_host": "127.0.0.1",
                    "listen_port": 10443,
                    "public_host": "relay.example.com",
                    "public_port": 443,
                },
                monitor={"check_containers": ["vps-forge-caddy", "vps-forge-proxy"]},
            ),
            isolated_workspace.base_node(
                name="us-landing",
                role="landing",
                host="127.0.0.2",
                initial_ssh_port=ssh_port,
                target_ssh_port=ssh_port,
                allow_ports=[{"port": 11443, "proto": "tcp"}],
                modules=["docker_base", "proxy_stack", "monitor"],
                proxy_stack={
                    "mode": "landing",
                    "protocol": "vless_ws",
                    "listen_port": 11443,
                    "upstream_proxy": {
                        "type": "socks",
                        "host": "192.0.2.50",
                        "port": 1080,
                        "username": "u",
                        "password": "p",
                    },
                },
                monitor={"check_containers": ["vps-forge-proxy"]},
            ),
        ]
        isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))

        # Step 3: dry-run leaves output/ untouched
        r_dry = isolated_workspace.run_cli(["apply", "-c", str(cfg_path), "--dry-run"])
        assert r_dry.returncode == 0, r_dry.stdout + r_dry.stderr
        assert not (isolated_workspace.root / "output").exists()

        # Step 4: apply
        r_app1 = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
        assert r_app1.returncode == 0, r_app1.stdout + r_app1.stderr

        relay_hv = yaml.safe_load(
            (
                isolated_workspace.root
                / "ansible"
                / "inventory"
                / "host_vars"
                / "tokyo-relay.yml"
            ).read_text(encoding="utf-8")
        )
        landing_creds = json.loads(
            (
                isolated_workspace.root / "output" / "us-landing" / "credentials.json"
            ).read_text(encoding="utf-8")
        )
        assert relay_hv["proxy_stack"]["relay_target"]["uuid"] == landing_creds["uuid"]
        assert (isolated_workspace.root / "output" / "tokyo-relay" / "client.json").is_file()
        assert (isolated_workspace.root / "output" / "tokyo-relay" / "links.txt").is_file()
        assert (isolated_workspace.root / "output" / "summary.json").is_file()

        # Step 5: doctor --deep
        r_doc = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIO": "healthy", "SHIM_SSH_EGRESS_PROXY": "OK"},
        )
        assert r_doc.returncode == 0, r_doc.stdout + r_doc.stderr
        assert "tokyo-relay" in r_doc.stdout and "us-landing" in r_doc.stdout

        # Step 6: second apply reuses exact credentials
        r_app2 = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
        assert r_app2.returncode == 0, r_app2.stdout + r_app2.stderr
        landing_creds2 = json.loads(
            (
                isolated_workspace.root / "output" / "us-landing" / "credentials.json"
            ).read_text(encoding="utf-8")
        )
        assert landing_creds2["uuid"] == landing_creds["uuid"]
        assert landing_creds2["password"] == landing_creds["password"]

        # Step 7: export template excludes sensitive artifacts
        out_zip = isolated_workspace.root / "dist" / "template.zip"
        r_exp = isolated_workspace.run_exporter(
            ["--root", str(isolated_workspace.root), "--output", str(out_zip)]
        )
        assert r_exp.returncode == 0, r_exp.stdout + r_exp.stderr
        with zipfile.ZipFile(out_zip, "r") as zf:
            assert zf.testzip() is None
            names = zf.namelist()
        assert "config.yaml" not in names
        assert not any(n.startswith("output/") for n in names)
        assert not any(n.startswith("ansible/inventory/") for n in names)


@pytest.mark.posix_only
def test_t4_02_standalone_caddy_masquerade_vless_ws_monitor(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T4-02: Standalone Caddy masquerade + VLESS-WS behind TLS + monitor."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="edge-blog",
        host="127.0.0.88",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        allow_ports=[{"port": 80, "proto": "tcp"}, {"port": 443, "proto": "tcp"}],
        modules=["docker_base", "caddy_tls", "proxy_stack", "monitor"],
        caddy_tls={
            "tls_mode": "acme",
            "mode": "both",
            "domain": "edge.example.com",
            "email": "admin@example.com",
            "upstream": "127.0.0.1:10443",
            "masquerade_title": "Blog",
        },
        proxy_stack={
            "mode": "standalone",
            "protocol": "vless_ws",
            "listen_host": "127.0.0.1",
            "listen_port": 10443,
            "public_host": "edge.example.com",
            "public_port": 443,
        },
        monitor={"check_containers": ["vps-forge-caddy", "vps-forge-proxy"]},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))

    assert isolated_workspace.run_cli(["apply", "-c", str(cfg_path), "--dry-run"]).returncode == 0
    assert isolated_workspace.run_cli(["apply", "-c", str(cfg_path)]).returncode == 0

    hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "edge-blog.yml"
        ).read_text(encoding="utf-8")
    )
    assert hv["proxy_stack"]["listen_host"] == "127.0.0.1"
    assert hv["proxy_stack"]["listen_port"] == 10443
    assert hv["monitor"]["listen_host"] == "127.0.0.1"

    client_txt = (
        isolated_workspace.root / "output" / "edge-blog" / "client.json"
    ).read_text(encoding="utf-8")
    links_txt = (
        isolated_workspace.root / "output" / "edge-blog" / "links.txt"
    ).read_text(encoding="utf-8")
    assert "edge.example.com" in client_txt
    assert "443" in client_txt
    assert "edge.example.com:443" in links_txt

    inv = isolated_workspace.root / "ansible" / "inventory" / "hosts.yml"
    syn = isolated_workspace.run_ansible(
        ["-i", str(inv), "ansible/site.yml", "--syntax-check"],
        use_shim=False,
    )
    assert syn.returncode == 0, syn.stdout + syn.stderr


@pytest.mark.live_docker
def test_t4_03_live_wsl2_container_full_provisioning_and_idempotency(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T4-03: Live WSL2 Docker container full provisioning, health check, doctor --deep, and idempotency."""
    res = isolated_workspace.run_make("smoke-test", timeout=600)
    assert res.returncode == 0, res.stdout + res.stderr


@pytest.mark.posix_only
def test_t4_04_day2_credential_rotation_and_config_drift_recovery(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T4-04: Day-2 deploy -> idempotent rerun -> explicit password/port rotation -> doctor-deep."""
    with ephemeral_tcp_server() as ssh_port:
        node = isolated_workspace.base_node(
            name="n1",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            allow_ports=[{"port": 10443, "proto": "tcp"}],
            modules=["docker_base", "proxy_stack"],
            proxy_stack={"mode": "standalone", "protocol": "trojan", "listen_port": 10443},
        )
        isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))

        assert (
            isolated_workspace.run_make("apply", use_shim_vps_forge=True).returncode == 0
        )
        creds_path = isolated_workspace.root / "output" / "n1" / "credentials.json"
        creds_1 = json.loads(creds_path.read_text(encoding="utf-8"))

        # Unchanged rerun keeps exact credentials
        assert (
            isolated_workspace.run_make("apply", use_shim_vps_forge=True).returncode == 0
        )
        creds_2 = json.loads(creds_path.read_text(encoding="utf-8"))
        assert creds_2 == creds_1

        # Rotate password and add allow_ports
        node["proxy_stack"]["password"] = "rotated-secret-2026"
        node["allow_ports"].append({"port": 8443, "proto": "tcp"})
        isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))

        assert (
            isolated_workspace.run_make("dry-run", use_shim_vps_forge=True).returncode == 0
        )
        assert (
            isolated_workspace.run_make("apply", use_shim_vps_forge=True).returncode == 0
        )

        hv = yaml.safe_load(
            (
                isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "n1.yml"
            ).read_text(encoding="utf-8")
        )
        assert hv["proxy_stack"]["password"] == "rotated-secret-2026"
        assert "rotated-secret-2026" in (
            isolated_workspace.root / "output" / "n1" / "client.json"
        ).read_text(encoding="utf-8")
        assert "rotated-secret-2026" in (
            isolated_workspace.root / "output" / "n1" / "links.txt"
        ).read_text(encoding="utf-8")

        doc = isolated_workspace.run_make("doctor-deep", use_shim_vps_forge=True)
        assert doc.returncode == 0, doc.stdout + doc.stderr
        assert "n1" in doc.stdout


@pytest.mark.posix_only
def test_t4_05_clean_distribution_export_fresh_bootstrap_validation(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T4-05: Dirty workspace -> make export-template -> extract -> init -> syntax-check -> dry-run."""
    ws = isolated_workspace.root
    for dirty in (
        ws / ".venv" / "bin" / "python",
        ws / "config.yaml",
        ws / "ansible" / "inventory" / "hosts.yml",
        ws / "output" / "n1" / "credentials.json",
        ws / "vps_forge" / "__pycache__" / "x.pyc",
        ws / ".pytest_cache" / "state",
        ws / "old.zip",
    ):
        dirty.parent.mkdir(parents=True, exist_ok=True)
        dirty.write_text("DIRTY", encoding="utf-8")

    exp = isolated_workspace.run_make("export-template")
    assert exp.returncode == 0, exp.stdout + exp.stderr
    zip_path = ws / "dist" / "vps-forge-template.zip"
    assert zip_path.is_file()

    with zipfile.ZipFile(zip_path, "r") as zf:
        names = zf.namelist()
        assert "config.yaml" not in names
        assert not any(n.startswith("output/") for n in names)
        assert not any(n.startswith("ansible/inventory/") for n in names)
        assert not any(n.startswith(".venv/") for n in names)

    fresh = isolated_workspace.tmp_path / "fresh_bootstrap"
    fresh.mkdir()
    with zipfile.ZipFile(zip_path, "r") as zf:
        zf.extractall(fresh)

    fresh_env = {
        "PYTHONPATH": str(fresh),
        "ANSIBLE_CONFIG": str(fresh / "ansible" / "ansible.cfg"),
    }
    assert (
        isolated_workspace.run_cli(
            ["init", "-c", "config.yaml"], extra_env=fresh_env, cwd=fresh
        ).returncode
        == 0
    )

    closed_port = closed_tcp_port()
    cfg = yaml.safe_load((fresh / "config.yaml").read_text(encoding="utf-8"))
    cfg["nodes"][0]["host"] = "127.0.0.1"
    cfg["nodes"][0]["initial_ssh_port"] = closed_port
    cfg["nodes"][0]["target_ssh_port"] = closed_port
    cfg["nodes"][0]["ssh_private_key"] = str(isolated_workspace.priv_key)
    cfg["nodes"][0]["ssh_public_key"] = str(isolated_workspace.pub_key)
    (fresh / "config.yaml").write_text(yaml.safe_dump(cfg), encoding="utf-8")

    syn = isolated_workspace.run_ansible(
        ["-i", "localhost,", "ansible/site.yml", "--syntax-check"],
        extra_env=fresh_env,
        cwd=fresh,
        use_shim=False,
    )
    assert syn.returncode == 0, syn.stdout + syn.stderr

    dry = isolated_workspace.run_cli(
        ["apply", "-c", "config.yaml", "--dry-run"],
        extra_env=fresh_env,
        cwd=fresh,
    )
    assert dry.returncode == 0, dry.stdout + dry.stderr


@pytest.mark.posix_only
def test_t4_06_day2_targeted_module_rollout_tags_and_limit(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T4-06: Targeted --tags monitor --limit node-b adds monitor to node-b without touching node-a."""
    with ephemeral_tcp_server() as ssh_port:
        node_a = isolated_workspace.base_node(
            name="node-a",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
        )
        node_b = isolated_workspace.base_node(
            name="node-b",
            host="127.0.0.2",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
        )
        cfg_path = isolated_workspace.write_config(
            isolated_workspace.base_config(nodes=[node_a, node_b])
        )
        assert isolated_workspace.run_cli(["apply", "-c", str(cfg_path)]).returncode == 0

        node_a_hv_before = (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "node-a.yml"
        ).read_text(encoding="utf-8")
        node_a_creds_before = (
            isolated_workspace.root / "output" / "node-a" / "credentials.json"
        ).read_text(encoding="utf-8")

        # Day-2: enable monitor on node-b only
        node_b["modules"] = ["docker_base", "proxy_stack", "monitor"]
        node_b["monitor"] = {"check_containers": ["vps-forge-proxy"]}
        isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node_a, node_b]))

        r_dry = isolated_workspace.run_cli(
            ["apply", "-c", str(cfg_path), "--dry-run", "--tags", "monitor", "--limit", "node-b"]
        )
        assert r_dry.returncode == 0
        r_app = isolated_workspace.run_cli(
            ["apply", "-c", str(cfg_path), "--tags", "monitor", "--limit", "node-b"]
        )
        assert r_app.returncode == 0

        last_argv = shim_bin.read_ansible_calls()[-1]["argv"]
        assert "--tags" in last_argv and "monitor" in last_argv
        assert "--limit" in last_argv and "node-b" in last_argv

        assert (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "node-a.yml"
        ).read_text(encoding="utf-8") == node_a_hv_before
        assert (
            isolated_workspace.root / "output" / "node-a" / "credentials.json"
        ).read_text(encoding="utf-8") == node_a_creds_before

        node_b_hv = yaml.safe_load(
            (
                isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "node-b.yml"
            ).read_text(encoding="utf-8")
        )
        assert node_b_hv["monitor"]["check_containers"] == ["vps-forge-proxy"]

        r_doc = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path), "--deep"])
        assert r_doc.returncode == 0, r_doc.stdout + r_doc.stderr


@pytest.mark.posix_only
def test_t4_07_failure_and_rollback_resilience(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T4-07: Pre-flight schema error preserves prior inventory; mid-deploy failure propagates; partial deep probe & smoke cleanup succeed."""
    shim_bin.enable_docker_shim()
    with ephemeral_tcp_server() as ssh_port:
        valid_node = isolated_workspace.base_node(
            name="valid-1",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
        )
        cfg_path = isolated_workspace.write_config(
            isolated_workspace.base_config(nodes=[valid_node])
        )
        assert isolated_workspace.run_cli(["apply", "-c", str(cfg_path)]).returncode == 0

        hosts_file = isolated_workspace.root / "ansible" / "inventory" / "hosts.yml"
        prior_hosts = hosts_file.read_text(encoding="utf-8")
        prior_creds = (
            isolated_workspace.root / "output" / "valid-1" / "credentials.json"
        ).read_text(encoding="utf-8")

        # 1. Invalid relay topology fails before touching hosts.yml or output/
        bad_node = isolated_workspace.base_node(
            name="bad-relay",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            modules=["proxy_stack"],
            proxy_stack={"mode": "relay", "landing_node": "nonexistent"},
        )
        isolated_workspace.write_config(isolated_workspace.base_config(nodes=[bad_node]))
        r_bad = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
        assert r_bad.returncode != 0
        assert "Traceback (most recent call last)" not in (r_bad.stdout + r_bad.stderr)
        assert hosts_file.read_text(encoding="utf-8") == prior_hosts
        assert (
            isolated_workspace.root / "output" / "valid-1" / "credentials.json"
        ).read_text(encoding="utf-8") == prior_creds

        # 2. Mid-deploy ansible failure propagates rc=2
        node_2 = isolated_workspace.base_node(
            name="node-2",
            host="127.0.0.2",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            modules=["docker_base", "proxy_stack"],
        )
        isolated_workspace.write_config(isolated_workspace.base_config(nodes=[valid_node, node_2]))
        r_mid = isolated_workspace.run_cli(
            ["apply", "-c", str(cfg_path)],
            extra_env={"SHIM_ANSIBLE_RC": "2"},
        )
        assert r_mid.returncode == 2

        # 3. Partial deep probe (node 1 succeeds, node 2 fails)
        scenarios = json.dumps({"1": "healthy", "2": "fail"})
        r_doc = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIOS_JSON": scenarios},
        )
        assert r_doc.returncode == 0
        assert "Traceback (most recent call last)" not in (r_doc.stdout + r_doc.stderr)
        assert "valid-1" in r_doc.stdout and "node-2" in r_doc.stdout

    # 4. Smoke failure cleans up and preserves host network
    resolv = Path("/etc/resolv.conf")
    pre_resolv = resolv.read_text(encoding="utf-8") if resolv.is_file() else ""
    pre_proxy = {
        k: os.environ.get(k)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
    }
    r_smk = isolated_workspace.run_smoke(
        [],
        extra_env={"SHIM_ANSIBLE_RC": "2"},
    )
    assert r_smk.returncode != 0
    assert "Traceback (most recent call last)" not in (r_smk.stdout + r_smk.stderr)
    teardown = [
        c
        for c in shim_bin.read_docker_calls()
        if any(cmd in c["argv"] for cmd in ("down", "rm", "stop"))
    ]
    assert teardown
    assert (resolv.read_text(encoding="utf-8") if resolv.is_file() else "") == pre_resolv
    assert {
        k: os.environ.get(k)
        for k in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY")
    } == pre_proxy
