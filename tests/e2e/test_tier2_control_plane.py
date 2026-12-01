"""Tier 2 E2E boundary, corner, and negative tests for Control Plane F1-F4 (20 tests)."""

from __future__ import annotations

import json
import os
import re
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
# F1: Schema Boundary & Validation Negatives (5 tests)
# ---------------------------------------------------------------------------


def test_t2_f1_duplicate_node_names_rejected(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F1-01: Duplicate node names in ForgeConfig.nodes are rejected cleanly without traceback."""
    closed_port = closed_tcp_port()
    nodes = [
        isolated_workspace.base_node(
            name="tokyo-relay",
            host="127.0.0.1",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
        ),
        isolated_workspace.base_node(
            name="tokyo-relay",
            host="127.0.0.2",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
        ),
    ]
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
    res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
    assert res.returncode != 0
    _assert_no_traceback(res.stdout, res.stderr)
    assert "tokyo-relay" in (res.stdout + res.stderr)


def test_t2_f1_unknown_module_name_rejected(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F1-02: Unknown module name in node.modules is rejected cleanly."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="bad-mod",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "nonexistent_mod"],
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
    assert res.returncode != 0
    _assert_no_traceback(res.stdout, res.stderr)
    assert "nonexistent_mod" in (res.stdout + res.stderr)


def test_t2_f1_caddy_acme_requires_valid_config(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F1-03: caddy_tls in acme mode rejects missing caddy_tls block or localhost/empty domain."""
    closed_port = closed_tcp_port()
    cases = [
        isolated_workspace.base_node(
            name="caddy-null",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "caddy_tls"],
        ),
        isolated_workspace.base_node(
            name="caddy-localhost",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "caddy_tls"],
            caddy_tls={"tls_mode": "acme", "domain": "localhost"},
        ),
        isolated_workspace.base_node(
            name="caddy-empty",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "caddy_tls"],
            caddy_tls={"tls_mode": "acme", "domain": ""},
        ),
    ]
    for node in cases:
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
        res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
        assert res.returncode != 0, f"Expected failure for {node['name']}"
        _assert_no_traceback(res.stdout, res.stderr)


def test_t2_f1_relay_invalid_or_self_landing_rejected(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F1-04: Relay rejects null/unknown/self landing_node and landing without proxy_stack or relay target."""
    closed_port = closed_tcp_port()
    bad_topologies = [
        # (a) landing_node is null
        [
            isolated_workspace.base_node(
                name="r1",
                initial_ssh_port=closed_port,
                target_ssh_port=closed_port,
                modules=["proxy_stack"],
                proxy_stack={"mode": "relay", "landing_node": None},
            )
        ],
        # (b) landing_node does not exist
        [
            isolated_workspace.base_node(
                name="r2",
                initial_ssh_port=closed_port,
                target_ssh_port=closed_port,
                modules=["proxy_stack"],
                proxy_stack={"mode": "relay", "landing_node": "missing-node"},
            )
        ],
        # (c) landing_node points to self
        [
            isolated_workspace.base_node(
                name="r3",
                initial_ssh_port=closed_port,
                target_ssh_port=closed_port,
                modules=["proxy_stack"],
                proxy_stack={"mode": "relay", "landing_node": "r3"},
            )
        ],
        # (d1) target node lacks proxy_stack
        [
            isolated_workspace.base_node(
                name="r4",
                initial_ssh_port=closed_port,
                target_ssh_port=closed_port,
                modules=["proxy_stack"],
                proxy_stack={"mode": "relay", "landing_node": "l4"},
            ),
            isolated_workspace.base_node(
                name="l4",
                host="127.0.0.2",
                initial_ssh_port=closed_port,
                target_ssh_port=closed_port,
                modules=["docker_base"],
            ),
        ],
        # (d2) target node is itself mode: relay
        [
            isolated_workspace.base_node(
                name="r5",
                initial_ssh_port=closed_port,
                target_ssh_port=closed_port,
                modules=["proxy_stack"],
                proxy_stack={"mode": "relay", "landing_node": "r6"},
            ),
            isolated_workspace.base_node(
                name="r6",
                host="127.0.0.2",
                initial_ssh_port=closed_port,
                target_ssh_port=closed_port,
                modules=["proxy_stack"],
                proxy_stack={"mode": "relay", "landing_node": "r5"},
            ),
        ],
    ]
    for idx, nodes in enumerate(bad_topologies):
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
        res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
        assert res.returncode != 0, f"Invalid topology case {idx} should fail"
        _assert_no_traceback(res.stdout, res.stderr)


def test_t2_f1_port_and_interval_boundaries(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F1-05: Port 0/65536, scrape_interval_sec<=0, empty nodes rejected; ports 1 and 65535 accepted."""
    closed_port = closed_tcp_port()

    invalid_configs = [
        isolated_workspace.base_config(nodes=[]),
        isolated_workspace.base_config(
            nodes=[
                isolated_workspace.base_node(
                    initial_ssh_port=closed_port,
                    target_ssh_port=closed_port,
                    modules=["caddy_tls"],
                    caddy_tls={"tls_mode": "off", "domain": "localhost", "http_port": 0},
                )
            ]
        ),
        isolated_workspace.base_config(
            nodes=[
                isolated_workspace.base_node(
                    initial_ssh_port=closed_port,
                    target_ssh_port=closed_port,
                    modules=["proxy_stack"],
                    proxy_stack={"listen_port": 65536},
                )
            ]
        ),
        isolated_workspace.base_config(
            nodes=[
                isolated_workspace.base_node(
                    initial_ssh_port=closed_port,
                    target_ssh_port=closed_port,
                    modules=["proxy_stack"],
                    proxy_stack={
                        "upstream_proxy": {"type": "socks", "host": "127.0.0.1", "port": 70000}
                    },
                )
            ]
        ),
        isolated_workspace.base_config(
            nodes=[
                isolated_workspace.base_node(
                    initial_ssh_port=closed_port,
                    target_ssh_port=closed_port,
                    modules=["monitor"],
                    monitor={"port": 0},
                )
            ]
        ),
        isolated_workspace.base_config(
            nodes=[
                isolated_workspace.base_node(
                    initial_ssh_port=closed_port,
                    target_ssh_port=closed_port,
                    modules=["monitor"],
                    monitor={"scrape_interval_sec": 0},
                )
            ]
        ),
    ]
    for idx, cfg in enumerate(invalid_configs):
        cfg_path = isolated_workspace.write_config(cfg)
        res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
        assert res.returncode != 0, f"Invalid boundary config {idx} should fail"
        _assert_no_traceback(res.stdout, res.stderr)

    # Valid boundary ports 1 and 65535
    valid_cfg = isolated_workspace.base_config(
        nodes=[
            isolated_workspace.base_node(
                name="bounds-ok",
                initial_ssh_port=closed_port,
                target_ssh_port=closed_port,
                modules=["caddy_tls", "proxy_stack", "monitor"],
                caddy_tls={
                    "tls_mode": "off",
                    "domain": "localhost",
                    "http_port": 1,
                    "https_port": 65535,
                },
                proxy_stack={"listen_port": 65535, "local_socks_port": 1},
                monitor={"port": 1, "health_port": 65535, "scrape_interval_sec": 1},
            )
        ]
    )
    cfg_path = isolated_workspace.write_config(valid_cfg)
    res_ok = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
    assert res_ok.returncode == 0, res_ok.stdout + res_ok.stderr


# ---------------------------------------------------------------------------
# F2: CLI Compilation & Error UX Negatives (5 tests)
# ---------------------------------------------------------------------------


def test_t2_f2_malformed_yaml_friendly_error(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F2-01: Malformed or empty config.yaml fails cleanly without Python traceback."""
    for raw_text in ("nodes: [unclosed", ""):
        cfg_path = isolated_workspace.write_config(raw_text)
        res_doc = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
        assert res_doc.returncode != 0
        _assert_no_traceback(res_doc.stdout, res_doc.stderr)

        if os.name != "nt":
            res_app = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
            assert res_app.returncode != 0
            _assert_no_traceback(res_app.stdout, res_app.stderr)


def test_t2_f2_missing_config_and_missing_key_files(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F2-02: Missing config.yaml or nonexistent ssh_private_key fails cleanly without traceback."""
    missing_cfg = isolated_workspace.root / "does_not_exist.yaml"
    res1 = isolated_workspace.run_cli(["doctor", "-c", str(missing_cfg)])
    assert res1.returncode != 0
    _assert_no_traceback(res1.stdout, res1.stderr)

    closed_port = closed_tcp_port()
    bad_node = isolated_workspace.base_node(
        name="missing-key",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        priv_key=isolated_workspace.keys_dir / "no_such_key",
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[bad_node]))
    res2 = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
    assert res2.returncode != 0
    _assert_no_traceback(res2.stdout, res2.stderr)


@pytest.mark.posix_only
def test_t2_f2_node_name_special_chars_key_mirroring(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F2-03: Identical key filenames across nodes isolate safely; path-traversal names are rejected."""
    priv_a, pub_a = isolated_workspace.make_keypair(name="id_ed25519", subdir="dir_a", mode=0o644)
    priv_b, pub_b = isolated_workspace.make_keypair(name="id_ed25519", subdir="dir_b", mode=0o644)
    closed_port = closed_tcp_port()

    # Path-traversal / whitespace node names are rejected at schema validation
    bad_node = isolated_workspace.base_node(
        name="prod/node.1",
        host="127.0.0.1",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        priv_key=priv_a,
        pub_key=pub_a,
    )
    bad_cfg = isolated_workspace.write_config(
        isolated_workspace.base_config(nodes=[bad_node]),
        filename="bad_name.yaml",
    )
    res_bad = isolated_workspace.run_cli(["apply", "-c", str(bad_cfg)])
    assert res_bad.returncode != 0
    _assert_no_traceback(res_bad.stdout, res_bad.stderr)

    # Valid special characters (., _, -) with identical key filename isolate cleanly with 0600
    nodes = [
        isolated_workspace.base_node(
            name="prod.node-1",
            host="127.0.0.1",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            priv_key=priv_a,
            pub_key=pub_a,
        ),
        isolated_workspace.base_node(
            name="prod_node-2",
            host="127.0.0.2",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            priv_key=priv_b,
            pub_key=pub_b,
        ),
    ]
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    hosts = yaml.safe_load(
        (isolated_workspace.root / "ansible" / "inventory" / "hosts.yml").read_text(
            encoding="utf-8"
        )
    )["all"]["hosts"]
    k1 = Path(hosts["prod.node-1"]["ansible_ssh_private_key_file"])
    k2 = Path(hosts["prod_node-2"]["ansible_ssh_private_key_file"])
    mirror_root = (isolated_workspace.home / ".vps-forge" / "keys").resolve()

    assert k1 != k2
    assert k1.resolve().parent == mirror_root
    assert k2.resolve().parent == mirror_root
    assert stat.S_IMODE(k1.stat().st_mode) == 0o600
    assert stat.S_IMODE(k2.stat().st_mode) == 0o600
    assert "dir_a" in k1.read_text(encoding="utf-8")
    assert "dir_b" in k2.read_text(encoding="utf-8")


@pytest.mark.posix_only
def test_t2_f2_apply_propagates_nonzero_ansible_rc(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F2-04: apply propagates exact non-zero exit codes (2, 4) from ansible-playbook."""
    closed_port = closed_tcp_port()
    cfg_path = isolated_workspace.write_config(
        isolated_workspace.base_config(
            nodes=[
                isolated_workspace.base_node(
                    initial_ssh_port=closed_port,
                    target_ssh_port=closed_port,
                )
            ]
        )
    )
    for rc in (2, 4):
        res = isolated_workspace.run_cli(
            ["apply", "-c", str(cfg_path)],
            extra_env={"SHIM_ANSIBLE_RC": str(rc)},
        )
        assert res.returncode == rc


@pytest.mark.windows_only
def test_t2_f2_windows_apply_blocks_and_quotes_paths(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F2-05: Native Windows apply exits 1 with quoted WSL2 command and never executes ansible-playbook."""
    spaced_cfg = isolated_workspace.root / "dir with space" / "my config.yaml"
    spaced_cfg.parent.mkdir(parents=True, exist_ok=True)
    spaced_cfg.write_text("global: {}\nnodes: []\n", encoding="utf-8")

    res = isolated_workspace.run_cli(
        [
            "apply",
            "-c",
            str(spaced_cfg),
            "--dry-run",
            "--tags",
            "caddy_tls",
            "--limit",
            "n1",
        ],
        extra_env={"COLUMNS": "400"},
    )
    assert res.returncode == 1
    assert "wsl -d Ubuntu" in res.stdout
    assert "--dry-run" in res.stdout
    assert "caddy_tls" in res.stdout
    assert "n1" in res.stdout
    normalized_stdout = "".join(
        line.strip("│╭╮╰╯─ ") for line in res.stdout.splitlines()
    )
    assert re.search(
        r"'[^']*dir with space/my config\.yaml'",
        res.stdout,
    ) or re.search(
        r"'[^']*dir with space/my config\.yaml'",
        normalized_stdout,
    ), f"Expected quoted spaced config path in stdout:\n{res.stdout}"
    assert shim_bin.read_ansible_calls() == []


# ---------------------------------------------------------------------------
# F3: proxy_stack Secrets & output/ Boundary Cases (5 tests)
# ---------------------------------------------------------------------------


@pytest.mark.posix_only
def test_t2_f3_explicit_config_uuid_overrides_stored_credentials(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F3-01: Explicit config uuid overrides stored credentials.json in host_vars and client artifacts."""
    closed_port = closed_tcp_port()
    creds_dir = isolated_workspace.root / "output" / "rot-node"
    creds_dir.mkdir(parents=True, exist_ok=True)
    (creds_dir / "credentials.json").write_text(
        json.dumps(
            {
                "uuid": "aaaaaaaa-aaaa-aaaa-aaaa-aaaaaaaaaaaa",
                "password": "old-password",
                "protocol": "vless_ws",
                "mode": "standalone",
            }
        ),
        encoding="utf-8",
    )

    new_uuid = "bbbbbbbb-bbbb-bbbb-bbbb-bbbbbbbbbbbb"
    node = isolated_workspace.base_node(
        name="rot-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws", "uuid": new_uuid},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "rot-node.yml"
        ).read_text(encoding="utf-8")
    )
    assert hv["proxy_stack"]["uuid"] == new_uuid
    assert new_uuid in (creds_dir / "client.json").read_text(encoding="utf-8")
    assert new_uuid in (creds_dir / "links.txt").read_text(encoding="utf-8")


@pytest.mark.posix_only
def test_t2_f3_corrupt_credentials_json_handled_gracefully(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F3-02: Corrupted credentials.json produces clean handling without raw Python traceback."""
    closed_port = closed_tcp_port()
    creds_dir = isolated_workspace.root / "output" / "corrupt-node"
    creds_dir.mkdir(parents=True, exist_ok=True)
    (creds_dir / "credentials.json").write_text("{not valid json", encoding="utf-8")

    node = isolated_workspace.base_node(
        name="corrupt-node",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"mode": "standalone", "protocol": "vless_ws"},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    _assert_no_traceback(res.stdout, res.stderr)
    # Either clean non-zero error OR clean recovery producing valid JSON
    if res.returncode == 0:
        recovered = json.loads((creds_dir / "credentials.json").read_text(encoding="utf-8"))
        assert recovered.get("uuid")


@pytest.mark.posix_only
def test_t2_f3_disabled_proxy_stack_skips_client_artifacts(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F3-03: proxy_stack with enabled=false emits no active client endpoints."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="disabled-proxy",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={"enabled": False, "mode": "standalone", "protocol": "vless_ws"},
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    node_out = isolated_workspace.root / "output" / "disabled-proxy"
    assert not (node_out / "links.txt").exists()
    assert not (node_out / "client.json").exists()


@pytest.mark.posix_only
def test_t2_f3_public_host_and_public_port_override_artifacts(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F3-04: public_host/public_port override client.json & links.txt while server keeps listen_port."""
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="cdn-node",
        host="10.0.0.5",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
        modules=["docker_base", "proxy_stack"],
        proxy_stack={
            "mode": "standalone",
            "protocol": "vless_ws",
            "listen_host": "127.0.0.1",
            "listen_port": 10443,
            "public_host": "cdn.example.com",
            "public_port": 443,
        },
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    hv = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "cdn-node.yml"
        ).read_text(encoding="utf-8")
    )
    assert hv["proxy_stack"]["listen_port"] == 10443

    client_text = (
        isolated_workspace.root / "output" / "cdn-node" / "client.json"
    ).read_text(encoding="utf-8")
    links_text = (
        isolated_workspace.root / "output" / "cdn-node" / "links.txt"
    ).read_text(encoding="utf-8")
    assert "cdn.example.com" in client_text
    assert "443" in client_text
    assert "cdn.example.com:443" in links_text


@pytest.mark.posix_only
def test_t2_f3_upstream_proxy_without_auth_and_special_chars_password(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F3-05: upstream_proxy works without auth and preserves special chars (@:/?#) in passwords."""
    closed_port = closed_tcp_port()
    nodes = [
        isolated_workspace.base_node(
            name="no-auth",
            host="127.0.0.1",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={
                "mode": "landing",
                "protocol": "vless_ws",
                "upstream_proxy": {"type": "socks", "host": "192.0.2.10", "port": 1080},
            },
        ),
        isolated_workspace.base_node(
            name="special-pw",
            host="127.0.0.2",
            initial_ssh_port=closed_port,
            target_ssh_port=closed_port,
            modules=["docker_base", "proxy_stack"],
            proxy_stack={
                "mode": "landing",
                "protocol": "trojan",
                "password": "p@ss:w0rd/1?a#b",
                "upstream_proxy": {
                    "type": "http",
                    "host": "192.0.2.11",
                    "port": 8080,
                    "username": "usr@1",
                    "password": "pw@:/?#end",
                },
            },
        ),
    ]
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=nodes))
    res = isolated_workspace.run_cli(["apply", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr

    hv1 = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "no-auth.yml"
        ).read_text(encoding="utf-8")
    )
    assert hv1["proxy_stack"]["upstream_proxy"]["username"] is None

    hv2 = yaml.safe_load(
        (
            isolated_workspace.root / "ansible" / "inventory" / "host_vars" / "special-pw.yml"
        ).read_text(encoding="utf-8")
    )
    assert hv2["proxy_stack"]["upstream_proxy"]["password"] == "pw@:/?#end"

    client_json = json.loads(
        (isolated_workspace.root / "output" / "special-pw" / "client.json").read_text(
            encoding="utf-8"
        )
    )
    assert isinstance(client_json, dict)
    links = (isolated_workspace.root / "output" / "special-pw" / "links.txt").read_text(
        encoding="utf-8"
    )
    assert "trojan://" in links


# ---------------------------------------------------------------------------
# F4: doctor & doctor --deep Boundary/Failure Cases (5 tests)
# ---------------------------------------------------------------------------


def test_t2_f4_doctor_unreachable_ports_and_timeout(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F4-01: doctor reports FAIL and closed TCP ports cleanly without failing command."""
    ssh_port = closed_tcp_port()
    svc_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="closed-node",
        host="127.0.0.1",
        initial_ssh_port=ssh_port,
        target_ssh_port=ssh_port,
        allow_ports=[{"port": svc_port, "proto": "tcp"}],
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(["doctor", "-c", str(cfg_path)])
    assert res.returncode == 0, res.stdout + res.stderr
    assert f"FAIL ({ssh_port})" in res.stdout
    assert f"{svc_port}/tcp" in res.stdout
    assert "未监听" in res.stdout


@pytest.mark.posix_only
def test_t2_f4_doctor_deep_missing_ssh_binary(
    isolated_workspace: IsolatedWorkspace,
) -> None:
    """T2-F4-02: doctor --deep handles missing ssh binary gracefully without traceback."""
    empty_bin = isolated_workspace.tmp_path / "empty_bin"
    empty_bin.mkdir()
    closed_port = closed_tcp_port()
    node = isolated_workspace.base_node(
        name="no-ssh-node",
        host="127.0.0.1",
        initial_ssh_port=closed_port,
        target_ssh_port=closed_port,
    )
    cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
    res = isolated_workspace.run_cli(
        ["doctor", "-c", str(cfg_path), "--deep"],
        extra_env={"PATH": str(empty_bin)},
    )
    assert res.returncode == 0, res.stdout + res.stderr
    _assert_no_traceback(res.stdout, res.stderr)
    assert "ssh" in res.stdout.lower()


@pytest.mark.posix_only
def test_t2_f4_doctor_deep_ssh_timeout_and_auth_fallback(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F4-03: doctor --deep falls back from initial_user to admin_user, and renders concise failure when both fail."""
    with ephemeral_tcp_server() as init_port:
        closed_target = closed_tcp_port()
        node = isolated_workspace.base_node(
            name="fallback-node",
            host="127.0.0.1",
            initial_ssh_port=init_port,
            target_ssh_port=closed_target,
            initial_user="root",
        )
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))

        # First call (root) fails; second call (ops) succeeds
        scenarios_fb = json.dumps({"root": "fail", "ops": "non_proxy"})
        res_fb = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIOS_JSON": scenarios_fb},
        )
        assert res_fb.returncode == 0, res_fb.stdout + res_fb.stderr
        calls = shim_bin.read_ssh_calls()
        assert len(calls) == 2
        assert calls[0]["user_host"].startswith("root@")
        assert calls[1]["user_host"].startswith("ops@")
        assert "bbr/fq" in res_fb.stdout

        # Both fail
        shim_bin.clear_traces()
        res_all_fail = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIO": "fail"},
        )
        assert res_all_fail.returncode == 0
        _assert_no_traceback(res_all_fail.stdout, res_all_fail.stderr)
        assert "巡检失败" in res_all_fail.stdout or "timed out" in res_all_fail.stdout


@pytest.mark.posix_only
def test_t2_f4_doctor_deep_partial_or_malformed_probe_output(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F4-04: doctor --deep handles malformed/partial probe lines and missing keys safely."""
    with ephemeral_tcp_server() as ssh_port:
        node = isolated_workspace.base_node(
            name="partial-node",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
        )
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
        res = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIO": "partial_malformed"},
        )
    assert res.returncode == 0, res.stdout + res.stderr
    _assert_no_traceback(res.stdout, res.stderr)
    assert "partial-node" in res.stdout
    assert "bbr/fq" in res.stdout


@pytest.mark.posix_only
def test_t2_f4_doctor_deep_egress_proxy_failure_distinct_from_direct(
    isolated_workspace: IsolatedWorkspace,
    shim_bin: ShimBin,
) -> None:
    """T2-F4-05: doctor --deep distinguishes healthy EGRESS_DIRECT=OK from failing EGRESS_PROXY."""
    with ephemeral_tcp_server() as ssh_port:
        node = isolated_workspace.base_node(
            name="egress-split",
            host="127.0.0.1",
            initial_ssh_port=ssh_port,
            target_ssh_port=ssh_port,
            modules=["docker_base", "proxy_stack"],
        )
        cfg_path = isolated_workspace.write_config(isolated_workspace.base_config(nodes=[node]))
        res = isolated_workspace.run_cli(
            ["doctor", "-c", str(cfg_path), "--deep"],
            extra_env={"SHIM_SSH_SCENARIO": "egress_proxy_fail"},
        )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "OK" in res.stdout
    assert "FAIL" in res.stdout or "timeout" in res.stdout
