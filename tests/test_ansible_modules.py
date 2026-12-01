"""Tests for M2 pluggable Ansible business modules and container-safe core guards."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

import jinja2
import pytest
import yaml

ROOT_DIR = Path(__file__).resolve().parent.parent
ANSIBLE_DIR = ROOT_DIR / "ansible"
MODULES_DIR = ANSIBLE_DIR / "roles" / "modules"


def _render_template(role_name: str, template_name: str, context: dict[str, Any]) -> str:
    env = jinja2.Environment(
        loader=jinja2.FileSystemLoader(str(MODULES_DIR / role_name / "templates")),
        undefined=jinja2.StrictUndefined,
        keep_trailing_newline=True,
    )
    return env.get_template(template_name).render(**context)


def _load_defaults(role_name: str) -> dict[str, Any]:
    data = yaml.safe_load((MODULES_DIR / role_name / "defaults" / "main.yml").read_text(encoding="utf-8"))
    assert isinstance(data, dict)
    return data


def test_module_role_layouts_and_yaml_parse() -> None:
    expected_files = [
        MODULES_DIR / "caddy_tls" / "defaults" / "main.yml",
        MODULES_DIR / "caddy_tls" / "tasks" / "main.yml",
        MODULES_DIR / "caddy_tls" / "templates" / "Caddyfile.j2",
        MODULES_DIR / "caddy_tls" / "templates" / "index.html.j2",
        MODULES_DIR / "caddy_tls" / "templates" / "docker-compose.yml.j2",
        MODULES_DIR / "proxy_stack" / "defaults" / "main.yml",
        MODULES_DIR / "proxy_stack" / "tasks" / "main.yml",
        MODULES_DIR / "proxy_stack" / "templates" / "config.json.j2",
        MODULES_DIR / "proxy_stack" / "templates" / "docker-compose.yml.j2",
        MODULES_DIR / "monitor" / "defaults" / "main.yml",
        MODULES_DIR / "monitor" / "files" / "health_server.py",
        MODULES_DIR / "monitor" / "tasks" / "main.yml",
        MODULES_DIR / "monitor" / "templates" / "docker-compose.yml.j2",
        MODULES_DIR / "monitor" / "templates" / "healthz.j2",
    ]
    for path in expected_files:
        assert path.is_file(), f"Missing expected role file: {path}"
        if path.suffix in (".yml", ".yaml"):
            parsed = yaml.safe_load(path.read_text(encoding="utf-8"))
            assert parsed is not None, f"Empty or invalid YAML: {path}"


def test_defaults_contract_parity() -> None:
    caddy = _load_defaults("caddy_tls")
    assert caddy["caddy_tls"] == caddy["_caddy_tls_defaults"]
    assert caddy["caddy_tls"]["image"] == "caddy:2-alpine"
    assert caddy["caddy_tls"]["container_name"] == "vps-forge-caddy"
    assert caddy["caddy_tls"]["tls_mode"] == "acme"
    assert caddy["caddy_tls"]["mode"] == "reverse_proxy"
    assert caddy["caddy_tls"]["http_port"] == 80
    assert caddy["caddy_tls"]["https_port"] == 443

    proxy = _load_defaults("proxy_stack")
    assert proxy["proxy_stack"] == proxy["_proxy_stack_defaults"]
    assert proxy["proxy_stack"]["image"] == "ghcr.io/sagernet/sing-box:v1.10.7"
    assert proxy["proxy_stack"]["container_name"] == "vps-forge-proxy"
    assert proxy["proxy_stack"]["mode"] == "standalone"
    assert proxy["proxy_stack"]["protocol"] == "vless_ws"
    assert proxy["proxy_stack"]["listen_port"] == 10443
    assert proxy["proxy_stack"]["local_socks_port"] == 10808

    mon = _load_defaults("monitor")
    assert mon["monitor"] == mon["_monitor_defaults"]
    assert mon["monitor"]["image"] == "prom/node-exporter:v1.8.2"
    assert mon["monitor"]["health_image"] == "python:3.12-alpine"
    assert mon["monitor"]["container_name"] == "vps-forge-monitor"
    assert mon["monitor"]["listen_host"] == "127.0.0.1"
    assert mon["monitor"]["port"] == 9100
    assert mon["monitor"]["health_port"] == 9101
    assert mon["monitor"]["scrape_interval_sec"] == 15


def test_site_yml_wires_all_pluggable_modules() -> None:
    playbook = yaml.safe_load((ANSIBLE_DIR / "site.yml").read_text(encoding="utf-8"))
    assert isinstance(playbook, list) and len(playbook) == 1
    roles = playbook[0]["roles"]
    by_name = {entry["role"]: entry for entry in roles}

    assert by_name["modules/caddy_tls"]["when"] == "'caddy_tls' in enabled_modules"
    assert by_name["modules/caddy_tls"]["tags"] == ["caddy_tls", "modules"]
    assert by_name["modules/proxy_stack"]["when"] == "'proxy_stack' in enabled_modules"
    assert by_name["modules/proxy_stack"]["tags"] == ["proxy_stack", "modules"]
    assert by_name["modules/monitor"]["when"] == "'monitor' in enabled_modules"
    assert by_name["modules/monitor"]["tags"] == ["monitor", "modules"]


def test_module_roles_have_check_mode_and_idempotency_guards() -> None:
    specs = [
        ("caddy_tls", "caddy_tls_prereqs", "_caddy_tls"),
        ("proxy_stack", "proxy_stack_prereqs", "_proxy_stack"),
        ("monitor", "monitor_prereqs", "_monitor"),
    ]
    for role_name, prereq_var, eff_var in specs:
        text = (MODULES_DIR / role_name / "tasks" / "main.yml").read_text(encoding="utf-8")
        assert prereq_var in text
        assert "check_mode: false" in text
        assert "changed_when: false" in text
        assert "dir_exists=1" in text
        assert "not ansible_check_mode" in text
        assert "--force-recreate" in text
        assert "module_vars" in text
        assert "combine(" in text
        assert f"{eff_var}.enabled | bool" in text


def test_core_roles_container_safe_guards() -> None:
    docker_text = (ANSIBLE_DIR / "roles" / "docker_base" / "tasks" / "main.yml").read_text(encoding="utf-8")
    assert "docker_prereqs" in docker_text
    assert "ansible_virtualization_type" in docker_text
    assert "ansible_virtualization_tech_guest" in docker_text
    assert "name: docker" in docker_text
    assert "state: started" in docker_text

    hardening_text = (ANSIBLE_DIR / "roles" / "hardening" / "tasks" / "main.yml").read_text(encoding="utf-8")
    assert "hardening_prereqs" in hardening_text
    assert "systemd_running=" in hardening_text
    assert "net_admin=" in hardening_text
    assert "ip6tables_ok=" in hardening_text
    assert "UserKnownHostsFile=/dev/null" in hardening_text
    assert "sshd_dropin_result is changed" in hardening_text
    assert "IPV6=no" in hardening_text

    hardening_tasks = yaml.safe_load(hardening_text)
    restart_task = next(t for t in hardening_tasks if t.get("name") == "重载 SSH 服务使新端口生效")
    assert "(not _hardening_is_container) or ('systemd_running=1' in hardening_prereqs.stdout_lines)" in restart_task["when"]


def test_caddy_tls_templates_matrix() -> None:
    base = _load_defaults("caddy_tls")["caddy_tls"]

    # 1. ACME with email and reverse_proxy
    cfg_acme = {
        **base,
        "domain": "relay.example.com",
        "email": "ops@example.com",
        "tls_mode": "acme",
        "mode": "reverse_proxy",
        "upstream": "127.0.0.1:10443",
    }
    out_acme = _render_template("caddy_tls", "Caddyfile.j2", {"_caddy_tls": cfg_acme})
    assert "email ops@example.com" in out_acme
    assert "relay.example.com {" in out_acme
    assert "reverse_proxy 127.0.0.1:10443" in out_acme
    assert "auto_https off" not in out_acme

    # 2. Internal TLS on custom port with masquerade
    cfg_internal = {
        **base,
        "domain": "smoke.local",
        "tls_mode": "internal",
        "mode": "masquerade",
        "https_port": 8443,
        "masquerade_root": "/var/www/masq",
    }
    out_internal = _render_template("caddy_tls", "Caddyfile.j2", {"_caddy_tls": cfg_internal})
    assert "smoke.local:8443 {" in out_internal
    assert "tls internal" in out_internal
    assert "root * /var/www/masq" in out_internal
    assert "file_server" in out_internal

    # 3. Off TLS with localhost and both mode inheriting proxy_stack.ws_path
    cfg_off = {
        **base,
        "domain": "localhost",
        "tls_mode": "off",
        "mode": "both",
        "http_port": 8080,
        "upstream": "127.0.0.1:10443",
    }
    out_off = _render_template(
        "caddy_tls",
        "Caddyfile.j2",
        {"_caddy_tls": cfg_off, "proxy_stack": {"ws_path": "/custom-ws"}},
    )
    assert "auto_https off" in out_off
    assert ":8080 {" in out_off
    assert "path /custom-ws /custom-ws/*" in out_off
    assert "reverse_proxy 127.0.0.1:10443" in out_off
    assert "file_server" in out_off

    # 4. Off TLS with custom domain
    cfg_off_domain = {**cfg_off, "domain": "plain.example.com", "mode": "reverse_proxy"}
    out_off_domain = _render_template("caddy_tls", "Caddyfile.j2", {"_caddy_tls": cfg_off_domain})
    assert "http://plain.example.com:8080 {" in out_off_domain

    # 5. index.html escapes title
    html = _render_template("caddy_tls", "index.html.j2", {"_caddy_tls": {**base, "masquerade_title": "<Edge>"}})
    assert "&lt;Edge&gt;" in html
    assert "<!DOCTYPE html>" in html

    # 6. Compose YAML valid
    compose_raw = _render_template("caddy_tls", "docker-compose.yml.j2", {"_caddy_tls": cfg_internal})
    compose = yaml.safe_load(compose_raw)
    assert compose["services"]["caddy"]["network_mode"] == "host"
    assert compose["services"]["caddy"]["environment"]["CADDY_HTTP_PORT"] == "80"
    assert compose["services"]["caddy"]["environment"]["CADDY_HTTPS_PORT"] == "8443"
    assert "/var/www/masq:/var/www/masq:ro" in compose["services"]["caddy"]["volumes"]
    assert "http://127.0.0.1:2019/metrics" in " ".join(compose["services"]["caddy"]["healthcheck"]["test"])


def test_proxy_stack_templates_matrix() -> None:
    base = _load_defaults("proxy_stack")["proxy_stack"]

    # 1. Standalone vless_ws with local_socks_port
    cfg_vless = {**base, "uuid": "11111111-1111-1111-1111-111111111111", "ws_path": "/vless-ws"}
    parsed_vless = json.loads(_render_template("proxy_stack", "config.json.j2", {"_proxy_stack": cfg_vless}))
    assert parsed_vless["inbounds"][0]["type"] == "vless"
    assert parsed_vless["inbounds"][0]["users"][0]["uuid"] == "11111111-1111-1111-1111-111111111111"
    assert parsed_vless["inbounds"][0]["transport"] == {"type": "ws", "path": "/vless-ws"}
    assert parsed_vless["inbounds"][1] == {
        "type": "socks",
        "tag": "socks-local-in",
        "listen": "127.0.0.1",
        "listen_port": 10808,
    }
    assert parsed_vless["route"]["final"] == "direct"

    # 2. Relay -> landing (M1 tls / tls_sni / tls_insecure contract) + special chars password
    cfg_relay = {
        **base,
        "mode": "relay",
        "protocol": "trojan",
        "password": 'p@ss"with\\quotes',
        "local_socks_port": None,
        "relay_target": {
            "host": "landing.example.com",
            "port": 443,
            "protocol": "vless_ws",
            "ws_path": "/ws",
            "uuid": "22222222-2222-2222-2222-222222222222",
            "tls": True,
            "tls_insecure": True,
            "tls_sni": "landing.example.com",
        },
    }
    parsed_relay = json.loads(_render_template("proxy_stack", "config.json.j2", {"_proxy_stack": cfg_relay}))
    assert len(parsed_relay["inbounds"]) == 1
    assert parsed_relay["inbounds"][0]["type"] == "trojan"
    assert parsed_relay["inbounds"][0]["users"][0]["password"] == 'p@ss"with\\quotes'
    relay_out = parsed_relay["outbounds"][0]
    assert relay_out["tag"] == "relay-out"
    assert relay_out["type"] == "vless"
    assert relay_out["tls"] == {"enabled": True, "server_name": "landing.example.com", "insecure": True}
    assert parsed_relay["route"]["final"] == "relay-out"

    # 3. Landing + shadowsocks + upstream SOCKS5 with auth
    cfg_landing_socks = {
        **base,
        "mode": "landing",
        "protocol": "shadowsocks",
        "password": "ss-secret-password",
        "upstream_proxy": {
            "type": "socks",
            "host": "203.0.113.99",
            "port": 1080,
            "username": "res_user",
            "password": "res_password",
        },
    }
    parsed_ls = json.loads(_render_template("proxy_stack", "config.json.j2", {"_proxy_stack": cfg_landing_socks}))
    assert parsed_ls["inbounds"][0]["type"] == "shadowsocks"
    assert parsed_ls["inbounds"][0]["method"] == "aes-256-gcm"
    up_out = parsed_ls["outbounds"][0]
    assert up_out == {
        "type": "socks",
        "tag": "upstream-out",
        "server": "203.0.113.99",
        "server_port": 1080,
        "version": "5",
        "username": "res_user",
        "password": "res_password",
    }
    assert parsed_ls["route"]["final"] == "upstream-out"

    # 4. Upstream HTTP without auth + trojan relay_target with tls_enabled alias
    cfg_http_up = {
        **base,
        "mode": "landing",
        "upstream_proxy": {"type": "http", "host": "198.51.100.5", "port": 3128, "username": None, "password": None},
    }
    parsed_http = json.loads(_render_template("proxy_stack", "config.json.j2", {"_proxy_stack": cfg_http_up}))
    assert parsed_http["outbounds"][0] == {
        "type": "http",
        "tag": "upstream-out",
        "server": "198.51.100.5",
        "server_port": 3128,
    }

    cfg_relay_trojan = {
        **base,
        "mode": "relay",
        "uuid": "33333333-3333-3333-3333-333333333333",
        "relay_target": {
            "host": "trojan.example.com",
            "port": 443,
            "protocol": "trojan",
            "password": "tr-secret",
            "tls_enabled": True,
            "tls_server_name": "sni.example.com",
        },
    }
    parsed_rt = json.loads(_render_template("proxy_stack", "config.json.j2", {"_proxy_stack": cfg_relay_trojan}))
    assert parsed_rt["outbounds"][0] == {
        "type": "trojan",
        "tag": "relay-out",
        "server": "trojan.example.com",
        "server_port": 443,
        "password": "tr-secret",
        "tls": {"enabled": True, "server_name": "sni.example.com"},
    }

    cfg_relay_ss = {
        **base,
        "mode": "relay",
        "uuid": "44444444-4444-4444-4444-444444444444",
        "relay_target": {
            "host": "ss.example.com",
            "port": 8388,
            "protocol": "shadowsocks",
            "password": "ss-password",
        },
    }
    parsed_rss = json.loads(_render_template("proxy_stack", "config.json.j2", {"_proxy_stack": cfg_relay_ss}))
    assert parsed_rss["outbounds"][0] == {
        "type": "shadowsocks",
        "tag": "relay-out",
        "server": "ss.example.com",
        "server_port": 8388,
        "method": "aes-256-gcm",
        "password": "ss-password",
    }

    # 5. Compose YAML valid with exec-form sing-box check healthcheck
    compose = yaml.safe_load(_render_template("proxy_stack", "docker-compose.yml.j2", {"_proxy_stack": base}))
    sb = compose["services"]["sing-box"]
    assert sb["network_mode"] == "host"
    assert sb["healthcheck"]["test"] == ["CMD", "sing-box", "check", "-c", "/etc/sing-box/config.json"]


def test_monitor_templates_matrix() -> None:
    base = _load_defaults("monitor")["monitor"]

    healthz = json.loads(
        _render_template(
            "monitor",
            "healthz.j2",
            {"_monitor": {**base, "check_containers": ["vps-forge-caddy", "vps-forge-proxy"]}},
        )
    )
    assert healthz["status"] == "ok"
    assert healthz["service"] == "vps-forge-monitor"
    assert healthz["metrics_port"] == 9100
    assert healthz["health_port"] == 9101
    assert healthz["check_containers"] == ["vps-forge-caddy", "vps-forge-proxy"]

    compose_raw = _render_template("monitor", "docker-compose.yml.j2", {"_monitor": base})
    assert ",rslave" not in compose_raw
    compose = yaml.safe_load(compose_raw)
    ne = compose["services"]["node-exporter"]
    hs = compose["services"]["health"]
    assert ne["network_mode"] == "host"
    assert "/:/host:ro" in ne["volumes"]
    assert "--web.listen-address=127.0.0.1:9100" in ne["command"]
    assert hs["image"] == "python:3.12-alpine"
    assert hs["network_mode"] == "host"
    assert "/srv/health/server.py" in hs["command"]
    assert "127.0.0.1:9101" in hs["command"]
    assert "./health:/srv/health:ro" in hs["volumes"]
    assert "/var/run/docker.sock:/var/run/docker.sock:ro" in hs["volumes"]
    assert "http://127.0.0.1:9101/healthz" in hs["healthcheck"]["test"][1]

    # 0.0.0.0 listen_host probes 127.0.0.1 in healthcheck; ::1 wraps IPv6 in brackets
    compose_any = yaml.safe_load(
        _render_template("monitor", "docker-compose.yml.j2", {"_monitor": {**base, "listen_host": "0.0.0.0"}})
    )
    assert "http://127.0.0.1:9100/metrics" in " ".join(compose_any["services"]["node-exporter"]["healthcheck"]["test"])

    compose_v6 = yaml.safe_load(
        _render_template("monitor", "docker-compose.yml.j2", {"_monitor": {**base, "listen_host": "::1"}})
    )
    assert "http://[::1]:9100/metrics" in " ".join(compose_v6["services"]["node-exporter"]["healthcheck"]["test"])


def test_monitor_ipv6_listen_host_bracketing_and_null_guards() -> None:
    base = _load_defaults("monitor")["monitor"]

    raw_any = _render_template(
        "monitor",
        "docker-compose.yml.j2",
        {"_monitor": {**base, "listen_host": "::", "port": 9100, "health_port": 9101}},
    )
    assert ":::" not in raw_any
    compose_any = yaml.safe_load(raw_any)
    assert "--web.listen-address=[::]:9100" in compose_any["services"]["node-exporter"]["command"]
    assert "[::]:9101" in compose_any["services"]["health"]["command"]
    assert "http://127.0.0.1:9100/metrics" in " ".join(compose_any["services"]["node-exporter"]["healthcheck"]["test"])

    raw_loopback = _render_template(
        "monitor",
        "docker-compose.yml.j2",
        {"_monitor": {**base, "listen_host": "::1", "port": 9200, "health_port": 9201}},
    )
    assert "::1:9200" not in raw_loopback
    assert "::1:9201" not in raw_loopback
    compose_loopback = yaml.safe_load(raw_loopback)
    assert "--web.listen-address=[::1]:9200" in compose_loopback["services"]["node-exporter"]["command"]
    assert "[::1]:9201" in compose_loopback["services"]["health"]["command"]
    assert "http://[::1]:9200/metrics" in " ".join(compose_loopback["services"]["node-exporter"]["healthcheck"]["test"])

    raw_prebracketed = _render_template(
        "monitor",
        "docker-compose.yml.j2",
        {"_monitor": {**base, "listen_host": "[::1]", "port": 9100, "health_port": 9101}},
    )
    assert "[[::1]]" not in raw_prebracketed
    compose_pre = yaml.safe_load(raw_prebracketed)
    assert "--web.listen-address=[::1]:9100" in compose_pre["services"]["node-exporter"]["command"]
    assert "[::1]:9101" in compose_pre["services"]["health"]["command"]

    healthz_null = json.loads(
        _render_template("monitor", "healthz.j2", {"_monitor": {**base, "check_containers": None}})
    )
    assert healthz_null["check_containers"] == []


def test_caddy_tls_both_mode_ws_path_precedence() -> None:
    base = _load_defaults("caddy_tls")["caddy_tls"]
    cfg_both = {**base, "domain": "edge.example.com", "tls_mode": "internal", "mode": "both", "upstream": "127.0.0.1:10443"}

    # 1. hostvars[inventory_hostname].proxy_stack.ws_path overrides proxy_stack defaults ('/ws')
    out_hv = _render_template(
        "caddy_tls",
        "Caddyfile.j2",
        {
            "_caddy_tls": cfg_both,
            "proxy_stack": {"ws_path": "/ws"},
            "inventory_hostname": "edge",
            "hostvars": {"edge": {"proxy_stack": {"ws_path": "/hv-ws"}}},
        },
    )
    assert "path /hv-ws /hv-ws/*" in out_hv

    # 2. module_vars.proxy_stack.ws_path overrides hostvars.proxy_stack and proxy_stack defaults
    out_mv = _render_template(
        "caddy_tls",
        "Caddyfile.j2",
        {
            "_caddy_tls": cfg_both,
            "proxy_stack": {"ws_path": "/ws"},
            "module_vars": {"proxy_stack": {"ws_path": "/mv-ws"}},
            "inventory_hostname": "edge",
            "hostvars": {"edge": {"proxy_stack": {"ws_path": "/hv-ws"}}},
        },
    )
    assert "path /mv-ws /mv-ws/*" in out_mv

    # 3. hostvars[inventory_hostname].module_vars.proxy_stack.ws_path beats module_vars.proxy_stack.ws_path
    out_hv_mv = _render_template(
        "caddy_tls",
        "Caddyfile.j2",
        {
            "_caddy_tls": cfg_both,
            "proxy_stack": {"ws_path": "/ws"},
            "module_vars": {"proxy_stack": {"ws_path": "/mv-ws"}},
            "inventory_hostname": "edge",
            "hostvars": {
                "edge": {
                    "proxy_stack": {"ws_path": "/hv-ws"},
                    "module_vars": {"proxy_stack": {"ws_path": "/hv-mv-ws"}},
                }
            },
        },
    )
    assert "path /hv-mv-ws /hv-mv-ws/*" in out_hv_mv

    # 4. _caddy_tls.ws_path wins highest precedence, and explicit None falls through cleanly
    out_caddy = _render_template(
        "caddy_tls",
        "Caddyfile.j2",
        {
            "_caddy_tls": {**cfg_both, "ws_path": "/caddy-ws"},
            "proxy_stack": {"ws_path": "/ws"},
            "inventory_hostname": "edge",
            "hostvars": {"edge": {"module_vars": {"proxy_stack": {"ws_path": "/hv-mv-ws"}}}},
        },
    )
    assert "path /caddy-ws /caddy-ws/*" in out_caddy

    out_null_fallback = _render_template(
        "caddy_tls",
        "Caddyfile.j2",
        {
            "_caddy_tls": {**cfg_both, "ws_path": None},
            "proxy_stack": {"ws_path": None},
            "module_vars": {"proxy_stack": {"ws_path": None}},
            "inventory_hostname": "edge",
            "hostvars": {"edge": {"proxy_stack": {"ws_path": "/hv-ws"}, "module_vars": {"proxy_stack": {"ws_path": None}}}},
        },
    )
    assert "path /hv-ws /hv-ws/*" in out_null_fallback

    html_null = _render_template("caddy_tls", "index.html.j2", {"_caddy_tls": {**base, "masquerade_title": None}})
    assert "<title>Welcome</title>" in html_null


def test_proxy_stack_explicit_null_defensive_defaults() -> None:
    base = _load_defaults("proxy_stack")["proxy_stack"]
    cfg_null = {
        **base,
        "mode": "relay",
        "protocol": "vless_ws",
        "uuid": None,
        "password": None,
        "ws_path": None,
        "ss_method": None,
        "local_socks_port": None,
        "relay_target": {
            "host": "landing.example.com",
            "port": 443,
            "protocol": "vless_ws",
            "uuid": None,
            "ws_path": None,
            "tls": None,
            "tls_enabled": None,
            "tls_insecure": None,
            "tls_sni": None,
            "tls_server_name": None,
        },
    }
    parsed = json.loads(_render_template("proxy_stack", "config.json.j2", {"_proxy_stack": cfg_null}))
    assert parsed["inbounds"][0]["users"][0]["uuid"] == ""
    assert parsed["inbounds"][0]["transport"]["path"] == "/ws"
    assert parsed["outbounds"][0]["uuid"] == ""
    assert parsed["outbounds"][0]["transport"]["path"] == "/ws"

    tasks_text = (MODULES_DIR / "proxy_stack" / "tasks" / "main.yml").read_text(encoding="utf-8")
    assert "default('', true)" in tasks_text
    assert "default({}, true)" in tasks_text


@pytest.mark.skipif(sys.platform == "win32", reason="ansible-playbook runs inside Linux / WSL2")
def test_live_ansible_syntax_and_local_check_mode(tmp_path: Path) -> None:
    ansible_playbook = Path(sys.executable).parent / "ansible-playbook"
    if not ansible_playbook.exists():
        found = shutil.which("ansible-playbook")
        assert found is not None, "ansible-playbook binary not found in venv or PATH"
        ansible_playbook = Path(found)

    inv_dir = tmp_path / "inventory"
    host_vars_dir = inv_dir / "host_vars"
    host_vars_dir.mkdir(parents=True)

    inv_file = inv_dir / "hosts.yml"
    inv_file.write_text(
        yaml.safe_dump(
            {
                "all": {
                    "vars": {
                        "admin_user": "ops",
                        "timezone": "UTC",
                        "enable_bbr": True,
                        "swap_size_mb": 2048,
                        "rollback_timeout_sec": 180,
                    },
                    "hosts": {
                        "localhost": {
                            "ansible_connection": "local",
                            "ansible_host": "127.0.0.1",
                            "ansible_port": 22,
                            "ansible_user": "root",
                            "target_ssh_port": 2222,
                            "ssh_public_key_path": "/dev/null",
                            "allow_ports": [{"port": 443, "proto": "tcp"}],
                            "enabled_modules": ["docker_base", "caddy_tls", "proxy_stack", "monitor"],
                        },
                        "disabled-node": {
                            "ansible_connection": "local",
                            "ansible_host": "127.0.0.1",
                            "ansible_port": 22,
                            "ansible_user": "root",
                            "target_ssh_port": 2222,
                            "ssh_public_key_path": "/dev/null",
                            "allow_ports": [],
                            "enabled_modules": ["caddy_tls", "proxy_stack", "monitor"],
                        },
                    },
                }
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    (host_vars_dir / "localhost.yml").write_text(
        yaml.safe_dump(
            {
                "caddy_tls": {
                    "enabled": True,
                    "domain": "smoke.local",
                    "tls_mode": "internal",
                    "mode": "both",
                    "upstream": "127.0.0.1:10443",
                },
                "proxy_stack": {
                    "enabled": True,
                    "mode": "standalone",
                    "protocol": "vless_ws",
                    "uuid": "11111111-1111-1111-1111-111111111111",
                },
                "monitor": {
                    "enabled": True,
                },
                "module_vars": {
                    "caddy_tls": {"masquerade_title": "Smoke Edge"},
                },
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    (host_vars_dir / "disabled-node.yml").write_text(
        yaml.safe_dump(
            {
                "caddy_tls": {"enabled": False},
                "proxy_stack": {"enabled": False},
                "monitor": {"enabled": False},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    env = {**os.environ, "ANSIBLE_CONFIG": str(ANSIBLE_DIR / "ansible.cfg")}
    syntax = subprocess.run(
        [str(ansible_playbook), "-i", str(inv_file), str(ANSIBLE_DIR / "site.yml"), "--syntax-check"],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert syntax.returncode == 0, f"syntax-check failed:\n{syntax.stdout}\n{syntax.stderr}"

    check_run = subprocess.run(
        [
            str(ansible_playbook),
            "-i",
            str(inv_file),
            str(ANSIBLE_DIR / "site.yml"),
            "--connection=local",
            "--check",
            "--tags",
            "caddy_tls,proxy_stack,monitor",
            "-e",
            "ansible_become=false",
        ],
        capture_output=True,
        text=True,
        env=env,
        check=False,
    )
    assert check_run.returncode == 0, f"local --check failed:\n{check_run.stdout}\n{check_run.stderr}"
    assert "failed=0" in check_run.stdout
    assert "unreachable=0" in check_run.stdout


def _load_monitor_health_server() -> Any:
    script_path = MODULES_DIR / "monitor" / "files" / "health_server.py"
    spec = importlib.util.spec_from_file_location("monitor_health_server", script_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_docker_base_handler_has_container_and_systemd_guard() -> None:
    handler_path = ANSIBLE_DIR / "roles" / "docker_base" / "handlers" / "main.yml"
    handlers = yaml.safe_load(handler_path.read_text(encoding="utf-8"))
    assert isinstance(handlers, list) and len(handlers) == 1
    restart = handlers[0]
    assert restart["name"] == "restart docker"
    assert restart["ansible.builtin.service"] == {"name": "docker", "state": "restarted"}

    when_list = restart["when"]
    assert isinstance(when_list, list) and len(when_list) >= 2

    env = jinja2.Environment(undefined=jinja2.StrictUndefined)

    def _eval_when(facts: dict[str, Any]) -> bool:
        for expr in when_list:
            if not bool(env.compile_expression(str(expr))(**facts)):
                return False
        return True

    # Real VPS host (non-container, non-check-mode) -> restarts docker
    assert _eval_when(
        {
            "ansible_check_mode": False,
            "ansible_virtualization_type": "kvm",
            "ansible_virtualization_tech_guest": [],
            "ansible_service_mgr": "systemd",
        }
    )
    # Systemd-managed container -> restarts docker
    assert _eval_when(
        {
            "ansible_check_mode": False,
            "ansible_virtualization_type": "docker",
            "ansible_virtualization_tech_guest": ["container"],
            "ansible_service_mgr": "systemd",
        }
    )
    # Non-systemd container (docker) -> safely skipped
    assert not _eval_when(
        {
            "ansible_check_mode": False,
            "ansible_virtualization_type": "docker",
            "ansible_virtualization_tech_guest": ["container"],
            "ansible_service_mgr": "service",
        }
    )
    # Container identified only via virtualization_tech_guest without systemd -> safely skipped
    assert not _eval_when(
        {
            "ansible_check_mode": False,
            "ansible_virtualization_type": "NA",
            "ansible_virtualization_tech_guest": ["container"],
            "ansible_service_mgr": "",
        }
    )
    # Check mode -> safely skipped
    assert not _eval_when(
        {
            "ansible_check_mode": True,
            "ansible_virtualization_type": "kvm",
            "ansible_virtualization_tech_guest": [],
            "ansible_service_mgr": "systemd",
        }
    )


def test_monitor_health_server_evaluate_health_and_http_endpoints(tmp_path: Path) -> None:
    hs = _load_monitor_health_server()

    assert hs.parse_listen_address("127.0.0.1:9101") == ("127.0.0.1", 9101)
    assert hs.parse_listen_address("[::1]:9101") == ("::1", 9101)
    assert hs.parse_listen_address("[::]:9101") == ("::", 9101)

    base_cfg = {
        "status": "ok",
        "service": "vps-forge-monitor",
        "metrics_port": 9100,
        "health_port": 9101,
        "scrape_interval_sec": 15,
        "check_containers": [],
    }

    # 1. Empty check_containers -> 200 ok
    code, payload = hs.evaluate_health(base_cfg)
    assert code == 200
    assert payload["status"] == "ok"
    assert payload["containers"] == {}
    assert "unhealthy_containers" not in payload

    # 2. Running/healthy, starting, and no-healthcheck containers -> 200 ok
    states: dict[str, Any] = {
        "c-healthy": (200, {"State": {"Running": True, "Status": "running", "Health": {"Status": "healthy"}}}),
        "c-starting": (200, {"State": {"Running": True, "Status": "running", "Health": {"Status": "starting"}}}),
        "c-plain": (200, {"State": {"Running": True, "Status": "running"}}),
    }
    cfg_ok = {**base_cfg, "check_containers": ["c-healthy", "c-starting", "c-plain"]}
    code, payload = hs.evaluate_health(cfg_ok, inspect_fn=lambda name: states[name])
    assert code == 200
    assert payload["status"] == "ok"
    assert payload["containers"]["c-starting"]["healthy"] is True
    assert payload["containers"]["c-plain"]["health"] == "none"

    # 3. Unhealthy, exited, paused, restarting, 404 missing, and socket error -> 503 unhealthy
    bad_cases: list[tuple[str, Any, str]] = [
        ("c-unhealthy", (200, {"State": {"Running": True, "Status": "running", "Health": {"Status": "unhealthy"}}}), "running"),
        ("c-exited", (200, {"State": {"Running": False, "Status": "exited"}}), "exited"),
        ("c-paused", (200, {"State": {"Running": True, "Paused": True, "Status": "paused"}}), "paused"),
        ("c-restarting", (200, {"State": {"Running": True, "Restarting": True, "Status": "restarting"}}), "restarting"),
        ("c-missing", (404, {"message": "No such container"}), "missing"),
    ]
    for name, resp, expected_state in bad_cases:
        c_bad, p_bad = hs.evaluate_health(
            {**base_cfg, "check_containers": ["c-healthy", name]},
            inspect_fn=lambda target, _name=name, _resp=resp: states["c-healthy"] if target == "c-healthy" else _resp,
        )
        assert c_bad == 503
        assert p_bad["status"] == "unhealthy"
        assert p_bad["unhealthy_containers"] == [name]
        assert p_bad["containers"][name]["healthy"] is False
        assert p_bad["containers"][name]["state"] == expected_state

    def _boom(_name: str) -> tuple[int, dict[str, Any]]:
        raise OSError("docker.sock unavailable")

    c_err, p_err = hs.evaluate_health({**base_cfg, "check_containers": ["vps-forge-proxy"]}, inspect_fn=_boom)
    assert c_err == 503
    assert p_err["status"] == "unhealthy"
    assert p_err["unhealthy_containers"] == ["vps-forge-proxy"]
    assert p_err["containers"]["vps-forge-proxy"]["state"] == "error"

    # 4. Live HTTP server GET/HEAD /healthz transitions 200 -> 503 immediately on container stop
    cfg_path = tmp_path / "healthz"
    cfg_path.write_text(
        json.dumps({**base_cfg, "check_containers": ["vps-forge-proxy"]}),
        encoding="utf-8",
    )
    proxy_running = {"running": True}

    def _inspect_live(_name: str) -> tuple[int, dict[str, Any]]:
        if proxy_running["running"]:
            return 200, {"State": {"Running": True, "Status": "running"}}
        return 200, {"State": {"Running": False, "Status": "exited"}}

    server = hs.create_http_server("127.0.0.1", 0, cfg_path, inspect_fn=_inspect_live)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5) as resp:
            assert resp.status == 200
            body_ok = json.loads(resp.read().decode("utf-8"))
            assert body_ok["status"] == "ok"

        head_req = urllib.request.Request(f"http://127.0.0.1:{port}/healthz", method="HEAD")
        with urllib.request.urlopen(head_req, timeout=5) as resp:
            assert resp.status == 200
            assert resp.read() == b""

        proxy_running["running"] = False

        with pytest.raises(urllib.error.HTTPError) as exc_info:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/healthz", timeout=5)
        assert exc_info.value.code == 503
        body_bad = json.loads(exc_info.value.read().decode("utf-8"))
        assert body_bad["status"] == "unhealthy"
        assert body_bad["unhealthy_containers"] == ["vps-forge-proxy"]

        head_bad = urllib.request.Request(f"http://127.0.0.1:{port}/healthz", method="HEAD")
        with pytest.raises(urllib.error.HTTPError) as head_exc:
            urllib.request.urlopen(head_bad, timeout=5)
        assert head_exc.value.code == 503

        with pytest.raises(urllib.error.HTTPError) as not_found_exc:
            urllib.request.urlopen(f"http://127.0.0.1:{port}/unknown", timeout=5)
        assert not_found_exc.value.code == 404
    finally:
        server.shutdown()
        server.server_close()
