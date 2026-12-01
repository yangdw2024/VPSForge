"""Offline unit tests for Stage 3 local container smoke-test harness."""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest
import yaml

from scripts import smoke_test

REPO_ROOT = Path(__file__).resolve().parent.parent


def _extract_docker_base_daemon_json() -> str:
    tasks_path = REPO_ROOT / "ansible" / "roles" / "docker_base" / "tasks" / "main.yml"
    tasks = yaml.safe_load(tasks_path.read_text(encoding="utf-8"))
    for task in tasks:
        copy_cfg = task.get("ansible.builtin.copy")
        if isinstance(copy_cfg, dict) and copy_cfg.get("dest") == "/etc/docker/daemon.json":
            return str(copy_cfg["content"])
    raise AssertionError("Could not find /etc/docker/daemon.json copy task in docker_base")


def test_smoke_assets_exist_and_match_role_contracts() -> None:
    """Smoke Dockerfile, entrypoint, daemon.json parity, and rollback guard exist."""
    smoke_dir = REPO_ROOT / "docker" / "smoke"
    dockerfile = (smoke_dir / "Dockerfile").read_text(encoding="utf-8")
    entrypoint = (smoke_dir / "entrypoint.sh").read_text(encoding="utf-8")
    daemon_json = (smoke_dir / "daemon.json").read_text(encoding="utf-8")
    rollback_tpl = (
        REPO_ROOT / "ansible" / "roles" / "hardening" / "templates" / "rollback.sh.j2"
    ).read_text(encoding="utf-8")

    assert "FROM ubuntu:24.04" in dockerfile
    for pkg in ("openssh-server", "docker.io", "docker-compose-v2", "ufw", "fail2ban"):
        assert pkg in dockerfile
    assert "daemon.json" in dockerfile
    assert "entrypoint.sh" in dockerfile

    assert "/usr/sbin/sshd" in entrypoint
    assert "dockerd" in entrypoint
    assert "--bip=10.202.0.1/24" in entrypoint
    assert "172.27.176.1" not in entrypoint
    assert "/etc/resolv.conf" in entrypoint
    assert "--dns=" in entrypoint
    assert "nameserver" in entrypoint

    assert daemon_json.replace("\r\n", "\n") == _extract_docker_base_daemon_json().replace(
        "\r\n", "\n"
    )

    logger_lines = [line for line in rollback_tpl.splitlines() if "logger " in line]
    assert logger_lines, "Expected logger invocation in rollback.sh.j2"
    assert all("|| true" in line for line in logger_lines)


def test_cli_help_lists_expected_options(capsys: pytest.CaptureFixture[str]) -> None:
    """smoke_test.py --help exits cleanly and documents CLI options."""
    with pytest.raises(SystemExit) as exc_info:
        smoke_test.main(["--help"])
    assert exc_info.value.code == 0
    out = capsys.readouterr().out
    assert "usage:" in out.lower()
    for flag in (
        "--keep",
        "--image-tag",
        "--container-name",
        "--timeout",
        "--build-timeout",
        "--skip-build",
    ):
        assert flag in out


def test_parse_play_recap_handles_ansi_and_multiple_hosts() -> None:
    """PLAY RECAP parser extracts ok/changed/unreachable/failed per host."""
    sample = (
        "\x1b[0;32mok: [smoke-node]\x1b[0m\n\n"
        "PLAY RECAP *********************************************************************\n"
        "\x1b[0;32msmoke-node\x1b[0m : ok=24   changed=0    unreachable=0    failed=0    skipped=4\n"
        "other-node : ok=10   changed=2    unreachable=1    failed=0\n"
    )
    recap = smoke_test.parse_play_recap(sample)
    assert recap == {
        "smoke-node": {"ok": 24, "changed": 0, "unreachable": 0, "failed": 0},
        "other-node": {"ok": 10, "changed": 2, "unreachable": 1, "failed": 0},
    }
    assert smoke_test.parse_play_recap("no recap here") == {}


def test_verify_network_unchanged_detects_mutations() -> None:
    """Host network invariant verification fails on proxy, resolv.conf, or route changes."""
    base = smoke_test.NetworkSnapshot(
        proxy_env={"HTTP_PROXY": None, "HTTPS_PROXY": None},
        resolv_conf="nameserver 172.27.176.1\n",
        ip_route=(
            "default via 172.27.176.1 dev eth0\n"
            "10.200.0.0/24 dev docker0 proto kernel scope link src 10.200.0.1 linkdown\n"
        ),
    )
    smoke_test.verify_network_unchanged(base, base)
    smoke_test.verify_network_unchanged(
        base,
        smoke_test.NetworkSnapshot(
            proxy_env=base.proxy_env,
            resolv_conf=base.resolv_conf,
            ip_route=(
                "default via 172.27.176.1 dev eth0\n"
                "10.200.0.0/24 dev docker0 proto kernel scope link src 10.200.0.1\n"
            ),
        ),
    )

    with pytest.raises(smoke_test.SmokeTestError, match="proxy"):
        smoke_test.verify_network_unchanged(
            base,
            smoke_test.NetworkSnapshot(
                proxy_env={"HTTP_PROXY": "http://127.0.0.1:7897", "HTTPS_PROXY": None},
                resolv_conf=base.resolv_conf,
                ip_route=base.ip_route,
            ),
        )

    with pytest.raises(smoke_test.SmokeTestError, match="resolv.conf"):
        smoke_test.verify_network_unchanged(
            base,
            smoke_test.NetworkSnapshot(
                proxy_env=base.proxy_env,
                resolv_conf="nameserver 8.8.8.8\n",
                ip_route=base.ip_route,
            ),
        )

    with pytest.raises(smoke_test.SmokeTestError, match="routing table"):
        smoke_test.verify_network_unchanged(
            base,
            smoke_test.NetworkSnapshot(
                proxy_env=base.proxy_env,
                resolv_conf=base.resolv_conf,
                ip_route="default via 10.0.0.1 dev eth0\n",
            ),
        )


def test_missing_docker_exits_cleanly_without_traceback(
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Missing docker binary returns exit code 1 with a clean docker error message."""
    monkeypatch.setattr(smoke_test.shutil, "which", lambda name, path=None: None)
    rc = smoke_test.main([])
    assert rc == 1
    captured = capsys.readouterr()
    assert "docker" in captured.err.lower()
    assert "Traceback" not in captured.err


def _setup_mock_workspace(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> Path:
    ws = tmp_path / "ws"
    (ws / "docker" / "smoke").mkdir(parents=True)
    (ws / "docker" / "smoke" / "Dockerfile").write_text("FROM ubuntu:24.04\n", encoding="utf-8")
    (ws / "ansible").mkdir(parents=True)
    (ws / "ansible" / "ansible.cfg").write_text("[defaults]\n", encoding="utf-8")
    monkeypatch.setattr(smoke_test, "ROOT_DIR", ws)
    monkeypatch.setattr(
        smoke_test,
        "capture_network_snapshot",
        lambda: smoke_test.NetworkSnapshot(
            proxy_env={"HTTP_PROXY": None},
            resolv_conf="nameserver 172.27.176.1\n",
            ip_route="default via 172.27.176.1 dev eth0\n",
        ),
    )
    monkeypatch.setattr(
        smoke_test.shutil,
        "which",
        lambda name, path=None: f"/usr/bin/{name}",
    )
    return ws


class _MockSmokeRunner:
    """Configurable subprocess.run stub simulating docker/ssh/vps-forge calls."""

    def __init__(
        self,
        ws: Path,
        *,
        apply1_rc: int = 0,
        apply1_ok: int = 20,
        apply2_ok: int = 20,
        apply2_changed: int = 0,
        recap_host: str = smoke_test.SMOKE_NODE_NAME,
        recap_extra_host: str | None = None,
        unhealthy: bool = False,
        doctor_unhealthy: bool = False,
        doctor_output: str | None = None,
        doctor_outputs: list[str] | None = None,
    ) -> None:
        self.ws = ws
        self.apply1_rc = apply1_rc
        self.apply1_ok = apply1_ok
        self.apply2_ok = apply2_ok
        self.apply2_changed = apply2_changed
        self.recap_host = recap_host
        self.recap_extra_host = recap_extra_host
        self.unhealthy = unhealthy
        self.doctor_unhealthy = doctor_unhealthy
        self.doctor_output = doctor_output
        self.doctor_outputs = doctor_outputs
        self.apply_calls = 0
        self.doctor_calls = 0
        self.docker_cmds: list[list[str]] = []
        self.cmd_timeouts: list[tuple[list[str], Any]] = []

    def __call__(
        self,
        cmd: list[str],
        **kwargs: Any,
    ) -> subprocess.CompletedProcess[str]:
        self.cmd_timeouts.append((cmd, kwargs.get("timeout")))
        if cmd[0] == "ssh-keygen":
            f_idx = cmd.index("-f") + 1
            priv = Path(cmd[f_idx])
            pub = Path(f"{priv}.pub")
            priv.write_text("PRIVATE\n", encoding="utf-8")
            pub.write_text("ssh-ed25519 AAAATEST smoke\n", encoding="utf-8")
            return subprocess.CompletedProcess(cmd, 0, "", "")

        if cmd[0] == "docker":
            self.docker_cmds.append(cmd)
            sub = cmd[1]
            if sub == "port":
                return subprocess.CompletedProcess(cmd, 0, "127.0.0.1:22222\n", "")
            if sub == "inspect":
                if self.unhealthy:
                    return subprocess.CompletedProcess(cmd, 1, "false\n", "unhealthy")
                return subprocess.CompletedProcess(cmd, 0, "true\n", "")
            if sub == "exec" and "python3" in cmd:
                if self.unhealthy:
                    return subprocess.CompletedProcess(cmd, 1, "", "container unhealthy\n")
                return subprocess.CompletedProcess(cmd, 0, "INNER_HEALTH_OK\n", "")
            return subprocess.CompletedProcess(cmd, 0, "OK\n", "")

        if cmd[0] == "ssh":
            return subprocess.CompletedProcess(cmd, 0, "READY\n", "")

        if len(cmd) >= 4 and cmd[1:3] == ["-m", "vps_forge.cli"]:
            action = cmd[3]
            if action == "apply":
                if "--dry-run" in cmd:
                    return subprocess.CompletedProcess(cmd, 0, "DRY_RUN_OK\n", "")
                self.apply_calls += 1
                if self.apply_calls == 1:
                    if self.apply1_rc != 0:
                        return subprocess.CompletedProcess(
                            cmd,
                            self.apply1_rc,
                            "PLAY RECAP *****\nsmoke-node : ok=1 changed=0 unreachable=0 failed=1\n",
                            "apply failed",
                        )
                    node_out = self.ws / "output" / smoke_test.SMOKE_NODE_NAME
                    node_out.mkdir(parents=True, exist_ok=True)
                    (node_out / "credentials.json").write_text(
                        json.dumps({"uuid": "smoke-uuid-1", "protocol": "vless_ws"}),
                        encoding="utf-8",
                    )
                    (node_out / "client.json").write_text("{}", encoding="utf-8")
                    (node_out / "links.txt").write_text("vless://smoke-uuid-1@127.0.0.1:443\n", encoding="utf-8")
                    (self.ws / "output" / "summary.json").write_text(
                        json.dumps({"nodes": {smoke_test.SMOKE_NODE_NAME: {"host": "127.0.0.1"}}}),
                        encoding="utf-8",
                    )
                    (self.ws / "ansible" / "inventory").mkdir(parents=True, exist_ok=True)
                    (self.ws / "ansible" / "inventory" / "hosts.yml").write_text(
                        "all: {}\n", encoding="utf-8"
                    )
                    extra_line = (
                        f"{self.recap_extra_host} : ok=1 changed=0 unreachable=0 failed=0\n"
                        if self.recap_extra_host
                        else ""
                    )
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        f"PLAY RECAP *****\n{self.recap_host} : ok={self.apply1_ok} changed=5 unreachable=0 failed=0\n{extra_line}",
                        "",
                    )
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    f"PLAY RECAP *****\n{self.recap_host} : ok={self.apply2_ok} changed={self.apply2_changed} unreachable=0 failed=0\n",
                    "",
                )
            if action == "doctor":
                self.doctor_calls += 1
                if self.doctor_outputs is not None:
                    out_idx = min(self.doctor_calls - 1, len(self.doctor_outputs) - 1)
                    return subprocess.CompletedProcess(cmd, 0, self.doctor_outputs[out_idx], "")
                if self.doctor_output is not None:
                    return subprocess.CompletedProcess(cmd, 0, self.doctor_output, "")
                if self.doctor_unhealthy:
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        "smoke-node | 1/2 (异常:1) | EGRESS",
                        "",
                    )
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    "smoke-node | 4/4 健康 | ok:1.2.3.4 / ok:1.2.3.4 | EGRESS",
                    "",
                )

        return subprocess.CompletedProcess(cmd, 0, "", "")


def test_full_smoke_workflow_and_preserves_existing_repo_state(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Happy-path smoke run cleans container and restores pre-existing config/output/inventory."""
    ws = _setup_mock_workspace(tmp_path, monkeypatch)
    user_cfg = ws / "config.yaml"
    user_cfg.write_text("# prod config\n", encoding="utf-8")
    prod_creds = ws / "output" / "prod" / "credentials.json"
    prod_creds.parent.mkdir(parents=True, exist_ok=True)
    prod_creds.write_text('{"uuid": "keep-prod"}', encoding="utf-8")
    prod_inv = ws / "ansible" / "inventory" / "hosts.yml"
    prod_inv.parent.mkdir(parents=True, exist_ok=True)
    prod_inv.write_text("prod: true\n", encoding="utf-8")

    runner = _MockSmokeRunner(ws)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner)

    rc = smoke_test.main(["--container-name", "smoke-happy"])
    assert rc == 0

    assert any(cmd[:3] == ["docker", "rm", "-fv"] and "smoke-happy" in cmd for cmd in runner.docker_cmds)
    assert user_cfg.read_text(encoding="utf-8") == "# prod config\n"
    assert prod_creds.read_text(encoding="utf-8") == '{"uuid": "keep-prod"}'
    assert prod_inv.read_text(encoding="utf-8") == "prod: true\n"
    assert not (ws / "output" / smoke_test.SMOKE_NODE_NAME).exists()


def test_midrun_failure_triggers_cleanup_and_restores_clean_repo(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Mid-run apply failure removes container and leaves clean repo without output/inventory."""
    ws = _setup_mock_workspace(tmp_path, monkeypatch)
    runner = _MockSmokeRunner(ws, apply1_rc=2)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner)

    rc = smoke_test.main(["--container-name", "smoke-fail"])
    assert rc == 1
    err = capsys.readouterr().err
    assert "Traceback" not in err
    assert any(cmd[:3] == ["docker", "rm", "-fv"] and "smoke-fail" in cmd for cmd in runner.docker_cmds)
    assert not (ws / "output").exists()
    assert not (ws / "ansible" / "inventory").exists()


def test_non_idempotent_second_apply_fails_and_cleans_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Second apply reporting changed > 0 fails idempotency check and removes container."""
    ws = _setup_mock_workspace(tmp_path, monkeypatch)
    runner = _MockSmokeRunner(ws, apply2_changed=1)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner)

    rc = smoke_test.main(["--container-name", "smoke-nonidemp"])
    assert rc == 1
    err = capsys.readouterr().err.lower()
    assert "idempotency" in err
    assert "changed" in err
    assert any(
        cmd[:3] == ["docker", "rm", "-fv"] and "smoke-nonidemp" in cmd
        for cmd in runner.docker_cmds
    )


def test_unhealthy_container_fails_and_cleans_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """Unhealthy container check fails cleanly and tears down the container."""
    ws = _setup_mock_workspace(tmp_path, monkeypatch)
    runner = _MockSmokeRunner(ws, unhealthy=True)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner)

    rc = smoke_test.main(["--container-name", "smoke-unhealthy"])
    assert rc == 1
    assert "Traceback" not in capsys.readouterr().err
    assert any(
        cmd[:3] == ["docker", "rm", "-fv"] and "smoke-unhealthy" in cmd
        for cmd in runner.docker_cmds
    )


def test_keep_flag_skips_container_removal(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """--keep preserves the smoke container after a successful run."""
    ws = _setup_mock_workspace(tmp_path, monkeypatch)
    runner = _MockSmokeRunner(ws)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner)

    rc = smoke_test.main(["--keep", "--skip-build", "--container-name", "smoke-kept"])
    assert rc == 0
    assert not any(cmd[:2] == ["docker", "build"] for cmd in runner.docker_cmds)
    assert not any(cmd[:2] == ["docker", "rm"] for cmd in runner.docker_cmds)


def test_build_timeout_default_and_cli_override(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """docker build uses 1800s default timeout and respects --build-timeout."""
    ws = _setup_mock_workspace(tmp_path, monkeypatch)
    runner = _MockSmokeRunner(ws)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner)

    assert smoke_test.main(["--container-name", "smoke-bt-default"]) == 0
    build_timeouts = [t for cmd, t in runner.cmd_timeouts if cmd[:2] == ["docker", "build"]]
    assert build_timeouts == [1800]

    runner2 = _MockSmokeRunner(ws)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner2)
    assert smoke_test.main(["--container-name", "smoke-bt-custom", "--build-timeout", "1234"]) == 0
    build_timeouts2 = [t for cmd, t in runner2.cmd_timeouts if cmd[:2] == ["docker", "build"]]
    assert build_timeouts2 == [1234]


@pytest.mark.parametrize(
    ("kwargs", "expected_err"),
    [
        ({"apply1_ok": 0}, "zero tasks"),
        ({"apply2_ok": 0}, "zero tasks"),
        ({"recap_host": "other-host"}, "missing expected host"),
        ({"recap_extra_host": "extra-host"}, "unexpected hosts"),
    ],
)
def test_recap_zero_ok_or_missing_host_fails_and_cleans_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    kwargs: dict[str, Any],
    expected_err: str,
) -> None:
    """PLAY RECAP with ok=0 or missing smoke-node fails non-zero and removes container."""
    ws = _setup_mock_workspace(tmp_path, monkeypatch)
    runner = _MockSmokeRunner(ws, **kwargs)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner)

    rc = smoke_test.main(["--container-name", "smoke-bad-recap"])
    assert rc == 1
    err = capsys.readouterr().err
    assert expected_err in err
    assert any(
        cmd[:3] == ["docker", "rm", "-fv"] and "smoke-bad-recap" in cmd
        for cmd in runner.docker_cmds
    )


def test_doctor_deep_unhealthy_and_missing_positive_health_fail_and_clean_up(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    """doctor --deep rejects unhealthy tokens and missing positive container health counts."""
    ws = _setup_mock_workspace(tmp_path, monkeypatch)

    runner_bad = _MockSmokeRunner(ws, doctor_unhealthy=True)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner_bad)
    rc_bad = smoke_test.main(["--container-name", "smoke-doc-bad"])
    assert rc_bad == 1
    assert "unhealthy state" in capsys.readouterr().err
    assert any(
        cmd[:3] == ["docker", "rm", "-fv"] and "smoke-doc-bad" in cmd
        for cmd in runner_bad.docker_cmds
    )

    runner_missing = _MockSmokeRunner(ws, doctor_output="smoke-node | - | - | ok:1.2.3.4 / ok:1.2.3.4")
    monkeypatch.setattr(smoke_test.subprocess, "run", runner_missing)
    rc_missing = smoke_test.main(["--container-name", "smoke-doc-missing"])
    assert rc_missing == 1
    assert "missing positive healthy container count" in capsys.readouterr().err
    assert any(
        cmd[:3] == ["docker", "rm", "-fv"] and "smoke-doc-missing" in cmd
        for cmd in runner_missing.docker_cmds
    )


def test_cli_env_uses_ansible_cache_plugin_vars(tmp_path: Path) -> None:
    """_cli_env sets real ANSIBLE_CACHE_PLUGIN* vars rather than dead ANSIBLE_FACT_CACHING*."""
    fact_dir = tmp_path / "facts"
    env = smoke_test._cli_env(tmp_path, fact_cache_dir=fact_dir)
    assert env["ANSIBLE_CACHE_PLUGIN"] == "jsonfile"
    assert env["ANSIBLE_CACHE_PLUGIN_CONNECTION"] == str(fact_dir)
    assert env["ANSIBLE_CACHE_PLUGIN_TIMEOUT"] == "600"
    assert "ANSIBLE_FACT_CACHING" not in env
    assert "ANSIBLE_FACT_CACHING_CONNECTION" not in env
    assert "ANSIBLE_FACT_CACHING_TIMEOUT" not in env


def test_run_cmd_streaming_popen_and_timeout_cleanup(
    capsys: pytest.CaptureFixture[str],
) -> None:
    """_run_cmd(stream_output=True) streams stdout/stderr via Popen and terminates on timeout."""
    res = smoke_test._run_cmd(
        [
            sys.executable,
            "-c",
            "import sys; sys.stdout.write('line-out\\n'); sys.stderr.write('line-err\\n')",
        ],
        timeout=15,
        stream_output=True,
    )
    assert res.returncode == 0
    assert "line-out" in res.stdout
    assert "line-err" in res.stderr
    captured = capsys.readouterr()
    assert "line-out" in captured.out
    assert "line-err" in captured.err

    with pytest.raises(subprocess.TimeoutExpired):
        smoke_test._run_cmd(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            timeout=1,
            stream_output=True,
        )


def test_entrypoint_dynamic_dns_resolution_logic(tmp_path: Path) -> None:
    """Entrypoint awk/shell DNS parser skips loopback 127.* and omits --dns if none found."""
    if shutil.which("awk") is None:
        pytest.skip("awk unavailable on native Windows")

    entrypoint = (REPO_ROOT / "docker" / "smoke" / "entrypoint.sh").read_text(encoding="utf-8")
    awk_line = next(line for line in entrypoint.splitlines() if "DIN_DNS=" in line)
    assert "/etc/resolv.conf" in awk_line

    resolv = tmp_path / "resolv.conf"
    resolv.write_text("nameserver 127.0.0.53\nnameserver 10.123.45.1\n", encoding="utf-8")
    out = subprocess.check_output(
        [
            "awk",
            "/^nameserver[[:space:]]+/ && $2 !~ /^127\\./ {print $2; exit}",
            str(resolv),
        ],
        text=True,
    ).strip()
    assert out == "10.123.45.1"

    resolv.write_text("nameserver 127.0.0.11\n", encoding="utf-8")
    out_empty = subprocess.check_output(
        [
            "awk",
            "/^nameserver[[:space:]]+/ && $2 !~ /^127\\./ {print $2; exit}",
            str(resolv),
        ],
        text=True,
    ).strip()
    assert out_empty == ""

    assert r'gsub(/\r/, "")' in awk_line
    awk_prog_match = re.search(r"awk\s+'([^']+)'", awk_line)
    assert awk_prog_match is not None, f"Could not extract awk program from: {awk_line}"
    awk_prog = awk_prog_match.group(1)
    crlf_res = subprocess.run(
        ["awk", awk_prog],
        input=b"nameserver 127.0.0.53\r\nnameserver 10.123.45.1\r\n",
        capture_output=True,
        check=True,
    )
    assert crlf_res.stdout == b"10.123.45.1\n"


@pytest.mark.parametrize(
    ("doctor_output", "expected_err"),
    [
        ("smoke-node | 4/4 健康 | -", "egress"),
        ("smoke-node | 4/4 健康 | unreachable / ok:1.2.3.4", "unhealthy state"),
        ("smoke-node | 4/4 健康 | ok:1.2.3.4 / unreachable", "unhealthy state"),
        ("smoke-node | 4/4 健康 | ok:1.2.3.4 / FAIL (timeout)", "unhealthy state"),
        ("smoke-node | 4/4 健康 | ok:1.2.3.4 / NA", "egress"),
        ("smoke-node | 0/0 | 4/4 健康 | ok:1.2.3.4 / ok:1.2.3.4", "unhealthy state"),
    ],
)
def test_verify_doctor_deep_rejects_bad_egress_and_standalone_zero_zero(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    doctor_output: str,
    expected_err: str,
) -> None:
    """_verify_doctor_deep rejects missing/unhealthy egress and standalone 0/0."""
    cfg_path = tmp_path / "smoke-config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "nodes": [
                    {
                        "name": smoke_test.SMOKE_NODE_NAME,
                        "modules": ["proxy_stack"],
                        "proxy_stack": {"enabled": True},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    monkeypatch.setattr(
        smoke_test,
        "_run_cmd",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, doctor_output, ""
        ),
    )
    with pytest.raises(smoke_test.SmokeTestError, match=expected_err):
        smoke_test._verify_doctor_deep(cfg_path, tmp_path, {})


def test_verify_doctor_deep_allows_benign_10_over_0mb_and_shim_mode(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_verify_doctor_deep allows 10/0MB (not standalone 0/0) and OK/NA only in shim mode."""
    cfg_path = tmp_path / "smoke-config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "nodes": [
                    {
                        "name": smoke_test.SMOKE_NODE_NAME,
                        "modules": ["proxy_stack"],
                        "proxy_stack": {"enabled": True},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )

    monkeypatch.setattr(
        smoke_test,
        "_run_cmd",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0],
            0,
            "smoke-node | 4/4 健康 | 10/0MB | ok:1.2.3.4 / ok:1.2.3.4",
            "",
        ),
    )
    smoke_test._verify_doctor_deep(cfg_path, tmp_path, {})

    monkeypatch.setattr(
        smoke_test,
        "_run_cmd",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0],
            0,
            "smoke-node | 4/4 健康 | OK / NA",
            "",
        ),
    )
    smoke_test._verify_doctor_deep(cfg_path, tmp_path, {}, allow_shim_target=True)
    with pytest.raises(smoke_test.SmokeTestError, match="egress"):
        smoke_test._verify_doctor_deep(cfg_path, tmp_path, {}, allow_shim_target=False)

    monkeypatch.setattr(
        smoke_test,
        "_run_cmd",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0],
            0,
            "smoke-node | 4/4 健康 | OK / FAIL (timeout)",
            "",
        ),
    )
    with pytest.raises(smoke_test.SmokeTestError, match="unhealthy state"):
        smoke_test._verify_doctor_deep(cfg_path, tmp_path, {}, allow_shim_target=True)

    wrapped_rich_table = (
        "┏━━━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━┳━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┓\n"
        "┃ 节点       ┃ SSH 端口 ┃ 容器健康 ┃ 远端出口                           ┃\n"
        "┡━━━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━╇━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━┩\n"
        "│ smoke-node │ 22       │ 4/4 健康 │ ok:142.202.240.105 /               │\n"
        "│            │          │          │ ok:142.202.240.105                 │\n"
        "└────────────┴──────────┴──────────┴────────────────────────────────────┘"
    )
    monkeypatch.setattr(
        smoke_test,
        "_run_cmd",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0],
            0,
            wrapped_rich_table,
            "",
        ),
    )
    smoke_test._verify_doctor_deep(cfg_path, tmp_path, {})


def test_validate_play_recap_rejects_extra_hosts() -> None:
    """_validate_play_recap requires exact expected host set."""
    ok_stats = {"ok": 20, "changed": 0, "unreachable": 0, "failed": 0}
    smoke_test._validate_play_recap({smoke_test.SMOKE_NODE_NAME: ok_stats}, phase="Test")
    smoke_test._validate_play_recap(
        {"target": ok_stats},
        phase="Shim",
        allow_shim_target=True,
    )

    with pytest.raises(smoke_test.SmokeTestError, match="unexpected hosts"):
        smoke_test._validate_play_recap(
            {smoke_test.SMOKE_NODE_NAME: ok_stats, "extra-node": ok_stats},
            phase="Test",
        )

    with pytest.raises(smoke_test.SmokeTestError, match="missing expected host"):
        smoke_test._validate_play_recap(
            {"target": ok_stats, "extra-node": ok_stats},
            phase="Shim",
            allow_shim_target=True,
        )


def test_makefile_lint_includes_smoke_and_health_server() -> None:
    """Makefile lint target checks vps_forge, tests, smoke_test.py, and health_server.py."""
    makefile_lines = (REPO_ROOT / "Makefile").read_text(encoding="utf-8").splitlines()
    lint_idx = next(i for i, line in enumerate(makefile_lines) if line.startswith("lint:"))
    lint_recipe = makefile_lines[lint_idx + 1]
    assert "ruff check" in lint_recipe
    for target in (
        "vps_forge",
        "tests",
        "scripts/smoke_test.py",
        "ansible/roles/modules/monitor/files/health_server.py",
    ):
        assert target in lint_recipe


def test_cli_env_overrides_narrow_columns(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """_cli_env forces COLUMNS=180 even when the parent shell exports a narrow width."""
    monkeypatch.setenv("COLUMNS", "60")
    env = smoke_test._cli_env(tmp_path)
    assert env["COLUMNS"] == "180"


def test_verify_doctor_deep_allows_na_proxy_egress_when_local_socks_port_none(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """local_socks_port=None allows EGRESS_PROXY=NA while still rejecting unreachable."""
    cfg_path = tmp_path / "smoke-config.yaml"
    cfg_path.write_text(
        yaml.safe_dump(
            {
                "nodes": [
                    {
                        "name": smoke_test.SMOKE_NODE_NAME,
                        "modules": ["proxy_stack"],
                        "proxy_stack": {"enabled": True, "local_socks_port": None},
                    }
                ]
            }
        ),
        encoding="utf-8",
    )
    assert smoke_test._config_expects_proxy_egress(cfg_path) is False

    monkeypatch.setattr(
        smoke_test,
        "_run_cmd",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, "smoke-node | 4/4 健康 | ok:1.2.3.4 / NA", ""
        ),
    )
    smoke_test._verify_doctor_deep(cfg_path, tmp_path, {})

    monkeypatch.setattr(
        smoke_test,
        "_run_cmd",
        lambda *args, **kwargs: subprocess.CompletedProcess(
            args[0], 0, "smoke-node | 4/4 健康 | ok:1.2.3.4 / unreachable", ""
        ),
    )
    with pytest.raises(smoke_test.SmokeTestError, match="unhealthy state"):
        smoke_test._verify_doctor_deep(cfg_path, tmp_path, {})


@pytest.mark.parametrize(
    ("is_real_daemon", "doctor_outputs", "expected_calls", "expected_err"),
    [
        (
            True,
            [
                "smoke-node | 4/4 健康 | unreachable / ok:1.2.3.4",
                "smoke-node | 4/4 健康 | ok:1.2.3.4 / ok:1.2.3.4",
            ],
            2,
            None,
        ),
        (
            True,
            [
                "smoke-node | 4/4 健康 | unreachable / ok:1.2.3.4",
                "smoke-node | 4/4 健康 | unreachable / ok:1.2.3.4",
            ],
            2,
            "unreachable",
        ),
        (
            True,
            ["smoke-node | 0/0 | 4/4 健康 | ok:1.2.3.4 / ok:1.2.3.4"],
            1,
            "0/0",
        ),
        (
            False,
            ["smoke-node | 4/4 健康 | unreachable / ok:1.2.3.4"],
            1,
            "unreachable",
        ),
    ],
)
def test_run_smoke_test_doctor_deep_single_retry_behavior(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    is_real_daemon: bool,
    doctor_outputs: list[str],
    expected_calls: int,
    expected_err: str | None,
) -> None:
    """run_smoke_test retries doctor --deep once only on real daemon transient unreachable."""
    ws = _setup_mock_workspace(tmp_path, monkeypatch)
    runner = _MockSmokeRunner(ws, doctor_outputs=doctor_outputs)
    monkeypatch.setattr(smoke_test.subprocess, "run", runner)
    monkeypatch.setattr(smoke_test, "check_docker_preflight", lambda: is_real_daemon)
    monkeypatch.setattr(smoke_test, "_preload_smoke_images", lambda *a, **kw: None)
    monkeypatch.setattr(smoke_test.time, "sleep", lambda _: None)
    monkeypatch.delenv("SHIM_TRACE_DIR", raising=False)

    args = smoke_test.build_parser().parse_args(
        ["--skip-build", "--container-name", "smoke-retry-test"]
    )
    if expected_err is None:
        assert smoke_test.run_smoke_test(args) == 0
    else:
        with pytest.raises(smoke_test.SmokeTestError, match=expected_err):
            smoke_test.run_smoke_test(args)
    assert runner.doctor_calls == expected_calls
