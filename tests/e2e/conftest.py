"""Shared pytest fixtures, markers, shims, and safety guards for E2E tests."""

from __future__ import annotations

import os
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

_E2E_DIR = str(Path(__file__).resolve().parent)
if _E2E_DIR not in sys.path:
    sys.path.insert(0, _E2E_DIR)

import pytest
from e2e_support import (
    COPY_DIRS,
    COPY_FILES,
    PROXY_ENV_KEYS,
    REPO_ROOT,
    IsolatedWorkspace,
    LiveDockerTarget,
    ShimBin,
    _ignore_copy,
    _write_executable,
    launch_live_docker_target,
)


def pytest_configure(config: pytest.Config) -> None:
    """Register custom E2E markers."""
    config.addinivalue_line(
        "markers",
        "posix_only: requires POSIX/WSL2 runtime (skipped on native Windows)",
    )
    config.addinivalue_line(
        "markers",
        "windows_only: requires native Windows runtime (skipped on POSIX)",
    )
    config.addinivalue_line(
        "markers",
        "live_docker: requires a reachable Docker daemon (or VPS_FORGE_RUN_LIVE_E2E=1)",
    )
    config.addinivalue_line(
        "markers",
        "wsl2: requires WSL2 runtime",
    )


def _docker_available() -> bool:
    if sys.platform == "win32":
        return False
    if shutil.which("docker") is None:
        return False
    try:
        proc = subprocess.run(
            ["docker", "info"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        return proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def _is_wsl2() -> bool:
    if sys.platform == "win32":
        return False
    return Path("/proc/sys/fs/binfmt_misc/WSLInterop").exists() or (
        "microsoft" in os.uname().release.lower()
    )


def pytest_collection_modifyitems(
    config: pytest.Config,
    items: list[pytest.Item],
) -> None:
    """Apply platform and live-daemon skip rules without hiding unimplemented offline tests."""
    force_live = os.environ.get("VPS_FORGE_RUN_LIVE_E2E") == "1"
    has_docker = force_live or _docker_available()
    on_win32 = sys.platform == "win32"
    in_wsl2 = _is_wsl2()

    for item in items:
        if item.get_closest_marker("posix_only") and on_win32:
            item.add_marker(
                pytest.mark.skip(reason="POSIX/WSL2 required for apply/make/SSH-shim execution")
            )
        if item.get_closest_marker("windows_only") and not on_win32:
            item.add_marker(
                pytest.mark.skip(reason="Native Windows required for win32 interception test")
            )
        if item.get_closest_marker("live_docker") and not has_docker:
            item.add_marker(
                pytest.mark.skip(
                    reason="Docker daemon unavailable (set VPS_FORGE_RUN_LIVE_E2E=1 to require)"
                )
            )
        if item.get_closest_marker("wsl2") and not in_wsl2:
            item.add_marker(pytest.mark.skip(reason="WSL2 runtime required"))


@pytest.fixture(scope="session", autouse=True)
def repo_and_network_guard() -> Iterator[None]:
    """Verify real repo artifacts and host proxy environment remain untouched."""
    protected_paths = (
        REPO_ROOT / "config.yaml",
        REPO_ROOT / "ansible" / "inventory",
        REPO_ROOT / "output",
        REPO_ROOT / "dist",
    )
    pre_existing = {p: p.exists() for p in protected_paths}
    pre_proxy = {k: os.environ.get(k) for k in PROXY_ENV_KEYS}

    yield

    post_proxy = {k: os.environ.get(k) for k in PROXY_ENV_KEYS}
    assert post_proxy == pre_proxy, (
        f"Host proxy env vars mutated during test session: {pre_proxy} -> {post_proxy}"
    )
    for path, existed_before in pre_existing.items():
        if not existed_before:
            assert not path.exists(), (
                f"Test leaked runtime artifact into real repo: {path}"
            )


@pytest.fixture
def isolated_workspace(tmp_path: Path) -> IsolatedWorkspace:
    """Create an isolated copy of the repository inside tmp_path."""
    ws = tmp_path / "ws"
    ws.mkdir(parents=True, exist_ok=True)
    home = tmp_path / "home"
    home.mkdir(parents=True, exist_ok=True)
    keys_dir = tmp_path / "keys"
    keys_dir.mkdir(parents=True, exist_ok=True)

    for dirname in COPY_DIRS:
        src = REPO_ROOT / dirname
        if src.exists():
            shutil.copytree(src, ws / dirname, ignore=_ignore_copy)

    for filename in COPY_FILES:
        src = REPO_ROOT / filename
        if src.exists():
            shutil.copy2(src, ws / filename)

    priv = keys_dir / "id_ed25519"
    pub = keys_dir / "id_ed25519.pub"
    priv.write_text("PRIVATE_KEY_DEFAULT\n", encoding="utf-8")
    pub.write_text(
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAItest default@vps-forge\n",
        encoding="utf-8",
    )
    os.chmod(priv, 0o600)
    os.chmod(pub, 0o644)

    orig_home = Path.home()
    env = os.environ.copy()
    venv_bin = str(Path(sys.executable).parent)
    cur_path = env.get("PATH", "")
    if venv_bin and venv_bin not in cur_path.split(os.pathsep):
        env["PATH"] = f"{cur_path}{os.pathsep}{venv_bin}" if cur_path else venv_bin
    existing_pp = env.get("PYTHONPATH")
    env["PYTHONPATH"] = f"{ws}{os.pathsep}{existing_pp}" if existing_pp else str(ws)
    if "ANSIBLE_COLLECTIONS_PATH" not in env and "ANSIBLE_COLLECTIONS_PATHS" not in env:
        user_collections = orig_home / ".ansible" / "collections"
        if user_collections.exists():
            env["ANSIBLE_COLLECTIONS_PATH"] = str(user_collections)
    env["HOME"] = str(home)
    env["USERPROFILE"] = str(home)
    env["COLUMNS"] = "180"
    env["NO_COLOR"] = "1"
    env["ANSIBLE_CONFIG"] = str(ws / "ansible" / "ansible.cfg")
    env["ANSIBLE_SSH_ARGS"] = "-o ControlMaster=no"

    return IsolatedWorkspace(
        root=ws,
        home=home,
        keys_dir=keys_dir,
        tmp_path=tmp_path,
        priv_key=priv,
        pub_key=pub,
        env=env,
    )


@pytest.fixture
def shim_bin(isolated_workspace: IsolatedWorkspace) -> Iterator[ShimBin]:
    """Install offline ansible-playbook, ssh, and vps-forge shims on isolated_workspace PATH."""
    bin_dir = isolated_workspace.tmp_path / "shim_bin"
    trace_dir = isolated_workspace.tmp_path / "shim_traces"
    bin_dir.mkdir(parents=True, exist_ok=True)
    trace_dir.mkdir(parents=True, exist_ok=True)

    ansible_script = f"""#!{sys.executable}
import json
import os
import sys
from pathlib import Path

trace_dir = Path(os.environ["SHIM_TRACE_DIR"])
trace_dir.mkdir(parents=True, exist_ok=True)
count_file = trace_dir / "ansible_count.txt"
call_idx = int(count_file.read_text(encoding="utf-8")) + 1 if count_file.exists() else 1
count_file.write_text(str(call_idx), encoding="utf-8")

argv = sys.argv[1:]
inv_path = None
for i, arg in enumerate(argv):
    if arg in ("-i", "--inventory") and i + 1 < len(argv):
        inv_path = Path(argv[i + 1])
        break

hosts_text = inv_path.read_text(encoding="utf-8") if inv_path and inv_path.is_file() else ""
host_vars = {{}}
if inv_path:
    hv_dir = inv_path.parent / "host_vars"
    if hv_dir.is_dir():
        for f in sorted(hv_dir.glob("*.yml")):
            host_vars[f.name] = f.read_text(encoding="utf-8")

record = {{
    "call": call_idx,
    "cwd": os.getcwd(),
    "argv": argv,
    "ansible_config": os.environ.get("ANSIBLE_CONFIG"),
    "inventory_path": str(inv_path) if inv_path else None,
    "hosts_yml": hosts_text,
    "host_vars": host_vars,
}}
with (trace_dir / "ansible_calls.jsonl").open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\\n")

rc = int(os.environ.get("SHIM_ANSIBLE_RC", "0"))
fail_on = os.environ.get("SHIM_ANSIBLE_FAIL_ON_CALL")
if fail_on and str(call_idx) == fail_on:
    rc = int(os.environ.get("SHIM_ANSIBLE_FAIL_RC", "2"))

changed_val = 1 if call_idx == 1 else 0
if call_idx >= 2 and os.environ.get("SHIM_ANSIBLE_SECOND_CHANGED") == "1":
    changed_val = 1

print("PLAY RECAP *********************************************************************")
print(f"target : ok=5 changed={{changed_val}} unreachable=0 failed={{1 if rc != 0 else 0}}")
raise SystemExit(rc)
"""

    ssh_script = f"""#!{sys.executable}
import json
import os
import sys
from pathlib import Path

trace_dir = Path(os.environ["SHIM_TRACE_DIR"])
trace_dir.mkdir(parents=True, exist_ok=True)
count_file = trace_dir / "ssh_count.txt"
call_idx = int(count_file.read_text(encoding="utf-8")) + 1 if count_file.exists() else 1
count_file.write_text(str(call_idx), encoding="utf-8")

argv = sys.argv[1:]
user_host = ""
port = ""
remote_script = ""
skip_next = False
for i, arg in enumerate(argv):
    if skip_next:
        skip_next = False
        continue
    if arg in ("-o", "-i", "-p"):
        if arg == "-p" and i + 1 < len(argv):
            port = argv[i + 1]
        skip_next = True
        continue
    if not user_host:
        user_host = arg
    elif not remote_script:
        remote_script = arg

record = {{
    "call": call_idx,
    "argv": argv,
    "user_host": user_host,
    "port": port,
    "remote_script": remote_script,
}}
with (trace_dir / "ssh_calls.jsonl").open("a", encoding="utf-8") as fh:
    fh.write(json.dumps(record) + "\\n")

scenario = os.environ.get("SHIM_SSH_SCENARIO", "healthy")
scenarios_json = os.environ.get("SHIM_SSH_SCENARIOS_JSON")
if scenarios_json:
    mapping = json.loads(scenarios_json)
    user = user_host.split("@", 1)[0] if "@" in user_host else ""
    host = user_host.split("@", 1)[1] if "@" in user_host else user_host
    scenario = (
        mapping.get(str(call_idx))
        or mapping.get(user_host)
        or mapping.get(user)
        or mapping.get(host)
        or mapping.get("default")
        or scenario
    )

if isinstance(scenario, dict):
    if scenario.get("sleep_sec"):
        import time
        time.sleep(float(scenario["sleep_sec"]))
    if scenario.get("stdout"):
        sys.stdout.write(scenario["stdout"])
    if scenario.get("stderr"):
        sys.stderr.write(scenario["stderr"])
    raise SystemExit(int(scenario.get("rc", 0)))

if scenario == "fail":
    sys.stderr.write("ssh: connect to host timed out\\n")
    raise SystemExit(255)

if scenario == "unhealthy_container":
    print("SSH_PORTS=2222")
    print("UFW_STATUS=active")
    print("UFW_RULES=2222/tcp(ALLOW),80/tcp(ALLOW),443/tcp(ALLOW)")
    print("BBR=bbr/fq")
    print("FAIL2BAN=active")
    print("DOCKER=active")
    print("MEM=700MB/1024MB")
    print("DISK=12G/20G(60%)")
    print("CONTAINERS_RUNNING=1")
    print("CONTAINERS_TOTAL=2")
    print("CONTAINERS_UNHEALTHY=1")
    print("CONTAINER_DETAILS=vps-forge-caddy:running(healthy),vps-forge-proxy:exited(unhealthy)")
    print("EGRESS_DIRECT=OK")
    print("EGRESS_PROXY=FAIL (socks unreachable)")
    raise SystemExit(0)

if scenario == "egress_proxy_fail":
    print("SSH_PORTS=2222")
    print("UFW_STATUS=active")
    print("UFW_RULES=2222/tcp(ALLOW),443/tcp(ALLOW)")
    print("BBR=bbr/fq")
    print("FAIL2BAN=active")
    print("DOCKER=active")
    print("MEM=700MB/1024MB")
    print("DISK=12G/20G(60%)")
    print("CONTAINERS_RUNNING=2")
    print("CONTAINERS_TOTAL=2")
    print("CONTAINERS_UNHEALTHY=0")
    print("CONTAINER_DETAILS=vps-forge-caddy:running(healthy),vps-forge-proxy:running(healthy)")
    print("EGRESS_DIRECT=OK")
    print("EGRESS_PROXY=FAIL (timeout)")
    raise SystemExit(0)

if scenario == "partial_malformed":
    print("MALFORMED_LINE_WITHOUT_EQUALS")
    print("")
    print("SSH_PORTS=2222")
    print("UFW_RULES=2222/tcp(ALLOW)=extra_eq")
    print("BBR=bbr/fq")
    raise SystemExit(0)

if scenario == "non_proxy":
    print("SSH_PORTS=2222")
    print("UFW_STATUS=active")
    print("UFW_RULES=2222/tcp(ALLOW)")
    print("BBR=bbr/fq")
    print("FAIL2BAN=active")
    print("DOCKER=active")
    print("MEM=750MB/980MB")
    print("DISK=18G/25G(28%)")
    print("CONTAINERS_RUNNING=0")
    print("CONTAINERS_TOTAL=0")
    print("CONTAINERS_UNHEALTHY=0")
    print("CONTAINER_DETAILS=none")
    print("EGRESS_DIRECT=OK")
    print("EGRESS_PROXY=NA")
    raise SystemExit(0)

# Default: healthy
has_socks_probe = (
    "socks" in remote_script.lower()
    or "10808" in remote_script
    or "10809" in remote_script
    or "EGRESS_PROXY" in remote_script
)
egress_proxy = os.environ.get(
    "SHIM_SSH_EGRESS_PROXY",
    "OK" if has_socks_probe and "EGRESS_PROXY=NA" not in remote_script else "NA",
)
print("SSH_PORTS=2222")
print("UFW_STATUS=active")
print("UFW_RULES=2222/tcp(ALLOW),80/tcp(ALLOW),443/tcp(ALLOW)")
print("BBR=bbr/fq")
print("FAIL2BAN=active")
print("DOCKER=active")
print("MEM=750MB/980MB")
print("DISK=18G/25G(28%)")
print("CONTAINERS_RUNNING=3")
print("CONTAINERS_TOTAL=3")
print("CONTAINERS_UNHEALTHY=0")
print("CONTAINER_DETAILS=vps-forge-caddy:running(healthy),vps-forge-proxy:running(healthy),vps-forge-monitor:running(healthy)")
print("EGRESS_DIRECT=OK")
print(f"EGRESS_PROXY={{egress_proxy}}")
raise SystemExit(0)
"""

    vps_forge_script = f"""#!{sys.executable}
import sys
from vps_forge.cli import app

if __name__ == "__main__":
    sys.exit(app())
"""

    _write_executable(bin_dir / "ansible-playbook", ansible_script)
    _write_executable(bin_dir / "ssh", ssh_script)
    _write_executable(bin_dir / "vps-forge", vps_forge_script)

    orig_path = isolated_workspace.env.get("PATH", "")
    isolated_workspace.env["PATH"] = f"{bin_dir}{os.pathsep}{orig_path}"

    shim = ShimBin(
        bin_dir=bin_dir,
        trace_dir=trace_dir,
        env_overrides={"SHIM_TRACE_DIR": str(trace_dir)},
    )
    isolated_workspace.shim = shim
    try:
        yield shim
    finally:
        shim.close()


@pytest.fixture
def live_docker_target(isolated_workspace: IsolatedWorkspace) -> Iterator[LiveDockerTarget]:
    """Provide an ephemeral Ubuntu+SSH+DinD target container torn down in finally."""
    with launch_live_docker_target(isolated_workspace) as target:
        yield target
