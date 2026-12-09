"""Runtime /healthz HTTP server inspecting watched Docker containers via Unix socket."""

from __future__ import annotations

import http.client
import ipaddress
import json
import signal
import socket
import sys
import threading
import urllib.parse
from collections.abc import Callable
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

DEFAULT_DOCKER_SOCKET = "/var/run/docker.sock"


class UnixHTTPConnection(http.client.HTTPConnection):
    """HTTP/1.1 client connected to a local Unix domain socket."""

    def __init__(self, socket_path: str = DEFAULT_DOCKER_SOCKET, timeout: float = 2.0) -> None:
        super().__init__("localhost", timeout=timeout)
        self.socket_path = socket_path

    def connect(self) -> None:
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(self.socket_path)
        self.sock = sock


def inspect_container_docker(
    container_name: str,
    *,
    socket_path: str = DEFAULT_DOCKER_SOCKET,
    timeout: float = 2.0,
) -> tuple[int, dict[str, Any]]:
    """Query Docker Engine API `/containers/<name>/json` over the Docker Unix socket."""
    quoted = urllib.parse.quote(container_name, safe="")
    conn = UnixHTTPConnection(socket_path=socket_path, timeout=timeout)
    try:
        conn.request("GET", f"/containers/{quoted}/json", headers={"Host": "localhost"})
        resp = conn.getresponse()
        raw = resp.read()
        data: dict[str, Any] = {}
        if raw:
            decoded = json.loads(raw.decode("utf-8", errors="replace"))
            if isinstance(decoded, dict):
                data = decoded
        return resp.status, data
    finally:
        conn.close()


def evaluate_health(
    config: dict[str, Any],
    inspect_fn: Callable[[str], tuple[int, dict[str, Any]]] | None = None,
) -> tuple[int, dict[str, Any]]:
    """Evaluate `/healthz` status and per-container runtime health."""
    inspect = inspect_fn or inspect_container_docker
    payload: dict[str, Any] = dict(config)
    raw_watched = config.get("check_containers")
    watched = [str(name) for name in raw_watched] if isinstance(raw_watched, list) else []

    containers: dict[str, dict[str, Any]] = {}
    unhealthy_containers: list[str] = []

    for name in watched:
        try:
            http_status, data = inspect(name)
        except Exception as exc:  # noqa: BLE001
            containers[name] = {
                "healthy": False,
                "running": False,
                "state": "error",
                "health": "none",
                "error": f"{type(exc).__name__}: {exc}",
            }
            unhealthy_containers.append(name)
            continue

        if http_status == 404:
            containers[name] = {
                "healthy": False,
                "running": False,
                "state": "missing",
                "health": "none",
                "http_status": 404,
            }
            unhealthy_containers.append(name)
            continue

        if http_status != 200 or not isinstance(data, dict):
            containers[name] = {
                "healthy": False,
                "running": False,
                "state": "error",
                "health": "none",
                "http_status": http_status,
            }
            unhealthy_containers.append(name)
            continue

        state = data.get("State")
        if not isinstance(state, dict):
            state = {}

        running = bool(state.get("Running", False))
        paused = bool(state.get("Paused", False))
        restarting = bool(state.get("Restarting", False))
        dead = bool(state.get("Dead", False))
        c_status = str(state.get("Status") or "unknown").lower()
        health_obj = state.get("Health")
        health_status = (
            str(health_obj.get("Status") or "none").lower()
            if isinstance(health_obj, dict)
            else "none"
        )

        healthy = (
            running
            and not paused
            and not restarting
            and not dead
            and c_status == "running"
            and health_status != "unhealthy"
        )
        entry: dict[str, Any] = {
            "healthy": healthy,
            "running": running,
            "state": c_status,
            "health": health_status,
        }
        if paused:
            entry["paused"] = True
        if restarting:
            entry["restarting"] = True
        containers[name] = entry
        if not healthy:
            unhealthy_containers.append(name)

    payload["containers"] = containers
    if unhealthy_containers:
        payload["status"] = "unhealthy"
        payload["unhealthy_containers"] = unhealthy_containers
        return 503, payload

    payload["status"] = "ok"
    return 200, payload


def parse_listen_address(raw: str) -> tuple[str, int]:
    """Parse `<host>:<port>` (supporting bracketed IPv6 like `[::1]:9101`) into `(host, port)`."""
    host_part, port_part = raw.rsplit(":", 1)
    host = host_part.strip()
    if host.startswith("[") and host.endswith("]"):
        host = host[1:-1]
    port = int(port_part)
    return host, port


def load_config(config_path: Path) -> dict[str, Any]:
    """Load JSON health configuration produced by `healthz.j2`."""
    data = json.loads(config_path.read_text(encoding="utf-8"))
    if not isinstance(data, dict):
        raise TypeError(f"Expected JSON object in {config_path}")
    return data


def create_http_server(
    listen_host: str,
    listen_port: int,
    config_path: Path,
    *,
    inspect_fn: Callable[[str], tuple[int, dict[str, Any]]] | None = None,
) -> ThreadingHTTPServer:
    """Create a ThreadingHTTPServer supporting IPv4 and IPv6 addresses."""
    is_ipv6 = False
    if listen_host not in ("", "0.0.0.0"):
        try:
            is_ipv6 = ipaddress.ip_address(listen_host).version == 6
        except ValueError:
            is_ipv6 = ":" in listen_host

    class _HealthHTTPServer(ThreadingHTTPServer):
        address_family = socket.AF_INET6 if is_ipv6 else socket.AF_INET
        allow_reuse_address = sys.platform != "win32"
        daemon_threads = True

        def server_bind(self) -> None:
            if self.address_family == socket.AF_INET6 and listen_host == "::":
                try:
                    self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0)
                except OSError:
                    pass
            super().server_bind()

    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _handle(self, *, head_only: bool) -> None:
            path = urllib.parse.urlsplit(self.path).path
            if path not in ("/healthz", "/healthz/"):
                body = json.dumps({"status": "not_found"}, separators=(",", ":")).encode("utf-8")
                self.send_response(404)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)
                return

            try:
                cfg = load_config(config_path)
            except Exception:  # noqa: BLE001
                body = json.dumps(
                    {"status": "unhealthy", "error": "config_load_failed"},
                    separators=(",", ":"),
                ).encode("utf-8")
                self.send_response(503)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.send_header("Cache-Control", "no-store")
                self.end_headers()
                if not head_only:
                    self.wfile.write(body)
                return

            code, payload = evaluate_health(cfg, inspect_fn=inspect_fn)
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.end_headers()
            if not head_only:
                self.wfile.write(body)

        def do_GET(self) -> None:
            self._handle(head_only=False)

        def do_HEAD(self) -> None:
            self._handle(head_only=True)

    return _HealthHTTPServer((listen_host, listen_port), _Handler)


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint: `server.py <listen_host:port> <healthz_json_path>`."""
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        sys.stderr.write("Usage: health_server.py <listen_host:port> <config_json_path>\n")
        return 2

    listen_host, listen_port = parse_listen_address(args[0])
    config_path = Path(args[1])
    server = create_http_server(listen_host, listen_port, config_path)
    stop_event = threading.Event()

    def _request_stop(_signum: int, _frame: Any) -> None:
        stop_event.set()

    signal.signal(signal.SIGTERM, _request_stop)
    signal.signal(signal.SIGINT, _request_stop)

    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        stop_event.wait()
    finally:
        server.shutdown()
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
