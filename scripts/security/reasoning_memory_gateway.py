#!/usr/bin/env python3
"""Loopback-only policy gateway for the binary-only Reasoning Memory daemon."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import ipaddress
import json
import logging
import os
from pathlib import Path
import socket
import stat
import subprocess
import sys
import threading
import time
from typing import Final
from urllib.parse import urlsplit


MAX_REQUEST_BYTES: Final = 64 * 1024
MAX_RESPONSE_BYTES: Final = 4 * 1024 * 1024
MAX_CONTENT_TYPE_BYTES: Final = 256
CLIENT_TIMEOUT_SECONDS: Final = 5.0
BACKEND_TIMEOUT_SECONDS: Final = 5.0
BACKEND_START_TIMEOUT_SECONDS: Final = 10.0

ALLOWED_PATHS: Final = {
    "GET": frozenset(
        {
            "/health",
            "/stats",
            "/entries",
            "/recent",
            "/search",
            "/query/theory",
        }
    ),
    "POST": frozenset({"/put", "/update"}),
}


@dataclass(frozen=True)
class GatewayConfig:
    listen_host: str = "127.0.0.1"
    listen_port: int = 8130
    backend_host: str = "127.0.0.1"
    backend_port: int = 18130
    client_timeout_seconds: float = CLIENT_TIMEOUT_SECONDS
    backend_timeout_seconds: float = BACKEND_TIMEOUT_SECONDS


class ManagedBackendError(RuntimeError):
    pass


def require_loopback(host: str, label: str) -> None:
    """Refuse configuration that could expose either side of the gateway."""
    try:
        address = ipaddress.ip_address(host)
    except ValueError as error:
        raise ValueError(f"{label} must be a literal loopback address") from error
    if not address.is_loopback:
        raise ValueError(f"{label} must be loopback, got {host!r}")


def validate_config(config: GatewayConfig) -> None:
    require_loopback(config.listen_host, "listen host")
    require_loopback(config.backend_host, "backend host")
    for label, port in (("listen port", config.listen_port), ("backend port", config.backend_port)):
        if not 0 <= port <= 65535:
            raise ValueError(f"{label} is outside 0..65535")
    for label, timeout in (
        ("client timeout", config.client_timeout_seconds),
        ("backend timeout", config.backend_timeout_seconds),
    ):
        if timeout <= 0:
            raise ValueError(f"{label} must be positive")


def safe_response_content_type(value: str | None) -> str:
    """Return a non-injectable response type or a conservative fallback."""
    if value is None or not 1 <= len(value) <= MAX_CONTENT_TYPE_BYTES:
        return "application/octet-stream"
    if any(ord(character) < 0x20 or ord(character) > 0x7E for character in value):
        return "application/octet-stream"
    return value


def remaining_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("backend deadline exceeded")
    return remaining


def response_socket(response: http.client.HTTPResponse, connection: http.client.HTTPConnection) -> socket.socket | None:
    if connection.sock is not None:
        return connection.sock
    raw = getattr(response.fp, "raw", None)
    candidate = getattr(raw, "_sock", None)
    return candidate if isinstance(candidate, socket.socket) else None


def read_backend_response(
    response: http.client.HTTPResponse,
    connection: http.client.HTTPConnection,
    deadline: float,
) -> bytes:
    """Read one bounded response under a total wall-clock deadline."""
    chunks: list[bytes] = []
    total = 0
    while total <= MAX_RESPONSE_BYTES:
        backend_socket = response_socket(response, connection)
        if backend_socket is not None:
            backend_socket.settimeout(remaining_timeout(deadline))
        chunk = response.read1(min(64 * 1024, MAX_RESPONSE_BYTES + 1 - total))
        if not chunk:
            break
        chunks.append(chunk)
        total += len(chunk)
    return b"".join(chunks)


class GatewayServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(self, config: GatewayConfig, inherited_socket: socket.socket | None = None):
        validate_config(config)
        self.gateway_config = config
        super().__init__(
            (config.listen_host, config.listen_port),
            GatewayHandler,
            bind_and_activate=inherited_socket is None,
        )
        if inherited_socket is not None:
            self.socket.close()
            self.socket = inherited_socket
            self.server_address = inherited_socket.getsockname()
            self.server_name = socket.getfqdn(self.server_address[0])
            self.server_port = self.server_address[1]

    def get_request(self) -> tuple[socket.socket, tuple[str, int]]:
        request, client_address = super().get_request()
        request.settimeout(self.gateway_config.client_timeout_seconds)
        return request, client_address


def systemd_activated_socket(config: GatewayConfig) -> socket.socket | None:
    """Adopt the one listener passed by systemd socket activation, if present."""
    listen_pid = os.environ.get("LISTEN_PID")
    listen_fds = os.environ.get("LISTEN_FDS")
    if listen_pid is None and listen_fds is None:
        return None
    if listen_pid != str(os.getpid()) or listen_fds != "1":
        raise ValueError("expected exactly one systemd-activated listener for this process")
    names = os.environ.get("LISTEN_FDNAMES")
    if names not in (None, "reasoning-memory-gateway"):
        raise ValueError("unexpected systemd listener name")
    activated = socket.socket(fileno=3)
    expected = (config.listen_host, config.listen_port)
    if activated.family != socket.AF_INET or activated.type & socket.SOCK_STREAM != socket.SOCK_STREAM:
        activated.close()
        raise ValueError("systemd listener is not an IPv4 TCP socket")
    if activated.getsockname() != expected:
        activated.close()
        raise ValueError(f"systemd listener address does not match {expected!r}")
    return activated


def validate_backend_command(command: Path) -> None:
    if not command.is_absolute():
        raise ManagedBackendError("managed backend command must be absolute")
    try:
        metadata = command.lstat()
    except FileNotFoundError as error:
        raise ManagedBackendError(f"managed backend is missing: {command}") from error
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        raise ManagedBackendError(f"managed backend must be a real regular file: {command}")
    if metadata.st_uid != os.getuid():
        raise ManagedBackendError(f"managed backend must be owned by uid {os.getuid()}: {command}")
    if metadata.st_mode & 0o022:
        raise ManagedBackendError(f"managed backend must not be group/other writable: {command}")
    if not metadata.st_mode & 0o111:
        raise ManagedBackendError(f"managed backend is not executable: {command}")


def launch_managed_backend(command: Path, config: GatewayConfig) -> subprocess.Popen[bytes]:
    validate_backend_command(command)
    environment = os.environ.copy()
    environment["PORT"] = str(config.backend_port)
    environment.setdefault("RUST_LOG", "info")
    try:
        return subprocess.Popen(
            [os.fspath(command)],
            stdin=subprocess.DEVNULL,
            env=environment,
            close_fds=True,
        )
    except OSError as error:
        raise ManagedBackendError(f"failed to launch managed backend: {error.strerror}") from error


def wait_for_managed_backend(
    process: subprocess.Popen[bytes],
    config: GatewayConfig,
    timeout_seconds: float = BACKEND_START_TIMEOUT_SECONDS,
) -> None:
    deadline = time.monotonic() + timeout_seconds
    while time.monotonic() < deadline:
        status = process.poll()
        if status is not None:
            raise ManagedBackendError(f"managed backend exited during startup with status {status}")
        try:
            connection = socket.create_connection(
                (config.backend_host, config.backend_port),
                timeout=min(0.2, config.backend_timeout_seconds),
            )
        except OSError:
            time.sleep(0.05)
            continue
        connection.close()
        return
    raise ManagedBackendError(f"managed backend was not ready within {timeout_seconds:.1f} seconds")


def stop_managed_backend(process: subprocess.Popen[bytes]) -> None:
    if process.poll() is not None:
        return
    process.terminate()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=2)


def serve_with_managed_backend(
    server: GatewayServer,
    process: subprocess.Popen[bytes],
) -> int:
    serving = threading.Thread(target=server.serve_forever, kwargs={"poll_interval": 0.25}, daemon=True)
    serving.start()
    try:
        status = process.wait()
        logging.error("managed backend exited with status %d", status)
        return 1
    except KeyboardInterrupt:
        return 0
    finally:
        server.shutdown()
        serving.join(timeout=2)
        server.server_close()
        stop_managed_backend(process)


class GatewayHandler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "reasoning-memory-gateway/1"
    sys_version = ""

    @property
    def config(self) -> GatewayConfig:
        return self.server.gateway_config  # type: ignore[attr-defined, no-any-return]

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._proxy("GET")

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._proxy("POST")

    def do_OPTIONS(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler contract
        self._error(403, "cross-origin access is disabled")

    def _proxy(self, method: str) -> None:
        if not self._host_is_local():
            self._error(421, "request host is not local")
            return
        if self._is_browser_cross_origin():
            self._error(403, "cross-origin access is disabled")
            return

        target = urlsplit(self.path)
        if target.scheme or target.netloc or target.fragment:
            self._error(400, "absolute or fragmented request target refused")
            return
        if target.path not in ALLOWED_PATHS.get(method, frozenset()):
            self._error(404, "endpoint is not allowlisted")
            return

        content_type = self.headers.get("Content-Type")
        if content_type is not None and safe_response_content_type(content_type) != content_type:
            self._error(400, "invalid content-type header")
            return

        try:
            body = self._read_body(method)
        except socket.timeout:
            self._error(408, "client request timed out")
            return
        if body is None:
            return

        headers = {
            "Accept": self.headers.get("Accept", "*/*"),
            "Connection": "close",
            "Host": f"{self.config.backend_host}:{self.config.backend_port}",
        }
        if content_type:
            headers["Content-Type"] = content_type

        connection = http.client.HTTPConnection(
            self.config.backend_host,
            self.config.backend_port,
            timeout=self.config.backend_timeout_seconds,
        )
        deadline = time.monotonic() + self.config.backend_timeout_seconds
        try:
            connection.request(method, self.path, body=body or None, headers=headers)
            if connection.sock is not None:
                connection.sock.settimeout(remaining_timeout(deadline))
            response = connection.getresponse()
            response_body = read_backend_response(response, connection, deadline)
            if len(response_body) > MAX_RESPONSE_BYTES:
                self._error(502, "backend response exceeds policy limit")
                return
            response_type = safe_response_content_type(response.getheader("Content-Type"))
            self.send_response_only(response.status)
            self.send_header("Content-Type", response_type)
            self.send_header("Content-Length", str(len(response_body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(response_body)
        except (OSError, http.client.HTTPException, socket.timeout):
            self._error(502, "reasoning-memory backend unavailable")
        finally:
            connection.close()
            self.close_connection = True

    def _host_is_local(self) -> bool:
        values = self.headers.get_all("Host", failobj=[])
        if len(values) != 1:
            return False
        listen_port = self.server.server_address[1]
        allowed = {
            self.config.listen_host,
            f"{self.config.listen_host}:{listen_port}",
            "localhost",
            f"localhost:{listen_port}",
        }
        return values[0].strip().lower() in allowed

    def _is_browser_cross_origin(self) -> bool:
        if self.headers.get("Origin") is not None:
            return True
        fetch_sites = self.headers.get_all("Sec-Fetch-Site", failobj=[])
        if len(fetch_sites) > 1:
            return True
        return bool(fetch_sites and fetch_sites[0].strip().lower() not in {"none", "same-origin"})

    def _read_body(self, method: str) -> bytes | None:
        if self.headers.get("Transfer-Encoding") is not None:
            self._error(400, "transfer-encoding is not accepted")
            return None
        lengths = self.headers.get_all("Content-Length", failobj=[])
        if len(lengths) > 1:
            self._error(400, "multiple content-length headers refused")
            return None
        try:
            length = int(lengths[0]) if lengths else 0
        except ValueError:
            self._error(400, "invalid content-length")
            return None
        if length < 0 or length > MAX_REQUEST_BYTES:
            self._error(413, "request body exceeds policy limit")
            return None
        if method == "GET" and length:
            self._error(400, "GET request body refused")
            return None
        body = self.rfile.read(length)
        if len(body) != length:
            self._error(400, "request body ended early")
            return None
        return body

    def _error(self, status: int, message: str) -> None:
        payload = json.dumps({"error": message}, separators=(",", ":")).encode("utf-8")
        self.send_response_only(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(payload)
        self.close_connection = True

    def log_message(self, message_format: str, *args: object) -> None:
        logging.info("client=%s %s", self.client_address[0], message_format % args)


def parse_args(argv: list[str] | None = None) -> tuple[GatewayConfig, Path | None]:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--listen-host", default="127.0.0.1")
    parser.add_argument("--listen-port", type=int, default=8130)
    parser.add_argument("--backend-host", default="127.0.0.1")
    parser.add_argument("--backend-port", type=int, default=18130)
    parser.add_argument("--client-timeout", type=float, default=CLIENT_TIMEOUT_SECONDS)
    parser.add_argument("--backend-timeout", type=float, default=BACKEND_TIMEOUT_SECONDS)
    parser.add_argument("--backend-command", type=Path)
    args = parser.parse_args(argv)
    return (
        GatewayConfig(
            listen_host=args.listen_host,
            listen_port=args.listen_port,
            backend_host=args.backend_host,
            backend_port=args.backend_port,
            client_timeout_seconds=args.client_timeout,
            backend_timeout_seconds=args.backend_timeout,
        ),
        args.backend_command,
    )


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    try:
        config, backend_command = parse_args(argv)
        server = GatewayServer(config, systemd_activated_socket(config))
    except (OSError, ValueError) as error:
        print(f"reasoning-memory-gateway: {error}", file=sys.stderr)
        return 2

    if backend_command is not None:
        process: subprocess.Popen[bytes] | None = None
        try:
            process = launch_managed_backend(backend_command, config)
            wait_for_managed_backend(process, config)
        except ManagedBackendError as error:
            server.server_close()
            if process is not None:
                stop_managed_backend(process)
            print(f"reasoning-memory-gateway: {error}", file=sys.stderr)
            return 1
        logging.info("isolated backend ready on %s:%d", config.backend_host, config.backend_port)
        logging.info("gateway ready on %s:%d", *server.server_address)
        return serve_with_managed_backend(server, process)

    logging.info("gateway ready on %s:%d", *server.server_address)
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
