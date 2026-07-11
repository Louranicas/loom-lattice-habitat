from __future__ import annotations

import http.client
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import socket
import sys
import tempfile
import threading
import time
import unittest


SECURITY_DIR = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(SECURITY_DIR))

import reasoning_memory_gateway as gateway  # noqa: E402


class BackendHandler(BaseHTTPRequestHandler):
    hits = 0
    trickle_delay = 0.0

    def do_GET(self) -> None:  # noqa: N802
        type(self).hits += 1
        body = b'[{"content":"private"}]'
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if type(self).trickle_delay:
            for byte in body:
                try:
                    self.wfile.write(bytes([byte]))
                    self.wfile.flush()
                except OSError:
                    break
                time.sleep(type(self).trickle_delay)
        else:
            self.wfile.write(body)

    def do_POST(self) -> None:  # noqa: N802
        type(self).hits += 1
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, _format: str, *_args: object) -> None:
        return


class RunningServer:
    def __init__(self, server: ThreadingHTTPServer):
        self.server = server
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)

    def __enter__(self) -> ThreadingHTTPServer:
        self.thread.start()
        return self.server

    def __exit__(self, *_args: object) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=2)


class GatewayTests(unittest.TestCase):
    def setUp(self) -> None:
        BackendHandler.hits = 0
        BackendHandler.trickle_delay = 0.0
        self.backend = ThreadingHTTPServer(("127.0.0.1", 0), BackendHandler)
        backend_port = self.backend.server_address[1]
        config = gateway.GatewayConfig(listen_port=0, backend_port=backend_port)
        self.frontend = gateway.GatewayServer(config)

    def tearDown(self) -> None:
        self.frontend.server_close()
        self.backend.server_close()

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        port = self.frontend.server_address[1]
        connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
        connection.request(method, path, body=body, headers=headers or {})
        response = connection.getresponse()
        payload = response.read()
        result = response.status, response.getheaders(), payload
        connection.close()
        return result

    def test_get_is_proxied_but_backend_cors_is_stripped(self) -> None:
        with RunningServer(self.backend), RunningServer(self.frontend):
            status, headers, body = self.request("GET", "/entries")
        self.assertEqual(status, 200)
        self.assertEqual(body, b'[{"content":"private"}]')
        self.assertNotIn("access-control-allow-origin", {name.lower() for name, _ in headers})
        self.assertEqual(BackendHandler.hits, 1)

    def test_cross_origin_request_is_refused_before_backend(self) -> None:
        with RunningServer(self.backend), RunningServer(self.frontend):
            status, _, _ = self.request("GET", "/entries", headers={"Origin": "https://attacker.invalid"})
        self.assertEqual(status, 403)
        self.assertEqual(BackendHandler.hits, 0)

    def test_cross_site_fetch_metadata_is_refused(self) -> None:
        with RunningServer(self.backend), RunningServer(self.frontend):
            status, _, _ = self.request("GET", "/entries", headers={"Sec-Fetch-Site": "cross-site"})
        self.assertEqual(status, 403)
        self.assertEqual(BackendHandler.hits, 0)

    def test_dns_rebinding_host_is_refused(self) -> None:
        port = self.frontend.server_address[1]
        with RunningServer(self.backend), RunningServer(self.frontend):
            connection = http.client.HTTPConnection("127.0.0.1", port, timeout=2)
            connection.putrequest("GET", "/entries", skip_host=True)
            connection.putheader("Host", "attacker.invalid")
            connection.endheaders()
            response = connection.getresponse()
            status = response.status
            response.read()
            connection.close()
        self.assertEqual(status, 421)
        self.assertEqual(BackendHandler.hits, 0)

    def test_non_allowlisted_endpoint_is_refused(self) -> None:
        with RunningServer(self.backend), RunningServer(self.frontend):
            status, _, _ = self.request("GET", "/admin")
        self.assertEqual(status, 404)
        self.assertEqual(BackendHandler.hits, 0)

    def test_response_content_type_refuses_header_injection(self) -> None:
        self.assertEqual(
            gateway.safe_response_content_type("application/json\r\nX-Injected: yes"),
            "application/octet-stream",
        )
        self.assertEqual(gateway.safe_response_content_type("application/json"), "application/json")

    def test_folded_request_content_type_is_refused_before_backend(self) -> None:
        port = self.frontend.server_address[1]
        with RunningServer(self.backend), RunningServer(self.frontend):
            connection = socket.create_connection(("127.0.0.1", port), timeout=2)
            connection.sendall(
                b"POST /put HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: 0\r\n"
                b"Content-Type: text/plain\r\n X-Injected: yes\r\n\r\n"
            )
            response = connection.recv(4096)
            connection.close()
        self.assertIn(b" 400 ", response)
        self.assertEqual(BackendHandler.hits, 0)

    def test_stalled_request_body_hits_client_deadline(self) -> None:
        backend_port = self.backend.server_address[1]
        frontend = gateway.GatewayServer(
            gateway.GatewayConfig(
                listen_port=0,
                backend_port=backend_port,
                client_timeout_seconds=0.1,
            )
        )
        with RunningServer(frontend):
            connection = socket.create_connection(frontend.server_address, timeout=1)
            connection.sendall(
                b"POST /put HTTP/1.1\r\n"
                b"Host: 127.0.0.1\r\n"
                b"Content-Length: 10\r\n\r\n"
                b"x"
            )
            response = connection.recv(4096)
            connection.close()
        self.assertIn(b" 408 ", response)

    def test_trickling_backend_hits_total_deadline(self) -> None:
        BackendHandler.trickle_delay = 0.05
        backend_port = self.backend.server_address[1]
        frontend = gateway.GatewayServer(
            gateway.GatewayConfig(
                listen_port=0,
                backend_port=backend_port,
                backend_timeout_seconds=0.1,
            )
        )
        started = time.monotonic()
        with RunningServer(self.backend), RunningServer(frontend):
            status, _, _ = self.request_from(frontend, "GET", "/entries")
        elapsed = time.monotonic() - started
        self.assertEqual(status, 502)
        self.assertLess(elapsed, 1.0)

    def test_local_tsv_write_remains_compatible(self) -> None:
        body = b"key\tvalue\t123\n"
        with RunningServer(self.backend), RunningServer(self.frontend):
            status, headers, response_body = self.request(
                "POST",
                "/put",
                body=body,
                headers={"Content-Type": "text/plain"},
            )
        self.assertEqual(status, 200)
        self.assertEqual(response_body, body)
        self.assertNotIn("access-control-allow-origin", {name.lower() for name, _ in headers})

    def test_oversized_write_is_refused_before_backend(self) -> None:
        body = b"x" * (gateway.MAX_REQUEST_BYTES + 1)
        with RunningServer(self.backend), RunningServer(self.frontend):
            status, _, _ = self.request("POST", "/put", body=body)
        self.assertEqual(status, 413)
        self.assertEqual(BackendHandler.hits, 0)

    def test_non_loopback_configuration_is_refused(self) -> None:
        with self.assertRaisesRegex(ValueError, "must be loopback"):
            gateway.GatewayServer(gateway.GatewayConfig(listen_host="0.0.0.0"))

    def test_prebound_listener_is_adopted_without_rebinding(self) -> None:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        port = listener.getsockname()[1]
        server = gateway.GatewayServer(gateway.GatewayConfig(listen_port=port), listener)
        try:
            self.assertEqual(server.server_address, ("127.0.0.1", port))
            self.assertEqual(server.socket.fileno(), listener.fileno())
        finally:
            server.server_close()

    def test_managed_backend_is_started_and_reaches_readiness(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            command = Path(directory) / "backend"
            command.write_text(
                "#!/usr/bin/env python3\n"
                "import os, socket\n"
                "listener = socket.socket()\n"
                "listener.bind(('127.0.0.1', int(os.environ['PORT'])))\n"
                "listener.listen()\n"
                "while True:\n"
                "    connection, _ = listener.accept()\n"
                "    connection.close()\n",
                encoding="utf-8",
            )
            command.chmod(0o700)
            reservation = socket.socket()
            reservation.bind(("127.0.0.1", 0))
            port = reservation.getsockname()[1]
            reservation.close()
            config = gateway.GatewayConfig(backend_port=port)
            process = gateway.launch_managed_backend(command, config)
            try:
                gateway.wait_for_managed_backend(process, config, timeout_seconds=2)
                self.assertIsNone(process.poll())
            finally:
                gateway.stop_managed_backend(process)

    def test_managed_backend_refuses_symlink_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "target"
            target.write_text("#!/bin/true\n", encoding="utf-8")
            target.chmod(0o700)
            command = Path(directory) / "backend"
            command.symlink_to(target)
            with self.assertRaisesRegex(gateway.ManagedBackendError, "real regular file"):
                gateway.validate_backend_command(command)

    def test_managed_backend_refuses_group_writable_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            command = Path(directory) / "backend"
            command.write_text("#!/bin/true\n", encoding="utf-8")
            command.chmod(0o720)
            with self.assertRaisesRegex(gateway.ManagedBackendError, "group/other writable"):
                gateway.validate_backend_command(command)

    @staticmethod
    def request_from(
        server: gateway.GatewayServer,
        method: str,
        path: str,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        connection = http.client.HTTPConnection("127.0.0.1", server.server_address[1], timeout=2)
        connection.request(method, path)
        response = connection.getresponse()
        result = response.status, response.getheaders(), response.read()
        connection.close()
        return result


if __name__ == "__main__":
    unittest.main()
