"""The listeners.

Each service is a threaded TCP server. A honeypot has to assume everything it
receives is hostile, so every handler:

- sets a socket timeout, so a client that connects and says nothing can't tie up
  a thread forever (a slowloris);
- caps how much it reads, so a huge payload can't exhaust memory;
- sanitises everything before it's logged;
- never runs, evaluates or reflects attacker input.

Binds to 127.0.0.1 by default. Exposing it to a real network is an explicit,
deliberate choice (see the CLI's --bind flag and the README).
"""

from __future__ import annotations

import socket
import socketserver
import threading

from honeytrap.eventlog import EventLog
from honeytrap.http_decoy import DECOY_PAGE, extract_credentials, parse_request, sanitize
from honeytrap.model import Event

READ_TIMEOUT = 5.0
MAX_READ = 8192
DEFAULT_BANNER = b"SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.1\r\n"


class _Server(socketserver.ThreadingTCPServer):
    allow_reuse_address = True
    daemon_threads = True

    def __init__(self, addr, handler, eventlog: EventLog, name: str, options: dict) -> None:
        super().__init__(addr, handler)
        self.eventlog = eventlog
        self.service_name = name
        self.options = options


def _read_some(sock: socket.socket) -> bytes:
    sock.settimeout(READ_TIMEOUT)
    data = b""
    try:
        while len(data) < MAX_READ:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data += chunk
            if b"\r\n\r\n" in data:  # enough for a request line + headers
                break
    except (TimeoutError, OSError):
        pass
    return data[:MAX_READ]


class BannerHandler(socketserver.BaseRequestHandler):
    """Sends a service banner (SSH by default) and logs whoever connects."""

    def handle(self) -> None:
        sock = self.request
        banner = self.server.options.get("banner", DEFAULT_BANNER)
        try:
            sock.settimeout(READ_TIMEOUT)
            sock.sendall(banner)
        except OSError:
            pass
        received = _read_some(sock)
        self.server.eventlog.record(
            Event(
                service=self.server.service_name,
                src_ip=self.client_address[0],
                src_port=self.client_address[1],
                event_type="connect",
                data={"received": sanitize(received)},
            )
        )


class HttpHandler(socketserver.BaseRequestHandler):
    """Serves a generic fake admin page and logs requests and credential guesses."""

    def handle(self) -> None:
        sock = self.request
        raw = _read_some(sock)
        request = parse_request(raw)
        creds = extract_credentials(request)
        self.server.eventlog.record(
            Event(
                service=self.server.service_name,
                src_ip=self.client_address[0],
                src_port=self.client_address[1],
                event_type="request",
                data={
                    "method": request["method"],
                    "path": sanitize(request["target"].encode(), 256),
                    "user_agent": request["headers"].get("user-agent", "")[:256],
                    **creds,
                },
            )
        )
        try:
            sock.sendall(DECOY_PAGE)
        except OSError:
            pass


HANDLERS = {"tcp": BannerHandler, "http": HttpHandler}


def make_server(host: str, port: int, service: str, eventlog: EventLog, options: dict | None = None):
    if service not in HANDLERS:
        raise ValueError(f"unknown service {service!r}; choose from {', '.join(HANDLERS)}")
    return _Server((host, port), HANDLERS[service], eventlog, service, options or {})


class Honeypot:
    """Runs several listeners together until stopped."""

    def __init__(self) -> None:
        self._servers: list[_Server] = []
        self._threads: list[threading.Thread] = []

    def add(self, host: str, port: int, service: str, eventlog: EventLog, options: dict | None = None):
        server = make_server(host, port, service, eventlog, options)
        self._servers.append(server)
        return server.server_address  # (host, actual_port) — port may differ if 0 was requested

    def start(self) -> None:
        for server in self._servers:
            t = threading.Thread(target=server.serve_forever, daemon=True)
            t.start()
            self._threads.append(t)

    def stop(self) -> None:
        for server in self._servers:
            server.shutdown()
            server.server_close()
