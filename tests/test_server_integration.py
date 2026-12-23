"""Start real listeners on an ephemeral localhost port and connect to them.

These exercise the actual socket path, not just the parsing helpers.
"""

import socket
import time

import pytest

from honeytrap.eventlog import EventLog
from honeytrap.model import Event
from honeytrap.server import Honeypot


@pytest.fixture
def captured():
    events: list[Event] = []
    log = EventLog(path=None, echo=False)
    log.subscribe(events.append)
    return log, events


def _wait_for(events, n=1, timeout=3.0):
    deadline = time.time() + timeout
    while len(events) < n and time.time() < deadline:
        time.sleep(0.02)
    return events


def test_banner_service_logs_a_connection(captured):
    log, events = captured
    pot = Honeypot()
    host, port = pot.add("127.0.0.1", 0, "tcp", log)  # port 0 => OS picks a free port
    pot.start()
    try:
        with socket.create_connection((host, port), timeout=3) as s:
            banner = s.recv(1024)
            s.sendall(b"hello from client\r\n")
        _wait_for(events)
    finally:
        pot.stop()

    assert banner.startswith(b"SSH-2.0")
    assert len(events) == 1
    assert events[0].service == "tcp"
    assert events[0].src_ip == "127.0.0.1"
    assert "hello from client" in events[0].data["received"]


def test_http_service_logs_credentials(captured):
    log, events = captured
    pot = Honeypot()
    host, port = pot.add("127.0.0.1", 0, "http", log)
    pot.start()
    try:
        with socket.create_connection((host, port), timeout=3) as s:
            s.sendall(
                b"POST /login HTTP/1.1\r\nHost: x\r\nUser-Agent: evil/1\r\n"
                b"Content-Type: application/x-www-form-urlencoded\r\n\r\n"
                b"username=admin&password=password123"
            )
            reply = s.recv(2048)
        _wait_for(events)
    finally:
        pot.stop()

    assert b"Admin Panel" in reply
    assert len(events) == 1
    e = events[0]
    assert e.data["method"] == "POST"
    assert e.data["path"] == "/login"
    assert e.data["username"] == "admin"
    assert e.data["password"] == "password123"
    assert e.data["user_agent"] == "evil/1"


def test_silent_client_does_not_hang(captured):
    # Connect, send nothing, close. The read timeout means the handler still
    # finishes and logs — it must not block forever.
    log, events = captured
    pot = Honeypot()
    host, port = pot.add("127.0.0.1", 0, "http", log)
    pot.start()
    try:
        s = socket.create_connection((host, port), timeout=3)
        s.close()
        _wait_for(events, timeout=8)
    finally:
        pot.stop()
    assert len(events) == 1
