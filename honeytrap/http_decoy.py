"""Parsing helpers for the HTTP decoy, kept pure so they're easy to test.

None of this executes anything or touches a real auth system — it just reads
what a client sent and pulls out the interesting parts (which credentials were
tried, what path was requested) to record them.
"""

from __future__ import annotations

import base64
from urllib.parse import parse_qs, urlsplit

MAX_FIELD = 256  # cap every logged value so a huge body can't bloat the log

USER_KEYS = ("username", "user", "login", "email", "uname")
PASS_KEYS = ("password", "pass", "passwd", "pwd")


def sanitize(raw: bytes, limit: int = 512) -> str:
    """Make attacker-controlled bytes safe to store and read.

    Non-printable bytes are shown as escapes and the result is truncated, so a
    binary payload or a terminal escape sequence can't corrupt the log.
    """
    text = raw.decode("utf-8", "backslashreplace")
    out = "".join(ch if ch.isprintable() or ch == " " else repr(ch)[1:-1] for ch in text)
    if len(out) > limit:
        out = out[:limit] + "…"
    return out


def parse_request(raw: bytes) -> dict:
    """Parse a raw HTTP request into method, path, headers and body."""
    head, _, body = raw.partition(b"\r\n\r\n")
    lines = head.split(b"\r\n")
    request_line = lines[0].decode("latin-1", "replace") if lines else ""
    parts = request_line.split(" ")
    method = parts[0] if parts else ""
    target = parts[1] if len(parts) > 1 else ""

    headers: dict[str, str] = {}
    for line in lines[1:]:
        name, sep, value = line.decode("latin-1", "replace").partition(":")
        if sep:
            headers[name.strip().lower()] = value.strip()

    return {"method": method, "target": target, "headers": headers, "body": body}


def extract_credentials(request: dict) -> dict:
    """Pull any username/password an attacker submitted, by any common means."""
    creds: dict[str, str] = {}

    auth = request["headers"].get("authorization", "")
    if auth.lower().startswith("basic "):
        try:
            decoded = base64.b64decode(auth[6:], validate=True).decode("utf-8", "replace")
            user, _, pw = decoded.partition(":")
            creds["username"] = user[:MAX_FIELD]
            creds["password"] = pw[:MAX_FIELD]
        except (ValueError, UnicodeError):
            pass

    # Form body and query string
    query = urlsplit("//h" + request["target"]).query if request["target"] else ""
    fields: dict[str, list[str]] = {}
    for blob in (request["body"].decode("utf-8", "replace"), query):
        if blob:
            fields.update(parse_qs(blob, keep_blank_values=True))

    for keys, label in ((USER_KEYS, "username"), (PASS_KEYS, "password")):
        if label in creds:
            continue
        for key in keys:
            if key in fields and fields[key]:
                creds[label] = fields[key][0][:MAX_FIELD]
                break

    return creds


DECOY_PAGE = (
    b"HTTP/1.1 200 OK\r\n"
    b"Content-Type: text/html; charset=utf-8\r\n"
    b"Server: nginx\r\n"
    b"Connection: close\r\n"
    b"Content-Length: 213\r\n\r\n"
    b"<!doctype html><html><head><title>Admin Panel</title></head>"
    b"<body><h2>Administration</h2><form method=post action=/login>"
    b"User <input name=username> Pass <input name=password type=password>"
    b"<button>Sign in</button></form></body></html>"
)
