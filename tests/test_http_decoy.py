import base64

from honeytrap.http_decoy import extract_credentials, parse_request, sanitize


def test_sanitize_escapes_and_truncates():
    assert sanitize(b"hello") == "hello"
    assert "\\x00" in sanitize(b"a\x00b")
    assert sanitize(b"x" * 100, limit=10).endswith("…")


def test_parse_request_basics():
    raw = b"POST /login HTTP/1.1\r\nHost: x\r\nUser-Agent: curl/8\r\n\r\nusername=admin&password=1234"
    req = parse_request(raw)
    assert req["method"] == "POST"
    assert req["target"] == "/login"
    assert req["headers"]["user-agent"] == "curl/8"


def test_extract_form_credentials():
    raw = b"POST /login HTTP/1.1\r\nHost: x\r\n\r\nusername=root&password=toor"
    creds = extract_credentials(parse_request(raw))
    assert creds == {"username": "root", "password": "toor"}


def test_extract_query_string_credentials():
    raw = b"GET /in?user=bob&pwd=secret HTTP/1.1\r\nHost: x\r\n\r\n"
    creds = extract_credentials(parse_request(raw))
    assert creds["username"] == "bob"
    assert creds["password"] == "secret"


def test_extract_basic_auth():
    token = base64.b64encode(b"alice:hunter2").decode()
    raw = f"GET / HTTP/1.1\r\nAuthorization: Basic {token}\r\n\r\n".encode()
    creds = extract_credentials(parse_request(raw))
    assert creds == {"username": "alice", "password": "hunter2"}


def test_no_credentials_returns_empty():
    raw = b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"
    assert extract_credentials(parse_request(raw)) == {}


def test_long_values_are_capped():
    body = b"username=" + b"a" * 1000 + b"&password=b"
    raw = b"POST / HTTP/1.1\r\n\r\n" + body
    creds = extract_credentials(parse_request(raw))
    assert len(creds["username"]) <= 256
