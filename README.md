# HoneyTrap

[![CI](https://github.com/Moh-004/HoneyTrap/actions/workflows/ci.yml/badge.svg)](https://github.com/Moh-004/HoneyTrap/actions/workflows/ci.yml)

A small honeypot. It pretends to be a couple of services an attacker would try (an SSH server and a
web admin panel), records everyone who connects and every credential they guess, and summarises the
activity. Nothing it hosts is real — it exists only to be attacked, so anything that connects to it
is, by definition, up to no good.

It's the data source for my detection projects: HoneyTrap writes JSON-lines events that
[LogHound](https://github.com/Moh-004/LogHound) and [NetWatch](https://github.com/Moh-004/NetWatch)
can read directly, so you can capture real attack traffic and then detect it.

## ⚠️ Use responsibly

Only run a honeypot on infrastructure you own and are authorised to monitor. It binds to
`127.0.0.1` by default; exposing it to a network (`--bind 0.0.0.0`) is a deliberate choice and prints
a warning. HoneyTrap never executes, reflects or acts on anything it receives — it only logs.

## Example

```
$ honeytrap run --ssh 2222 --http 8080
HoneyTrap listening:  ssh-banner on 127.0.0.1:2222  http-decoy on 127.0.0.1:8080
logging to honeytrap.log — Ctrl-C to stop

$ honeytrap analyze honeytrap.log
============================================================
  HoneyTrap activity summary
============================================================
  14 event(s)   2026-12-23 21:23:15Z -> 2026-12-23 21:23:15Z
  services: http=11, tcp=3
------------------------------------------------------------
  Most-tried usernames:
          4  admin
          2  root
  Most-tried passwords:
          2  admin
          2  password
  Most-requested paths:
          7  /login
          1  /.env
============================================================
```

## What it does

- **SSH-banner service** — presents a realistic SSH banner and logs every connection and the bytes a
  client sends. Scanners and brute-forcers reveal themselves just by probing it.
- **HTTP decoy** — serves a generic (non-branded) fake admin login page and records the method, path,
  user-agent and any username/password submitted, whether via a form, a query string or HTTP basic
  auth. This is how you see which credentials bots are spraying.
- **Analyzer** — turns a capture into a summary: top source IPs, most-tried usernames and passwords,
  and most-requested paths.

## Handling hostile input safely

A honeypot's whole input is attacker-controlled, so the server:

- sets a **socket timeout** so a client that connects and stays silent can't tie up a thread (a
  slowloris);
- **caps** how many bytes it reads per connection, so a huge payload can't exhaust memory;
- **sanitises** every byte before logging (non-printable bytes become escapes, values are
  truncated), so a payload can't corrupt the log or inject terminal escapes;
- **never** evaluates, runs or reflects what it receives.

Connections are handled concurrently on separate threads, so one slow client doesn't block others.

## Usage

```bash
honeytrap run                            # SSH on :2222, HTTP on :8080, bound to localhost
honeytrap run --http 8080 --ssh 0        # HTTP only (0 disables a service)
honeytrap run --log captures/today.log   # choose the log file
honeytrap analyze captures/today.log     # summarise
honeytrap analyze captures/today.log --json

# feed the capture straight into the detection tools
loghound run --rules rules/ --logs honeytrap.log --format jsonl
netwatch honeytrap.log --format jsonl
```

## How it's built

```
honeytrap/
├── model.py       the Event record
├── eventlog.py    thread-safe JSON-lines logging
├── http_decoy.py  pure HTTP parsing + credential extraction (easy to test)
├── server.py      the threaded TCP/HTTP listeners and safe-reading logic
├── analyze.py     turn a log into a Summary
├── report.py      text / JSON output
└── cli.py         `run` and `analyze`
```

## Install

```bash
git clone https://github.com/Moh-004/HoneyTrap.git
cd HoneyTrap
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

## Tests

```bash
pytest -v        # 14 tests
ruff check .
bandit -r honeytrap -c pyproject.toml
```

Tests cover the HTTP parsing and credential extraction (form, query string, basic auth, capping), the
analyzer, and **real integration tests** that start a listener on a localhost port, connect to it with
a socket, and check it logs the connection and credentials — including that a silent client times out
instead of hanging.

## Notes and limits

- The services are shallow emulations (a banner and a login page), enough to catch and profile
  automated probing, not to fully impersonate a real server to a determined human.
- A learning project. Mature honeypots (e.g. Cowrie) emulate a full shell and session.

## Ideas for later

- [ ] Emulate a few more services (FTP, Telnet, Redis)
- [ ] GeoIP-tag source addresses in the summary
- [ ] Ship detection rules that fire on HoneyTrap captures
- [ ] A live dashboard of recent hits

## License

MIT
