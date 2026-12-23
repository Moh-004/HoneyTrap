"""Command line.

    honeytrap run --ssh 2222 --http 8080 --log honeytrap.log
    honeytrap analyze honeytrap.log
"""

from __future__ import annotations

import argparse
import sys
import time

from honeytrap.analyze import analyze
from honeytrap.eventlog import EventLog
from honeytrap.report import to_json, to_text
from honeytrap.server import Honeypot


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="honeytrap", description="A small honeypot that logs who probes it.")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="start the honeypot")
    run.add_argument("--ssh", type=int, metavar="PORT", default=2222, help="SSH-banner port (0 to disable)")
    run.add_argument("--http", type=int, metavar="PORT", default=8080, help="HTTP decoy port (0 to disable)")
    run.add_argument("--log", metavar="FILE", default="honeytrap.log", help="where to write events")
    run.add_argument(
        "--bind", default="127.0.0.1",
        help="interface to bind (default 127.0.0.1; use 0.0.0.0 to expose to the network — only on hosts you own)",
    )

    ana = sub.add_parser("analyze", help="summarise a honeypot log")
    ana.add_argument("logfile", help="the log file to summarise")
    ana.add_argument("--json", action="store_true", help="output JSON")
    return parser


def _run(args) -> int:
    if args.bind not in ("127.0.0.1", "localhost", "::1"):
        print(
            f"warning: binding to {args.bind} exposes the honeypot to other hosts. "
            "Only do this on infrastructure you own and are authorised to monitor.",
            file=sys.stderr,
        )
    log = EventLog(path=args.log, echo=True)
    pot = Honeypot()
    started = []
    if args.ssh:
        host, port = pot.add(args.bind, args.ssh, "tcp", log)
        started.append(f"ssh-banner on {host}:{port}")
    if args.http:
        host, port = pot.add(args.bind, args.http, "http", log)
        started.append(f"http-decoy on {host}:{port}")
    if not started:
        print("nothing to run: enable --ssh and/or --http", file=sys.stderr)
        return 2

    pot.start()
    print("HoneyTrap listening:  " + "  ".join(started), file=sys.stderr)
    print(f"logging to {args.log} — Ctrl-C to stop", file=sys.stderr)
    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        print("\nstopping…", file=sys.stderr)
    finally:
        pot.stop()
        log.close()
    return 0


def _analyze(args) -> int:
    try:
        with open(args.logfile, encoding="utf-8", errors="replace") as fh:
            lines = fh.readlines()
    except OSError as exc:
        print(f"error reading {args.logfile}: {exc}", file=sys.stderr)
        return 2
    summary = analyze(lines)
    print(to_json(summary) if args.json else to_text(summary))
    return 0


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return _run(args) if args.command == "run" else _analyze(args)


if __name__ == "__main__":
    raise SystemExit(main())
