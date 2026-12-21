#!/usr/bin/env python3
"""Command-line interface for the honeypot.

    cli.py run    [--ssh 2222] [--http 8080] [--ftp 2121] [--no-online]
    cli.py stats                      summarize what the SQLite store has captured
    cli.py tail   [-n N] [--follow]   print recent events from the JSONL logs

``run`` shares the exact configuration and engine as ``honeypot.py``; ``stats``
and ``tail`` are read-only views over the persisted data.
"""

from __future__ import annotations

import argparse
import asyncio
import glob
import json
import os
import time

from core.config import HoneypotConfig
from honeypot import Honeypot, add_run_arguments, build_config


def _cmd_run(args: argparse.Namespace) -> int:
    honeypot = Honeypot(build_config(args))
    try:
        asyncio.run(honeypot.serve_forever())
    except KeyboardInterrupt:
        print("\nShutting down.")
    return 0


def _cmd_stats(args: argparse.Namespace) -> int:
    from core.logger import HoneypotStore

    config = HoneypotConfig()
    if not os.path.exists(config.db_path):
        print("No data yet. Run the honeypot first.")
        return 1
    store = HoneypotStore(config.db_path, config.log_dir)
    s = store.stats()
    print(f"Total events : {s['total']}")
    print(f"Unique IPs   : {s['unique_ips']}")
    print(f"Alerts       : {s['alerts']}")
    print(
        "Per service  : " + ", ".join(f"{k}={v}" for k, v in sorted(s["per_service"].items()))
        or "-"
    )
    _print_top("Top source IPs", s["top_ips"])
    _print_top("Top usernames", s["top_usernames"])
    _print_top("Top passwords", s["top_passwords"])
    _print_top("Top commands", s["top_commands"])
    _print_top("Top countries", s["countries"])
    store.close()
    return 0


def _print_top(title: str, rows: list[dict]) -> None:
    if not rows:
        return
    print(f"\n{title}:")
    for r in rows:
        print(f"  {r['count']:>5}  {r['value']}")


def _cmd_tail(args: argparse.Namespace) -> int:
    config = HoneypotConfig()
    files = sorted(glob.glob(os.path.join(config.log_dir, "honeypot-*.jsonl")))
    if not files:
        print("No log files yet.")
        return 1
    path = files[-1]
    lines = _read_last_lines(path, args.number)
    for line in lines:
        _print_jsonl(line)
    if args.follow:
        _follow(path)
    return 0


def _read_last_lines(path: str, n: int) -> list[str]:
    with open(path, encoding="utf-8") as fh:
        return fh.readlines()[-n:]


def _follow(path: str) -> None:
    with open(path, encoding="utf-8") as fh:
        fh.seek(0, os.SEEK_END)
        try:
            while True:
                line = fh.readline()
                if line:
                    _print_jsonl(line)
                else:
                    time.sleep(0.3)
        except KeyboardInterrupt:
            pass


def _print_jsonl(line: str) -> None:
    line = line.strip()
    if not line:
        return
    try:
        rec = json.loads(line)
    except json.JSONDecodeError:
        return
    ts = time.strftime("%H:%M:%S", time.gmtime(rec.get("ts", 0)))
    if rec.get("type") == "alert":
        print(f"{ts} ALERT [{rec['kind']}] {rec['detail']}")
        return
    geo = (rec.get("geo") or {}).get("country", "?")
    data = rec.get("data") or {}
    detail = data.get("command") or _login_detail(data) or data.get("path") or ""
    print(f"{ts} {rec['service']:4} {rec['event']:10} {rec['src_ip']:<15} [{geo}] {detail}")


def _login_detail(data: dict) -> str:
    if data.get("username") is not None or data.get("password") is not None:
        return f"{data.get('username', '')}:{data.get('password', '')}"
    return ""


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Honeypot control and inspection.")
    sub = parser.add_subparsers(dest="command", required=True)

    run = sub.add_parser("run", help="start the honeypot services")
    add_run_arguments(run)
    run.set_defaults(func=_cmd_run)

    stats = sub.add_parser("stats", help="summarize captured data")
    stats.set_defaults(func=_cmd_stats)

    tail = sub.add_parser("tail", help="print recent events from the JSONL log")
    tail.add_argument("-n", "--number", type=int, default=20)
    tail.add_argument("-f", "--follow", action="store_true")
    tail.set_defaults(func=_cmd_tail)

    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
