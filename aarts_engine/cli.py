"""Command-line entry point. stdout is reserved for machine-readable replies."""

import argparse
import json
import sqlite3
import sys

from .engine import Engine
from .policy import Policy
from .schema import schema
from .wire import MAX_BYTES, ProtocolError, encode


def stdio(channel, source, sink):
    limit = MAX_BYTES + 2
    while line := source.readline(limit):
        try:
            if len(line) == limit and not line.endswith(b"\n"):
                while line and not line.endswith(b"\n"):
                    line = source.readline(limit)
                raise ProtocolError("frame_too_large")
            message = channel.receive(line.removesuffix(b"\n").removesuffix(b"\r"))
        except ProtocolError as exc:
            message = {"error": str(exc)}
        except sqlite3.Error:
            message = {"error": "storage_unavailable"}
        sink.write(encode(message) + b"\n")
        sink.flush()


def main(argv=None):
    parser = argparse.ArgumentParser(prog="aarts-engine")
    subs = parser.add_subparsers(required=True, dest="command")
    for command in ("stdio", "serve", "audit"):
        sub = subs.add_parser(command)
        sub.add_argument("--db", required=command != "stdio", default=":memory:")
        if command != "audit":
            sub.add_argument("--policy", help="Path to trusted TOML policy")
        if command == "stdio":
            sub.add_argument("--source", default="stdio", help="Trusted installation name")
        if command == "audit":
            sub.add_argument("--limit", type=int, default=50)
        if command == "serve":
            sub.add_argument("--host", default="127.0.0.1")
            sub.add_argument("--port", type=int, default=8443)
            for flag in ("--cert", "--key", "--client-ca"):
                sub.add_argument(flag, required=True)
    subs.add_parser("schema").add_argument("kind", choices=("event", "verdict"))
    args = parser.parse_args(argv)
    if args.command == "schema":
        print(json.dumps(schema(args.kind), indent=2))
        return
    try:
        config = Policy.load(args.policy) if getattr(args, "policy", None) else Policy()
        with Engine(config, args.db) as engine:
            if args.command == "stdio":
                stdio(engine.channel(args.source), sys.stdin.buffer, sys.stdout.buffer)
            elif args.command == "audit":
                for record in engine.store.recent(args.limit):
                    print(json.dumps(record))
            else:
                from .remote import serve
                serve(engine, args)
    except (ValueError, OSError, sqlite3.Error) as exc:
        parser.error(f"Could not start or continue ({type(exc).__name__}). Check policy, database and TLS files.")
    except ImportError:
        parser.error("Install the remote extra to run the HTTPS server.")
