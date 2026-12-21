"""feedhub serve | check-config | hash-token | tick | backup"""
import argparse
import getpass
import logging
import sys

from . import __version__
from .config import ConfigError, load, token_hash

DEFAULT_CONFIG = "/etc/feedhub/config.yml"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="feedhub", description="Operational to-dos as feeds.")
    ap.add_argument("--version", action="version", version=f"feedhub {__version__}")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the service")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--proxy-headers", action="store_true", help="trust X-Forwarded-* (behind a reverse proxy)")
    sub.add_parser("check-config", help="parse the config and say what it holds")
    sub.add_parser("hash-token", help="read a token on stdin (or prompt), print its sha256 for the config")
    sub.add_parser("tick", help="one pass of the collectors and notifications, then exit")
    b = sub.add_parser("backup", help="a consistent copy of the database")
    b.add_argument("dest")
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

    if a.cmd == "hash-token":
        token = sys.stdin.readline().strip() if not sys.stdin.isatty() else getpass.getpass("token: ")
        if len(token) < 24:
            print("a token needs at least 24 characters", file=sys.stderr)
            return 2
        print(token_hash(token))
        return 0

    try:
        cfg = load(a.config)
    except (OSError, ConfigError) as e:
        print(f"config {a.config}: {e}", file=sys.stderr)
        return 2

    if a.cmd == "check-config":
        print(f"channels: {', '.join(cfg.channels) or 'none'}")
        print(f"tokens: {', '.join(t.name for t in cfg.tokens) or 'none'}")
        print(f"expected runs: {len(cfg.expected)}")
        print(f"patchmap collector: {'on' if cfg.patchmap else 'off'}")
        return 0

    from .store import Store

    if a.cmd == "backup":
        Store(cfg.database).backup(a.dest)
        return 0

    if a.cmd == "tick":
        from . import worker
        worker.tick(Store(cfg.database), cfg)
        return 0

    import uvicorn

    from .app import create_app
    uvicorn.run(create_app(cfg), host=a.host, port=a.port, proxy_headers=a.proxy_headers,
                forwarded_allow_ips="*" if a.proxy_headers else None, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
