"""feedhub serve | check-config | hash-token | tick | refresh | backup | bundle export/import"""
import argparse
import datetime
import getpass
import logging
import sys

from . import __version__
from .config import ConfigError, load, token_hash

DEFAULT_CONFIG = "/etc/feedhub/config.yml"


def main(argv=None):
    ap = argparse.ArgumentParser(prog="feedhub", description="Advisory mirror and automation events for NetBox.")
    ap.add_argument("--version", action="version", version=f"feedhub {__version__}")
    ap.add_argument("--config", default=DEFAULT_CONFIG)
    sub = ap.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve", help="run the service")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8080)
    s.add_argument("--proxy-headers", action="store_true", help="trust X-Forwarded-* (behind a reverse proxy)")
    sub.add_parser("check-config", help="parse the config and say what it holds")
    sub.add_parser("hash-token", help="read a token on stdin (or prompt), print its sha256 for the config")
    sub.add_parser("tick", help="one pass of the timers (sources due, queue, refresh, purge), then exit")
    sub.add_parser("refresh", help="fetch every mirror source now, then exit")
    b = sub.add_parser("backup", help="a consistent copy of the database")
    b.add_argument("dest")
    bu = sub.add_parser("bundle", help="carry the mirror's copy to an offline feedhub")
    bsub = bu.add_subparsers(dest="bundle_cmd", required=True)
    ex = bsub.add_parser("export", help="write a bundle (tar) of the copy")
    ex.add_argument("dest")
    ex.add_argument("--since", help="only objects fetched since (ISO date or time): an incremental bundle")
    ex.add_argument("--sign-key", help="SSH private key: sign the manifest (ssh-keygen -Y sign)")
    im = bsub.add_parser("import", help="load a bundle into this copy")
    im.add_argument("src")
    im.add_argument("--allowed-signers", help="ssh allowed_signers file: refuse a bundle not signed by it "
                    "(default mirror.bundle_signers)")
    im.add_argument("--identity", help="the signer's identity in allowed_signers (default mirror.bundle_identity)")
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
        m = cfg.mirror
        if m.enabled:
            how = "offline" if m.offline else (f"upstream {m.upstream.url}" if m.upstream else "origins")
            print(f"mirror: on ({how}{', public' if m.public else ''}); sources: "
                  f"{', '.join(s.name for s in m.sources) or 'none'}")
        else:
            print("mirror: off")
        print(f"events: {'on' if cfg.events.enabled else 'off'}; expected runs: {len(cfg.events.expected)}")
        print("tokens: " + (", ".join(f"{t.name} (read {'+'.join(t.read) or '-'}, write {'+'.join(t.write) or '-'}, "
                                      f"sites {','.join(t.sites)})" for t in cfg.tokens) or "none"))
        for n in cfg.notes:
            print(f"note: {n}")
        return 0

    from .store import Store
    store = Store(cfg.database)

    if a.cmd == "backup":
        store.backup(a.dest)
        return 0

    from . import mirror as mirror_mod
    from . import worker

    if a.cmd == "tick":
        worker.tick(store, cfg, mirror_mod.Mirror(cfg, store) if cfg.mirror.enabled else None)
        return 0

    if a.cmd == "refresh":
        if not cfg.mirror.enabled:
            print("the mirror lane is off", file=sys.stderr)
            return 2
        m = mirror_mod.Mirror(cfg, store)
        result = worker.refresh_sources(store, cfg, m, force=True)
        n = m.work_queue(limit=10_000)
        print(", ".join(f"{k} {v}" for k, v in result.items()) + f"; {n} linked documents fetched")
        return 0 if all(v == "ok" for v in result.values()) else 1

    if a.cmd == "bundle":
        if a.bundle_cmd == "export":
            since = None
            if a.since:
                since = datetime.datetime.fromisoformat(a.since.replace("Z", "+00:00"))
                if since.tzinfo is None:
                    since = since.replace(tzinfo=datetime.UTC)
            n = mirror_mod.export_bundle(cfg, store, a.dest, since=since, sign_key=a.sign_key)
            print(f"{n} objects in {a.dest}")
            return 0
        counts = mirror_mod.import_bundle(cfg, store, a.src, a.allowed_signers, a.identity)
        print(f"{counts['imported']} imported, {counts['skipped']} already as new or newer")
        return 0

    import uvicorn

    from .app import create_app
    uvicorn.run(create_app(cfg, store), host=a.host, port=a.port, proxy_headers=a.proxy_headers,
                forwarded_allow_ips="*" if a.proxy_headers else None, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
