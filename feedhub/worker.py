"""What runs on a timer inside feedhub: mirror sources, the prefetch queue, refreshing lookups, purging."""
import datetime
import logging

from .mirror import FetchError, NotAllowed
from .store import iso, parse_iso, utcnow

log = logging.getLogger("feedhub")


def _due(store, name, every, now):
    last = store.get_meta(f"due:{name}")
    if last and (now - parse_iso(last)).total_seconds() < every:
        return False
    store.set_meta(f"due:{name}", iso(now))
    return True


def refresh_sources(store, cfg, mirror, now=None, force=False):
    """Every source whose interval has passed; one failing never stops the others. Returns {name: ok|error}."""
    now = now or utcnow()
    out = {}
    if cfg.mirror.offline:
        return out
    for src in cfg.mirror.sources:
        if not force and not _due(store, f"source:{src.name}", src.every, now):
            continue
        try:
            mirror.refresh_source(src, now)
            store.set_meta(f"source:{src.name}:ok", iso(now))
            store.set_meta(f"source:{src.name}:error", "")
            out[src.name] = "ok"
        except (FetchError, NotAllowed, OSError, ValueError) as e:
            # Keep serving the last good copy; say why it is getting old
            store.set_meta(f"source:{src.name}:error", f"{iso(now)} {type(e).__name__}: {e}"[:500])
            log.warning("source %s: %s", src.name, e)
            out[src.name] = "error"
    return out


def tick(store, cfg, mirror=None, now=None):
    """One pass; every step on its own, so one failing step never stops the others."""
    now = now or utcnow()
    if mirror is not None and not cfg.mirror.offline:
        refresh_sources(store, cfg, mirror, now)
        for step in (mirror.work_queue, mirror.refresh_lookups):
            try:
                step(now=now)
            except Exception as e:  # noqa: BLE001
                log.warning("%s failed: %s", step.__name__, e)
    if _due(store, "purge", 86400, now):
        try:
            if mirror is not None:
                dropped, files = mirror.purge(now)
                log.info("mirror purge: %s objects, %s files", dropped, files)
            if cfg.events.enabled:
                n, m = store.purge_events(cfg.events.keep_days, cfg.events.log_keep_days, now)
                log.info("events purge: %s events, %s logs", n, m)
        except Exception as e:  # noqa: BLE001
            log.warning("purge failed: %s", e)


def events_summary(store, cfg, token, now=None):
    """Events per site and kind in the last 24 h, who pulls them and when (for one token's sites)."""
    now = now or utcnow()
    counts = store.event_counts(now - datetime.timedelta(days=1))
    if not token.all_sites:
        counts = {s: c for s, c in counts.items() if s in token.sites}
    oldest, latest = store.event_bounds()
    readers = {}
    for name, v in store.meta_prefix("reader:").items():
        when, _, seq = v.partition(" ")
        readers[name] = {"pulled_at": when, "last": int(seq or 0), "behind": max(latest - int(seq or 0), 0)}
    return {"last_24h": counts, "oldest": oldest, "latest": latest, "readers": readers if token.all_sites else {}}
