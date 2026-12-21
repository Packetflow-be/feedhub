"""SQLite storage: items (one per problem, upserted by channel + site + key), runs, meta."""
import datetime
import sqlite3
import threading

from .config import PRIORITIES, rank

SCHEMA = """
CREATE TABLE IF NOT EXISTS items (
    id INTEGER PRIMARY KEY,
    channel TEXT NOT NULL,
    site TEXT NOT NULL DEFAULT '',
    key TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    title TEXT NOT NULL,
    summary TEXT NOT NULL DEFAULT '',
    priority TEXT NOT NULL DEFAULT 'p3',
    status TEXT NOT NULL DEFAULT 'open',
    host TEXT NOT NULL DEFAULT '',
    link TEXT NOT NULL DEFAULT '',
    action TEXT NOT NULL DEFAULT '',
    first_seen TEXT NOT NULL,
    updated TEXT NOT NULL,
    closed TEXT,
    announced TEXT,
    announced_closed TEXT,
    UNIQUE (channel, site, key)
);
CREATE INDEX IF NOT EXISTS items_channel ON items (channel, status, updated);
CREATE TABLE IF NOT EXISTS runs (
    site TEXT NOT NULL DEFAULT '',
    unit TEXT NOT NULL,
    host TEXT NOT NULL DEFAULT '',
    result TEXT NOT NULL,
    exit_status TEXT NOT NULL DEFAULT '',
    started TEXT,
    finished TEXT NOT NULL,
    last_success TEXT,
    runs INTEGER NOT NULL DEFAULT 0,
    failures INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (site, unit)
);
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
"""

CONTENT = ("title", "summary", "priority", "host", "link", "action")


def utcnow():
    return datetime.datetime.now(datetime.UTC).replace(microsecond=0)


def iso(dt):
    return dt.astimezone(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_iso(text):
    return datetime.datetime.fromisoformat(text.replace("Z", "+00:00"))


class Store:
    def __init__(self, path):
        self.path = path
        self.lock = threading.Lock()
        self.db = sqlite3.connect(path, check_same_thread=False, isolation_level=None)
        self.db.row_factory = sqlite3.Row
        if path != ":memory:":
            self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA busy_timeout=5000")
        self.db.executescript(SCHEMA)

    # --- items ------------------------------------------------------------------

    def _get(self, channel, site, key):
        return self.db.execute("SELECT * FROM items WHERE channel=? AND site=? AND key=?",
                               (channel, site, key)).fetchone()

    def _upsert(self, channel, site, source, item, now):
        t = iso(now)
        status = item.get("status", "open")
        values = {k: item.get(k, "") or "" for k in CONTENT}
        values["priority"] = values["priority"] or "p3"
        row = self._get(channel, site, item["key"])
        if row is None:
            done = status == "done"
            # An item that arrives already done was never announced, and never will be
            self.db.execute(
                "INSERT INTO items (channel, site, key, source, title, summary, priority, status, host, link, action,"
                " first_seen, updated, closed, announced, announced_closed)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (channel, site, item["key"], source, values["title"], values["summary"], values["priority"], status,
                 values["host"], values["link"], values["action"], t, t, t if done else None,
                 t if done else None, t if done else None))
            return "new"
        changed = any(row[k] != values[k] for k in CONTENT)
        if row["status"] == "done" and status == "open":
            self.db.execute(
                "UPDATE items SET source=?, title=?, summary=?, priority=?, host=?, link=?, action=?, status='open',"
                " updated=?, closed=NULL, announced=NULL, announced_closed=NULL WHERE id=?",
                (source, *(values[k] for k in CONTENT), t, row["id"]))
            return "reopened"
        if row["status"] == "open" and status == "done":
            self.db.execute(
                "UPDATE items SET source=?, title=?, summary=?, priority=?, host=?, link=?, action=?, status='done',"
                " updated=?, closed=? WHERE id=?",
                (source, *(values[k] for k in CONTENT), t, t, row["id"]))
            return "closed"
        if not changed:
            return "unchanged"
        # More urgent than what was announced: announce again
        again = row["status"] == "open" and rank(values["priority"]) < rank(row["priority"])
        self.db.execute(
            "UPDATE items SET source=?, title=?, summary=?, priority=?, host=?, link=?, action=?, updated=?"
            + (", announced=NULL" if again else "") + " WHERE id=?",
            (source, *(values[k] for k in CONTENT), t, row["id"]))
        return "changed"

    def upsert(self, channel, site, source, items, now=None):
        now = now or utcnow()
        counts = {}
        with self.lock:
            self.db.execute("BEGIN")
            try:
                for item in items:
                    r = self._upsert(channel, site, source, item, now)
                    counts[r] = counts.get(r, 0) + 1
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return counts

    def sync(self, channel, site, source, items, now=None):
        """items is the complete open set of `source` for this channel and site: other open items close."""
        now = now or utcnow()
        counts = {}
        keys = {i["key"] for i in items}
        with self.lock:
            self.db.execute("BEGIN")
            try:
                for item in items:
                    r = self._upsert(channel, site, source, {**item, "status": "open"}, now)
                    counts[r] = counts.get(r, 0) + 1
                gone = [r["id"] for r in self.db.execute(
                    "SELECT id, key FROM items WHERE channel=? AND site=? AND source=? AND status='open'",
                    (channel, site, source)) if r["key"] not in keys]
                for i in gone:
                    self.db.execute("UPDATE items SET status='done', closed=?, updated=? WHERE id=?",
                                    (iso(now), iso(now), i))
                if gone:
                    counts["closed"] = counts.get("closed", 0) + len(gone)
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return counts

    def close(self, channel, site, keys, now=None):
        """Close these open items as they are (title and text kept); returns how many closed."""
        t = iso(now or utcnow())
        n = 0
        with self.lock:
            for k in keys:
                n += self.db.execute("UPDATE items SET status='done', closed=?, updated=? WHERE channel=? AND site=?"
                                     " AND key=? AND status='open'", (t, t, channel, site, k)).rowcount
        return n

    def items(self, channels, site=None, status=None, max_priority=None, done_since=None, limit=1000):
        """Items of these channels, most urgent open first, then the most recently changed.

        done_since: done items closed before this time are left out (the feeds' retention)."""
        if not channels:
            return []
        q = f"SELECT * FROM items WHERE channel IN ({','.join('?' * len(channels))})"
        args = list(channels)
        if site:
            q += " AND site=?"
            args.append(site)
        if status:
            q += " AND status=?"
            args.append(status)
        if max_priority:
            allowed = PRIORITIES[: rank(max_priority) + 1]
            q += f" AND priority IN ({','.join('?' * len(allowed))})"
            args += allowed
        if done_since:
            q += " AND (status='open' OR closed>=?)"
            args.append(iso(done_since))
        q += " ORDER BY status='done', CASE WHEN status='open' THEN priority END, updated DESC LIMIT ?"
        args.append(limit)
        with self.lock:
            return [dict(r) for r in self.db.execute(q, args)]

    def channel_items(self, channel, retention_days, now=None, **kw):
        now = now or utcnow()
        return self.items([channel], done_since=now - datetime.timedelta(days=retention_days), **kw)

    def counts(self):
        """{channel: {priority: open items}}"""
        with self.lock:
            rows = self.db.execute("SELECT channel, priority, count(*) n FROM items WHERE status='open'"
                                   " GROUP BY channel, priority").fetchall()
        out = {}
        for r in rows:
            out.setdefault(r["channel"], {})[r["priority"]] = r["n"]
        return out

    def purge(self, channel, keep_days, now=None):
        now = now or utcnow()
        cutoff = iso(now - datetime.timedelta(days=keep_days))
        with self.lock:
            return self.db.execute("DELETE FROM items WHERE channel=? AND status='done' AND closed<?",
                                   (channel, cutoff)).rowcount

    # --- notifications ------------------------------------------------------------

    def unannounced(self, channel, max_priority):
        allowed = PRIORITIES[: rank(max_priority) + 1]
        with self.lock:
            return [dict(r) for r in self.db.execute(
                f"SELECT * FROM items WHERE channel=? AND status='open' AND announced IS NULL"
                f" AND priority IN ({','.join('?' * len(allowed))}) ORDER BY priority, first_seen",
                (channel, *allowed))]

    def resolved_unannounced(self, channel):
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT * FROM items WHERE channel=? AND status='done' AND announced IS NOT NULL"
                " AND announced_closed IS NULL ORDER BY closed", (channel,))]

    def mark(self, ids, column, now=None):
        if column not in ("announced", "announced_closed"):
            raise ValueError(column)
        t = iso(now or utcnow())
        with self.lock:
            self.db.executemany(f"UPDATE items SET {column}=? WHERE id=?", [(t, i) for i in ids])

    # --- runs ------------------------------------------------------------------------

    def record_run(self, site, unit, host, result, exit_status, started, finished):
        ok = result == "success"
        with self.lock:
            self.db.execute(
                "INSERT INTO runs (site, unit, host, result, exit_status, started, finished, last_success, runs,"
                " failures) VALUES (?,?,?,?,?,?,?,?,1,?)"
                " ON CONFLICT (site, unit) DO UPDATE SET host=excluded.host, result=excluded.result,"
                " exit_status=excluded.exit_status, started=excluded.started, finished=excluded.finished,"
                " last_success=COALESCE(excluded.last_success, runs.last_success), runs=runs.runs+1,"
                " failures=runs.failures+excluded.failures",
                (site, unit, host, result, exit_status, started, finished, finished if ok else None, 0 if ok else 1))

    def runs(self, site=None):
        q, args = "SELECT * FROM runs", []
        if site:
            q += " WHERE site=?"
            args.append(site)
        with self.lock:
            return [dict(r) for r in self.db.execute(q + " ORDER BY site, unit", args)]

    def run(self, site, unit):
        with self.lock:
            r = self.db.execute("SELECT * FROM runs WHERE site=? AND unit=?", (site, unit)).fetchone()
        return dict(r) if r else None

    # --- meta --------------------------------------------------------------------------

    def get_meta(self, k, default=None):
        with self.lock:
            r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r["v"] if r else default

    def set_meta(self, k, v):
        with self.lock:
            self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v=excluded.v",
                            (k, v))

    def backup(self, path):
        """A consistent copy of the database (safe while the service runs)."""
        with self.lock:
            dest = sqlite3.connect(path)
            try:
                self.db.backup(dest)
            finally:
                dest.close()
