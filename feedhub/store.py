"""SQLite storage. Events lane: events (append-only, numbered), logs. Mirror lane: objects (metadata; the bodies
are files, see mirror.py), the prefetch queue, the EPSS scores. Plus meta (small state)."""
import datetime
import gzip
import json
import sqlite3
import threading
import uuid

SCHEMA = """
CREATE TABLE IF NOT EXISTS meta (k TEXT PRIMARY KEY, v TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS events (
    seq INTEGER PRIMARY KEY AUTOINCREMENT,
    received TEXT NOT NULL,
    site TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL,
    writer TEXT NOT NULL DEFAULT '',
    body TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS events_site ON events (site, seq);
CREATE TABLE IF NOT EXISTS logs (
    id TEXT PRIMARY KEY,
    site TEXT NOT NULL DEFAULT '',
    created TEXT NOT NULL,
    size INTEGER NOT NULL,
    body BLOB NOT NULL
);
CREATE TABLE IF NOT EXISTS objects (
    key TEXT PRIMARY KEY,
    url TEXT NOT NULL,
    host TEXT NOT NULL,
    source TEXT NOT NULL DEFAULT '',
    status INTEGER NOT NULL,
    content_type TEXT NOT NULL DEFAULT '',
    sha256 TEXT NOT NULL DEFAULT '',
    size INTEGER NOT NULL DEFAULT 0,
    fetched_at TEXT NOT NULL,
    origin_fetched_at TEXT NOT NULL,
    last_used TEXT NOT NULL,
    etag TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS objects_used ON objects (source, last_used);
CREATE TABLE IF NOT EXISTS queue (url TEXT PRIMARY KEY, source TEXT NOT NULL DEFAULT '', added TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS epss (cve TEXT PRIMARY KEY, epss TEXT NOT NULL, percentile TEXT NOT NULL);
"""

OBJECT_FIELDS = ("url", "host", "source", "status", "content_type", "sha256", "size", "fetched_at",
                 "origin_fetched_at", "last_used", "etag", "last_modified")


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
        # A new database gets a new id: a reader holding a cursor of another database starts over
        self.db.execute("INSERT OR IGNORE INTO meta (k, v) VALUES ('db_id', ?)", (uuid.uuid4().hex,))
        # 0.1.0 tables (items, runs) stay where they are, unused: a downgrade still finds them.

    # --- events -------------------------------------------------------------------------

    def add_event(self, site, kind, writer, body, now=None):
        """Append one event; returns its number."""
        with self.lock:
            cur = self.db.execute("INSERT INTO events (received, site, kind, writer, body) VALUES (?,?,?,?,?)",
                                  (iso(now or utcnow()), site, kind, writer, json.dumps(body, sort_keys=True)))
            return cur.lastrowid

    def events(self, after=0, sites=None, limit=500, max_bytes=None):
        """Events after a number, oldest first; sites=None means every site. Stops before max_bytes of bodies
        (but returns at least one event)."""
        q, args = "SELECT * FROM events WHERE seq>?", [after]
        if sites is not None:
            if not sites:
                return []
            q += f" AND site IN ({','.join('?' * len(sites))})"
            args += list(sites)
        q += " ORDER BY seq LIMIT ?"
        args.append(limit)
        out, size = [], 0
        with self.lock:
            for r in self.db.execute(q, args):
                size += len(r["body"])
                if max_bytes and out and size > max_bytes:
                    break
                out.append({"seq": r["seq"], "received": r["received"], "site": r["site"], "kind": r["kind"],
                            "writer": r["writer"], "body": json.loads(r["body"])})
        return out

    def event_bounds(self):
        """(oldest, latest) event numbers still held; latest counts deleted ones too (AUTOINCREMENT)."""
        with self.lock:
            r = self.db.execute("SELECT min(seq) lo, max(seq) hi FROM events").fetchone()
            seqrow = self.db.execute("SELECT seq FROM sqlite_sequence WHERE name='events'").fetchone()
        latest = seqrow["seq"] if seqrow else 0
        return (r["lo"] or latest + 1), latest

    def event_counts(self, since):
        with self.lock:
            rows = self.db.execute("SELECT site, kind, count(*) n FROM events WHERE received>=? GROUP BY site, kind",
                                   (iso(since),)).fetchall()
        out = {}
        for r in rows:
            out.setdefault(r["site"], {})[r["kind"]] = r["n"]
        return out

    def purge_events(self, keep_days, log_keep_days, now=None):
        now = now or utcnow()
        with self.lock:
            n = self.db.execute("DELETE FROM events WHERE received<?",
                                (iso(now - datetime.timedelta(days=keep_days)),)).rowcount
            m = self.db.execute("DELETE FROM logs WHERE created<?",
                                (iso(now - datetime.timedelta(days=log_keep_days)),)).rowcount
        return n, m

    # --- logs ---------------------------------------------------------------------------

    def add_log(self, site, text, now=None):
        data = text.encode("utf-8", "replace")
        log_id = uuid.uuid4().hex
        with self.lock:
            self.db.execute("INSERT INTO logs (id, site, created, size, body) VALUES (?,?,?,?,?)",
                            (log_id, site, iso(now or utcnow()), len(data), gzip.compress(data)))
        return log_id

    def log(self, log_id):
        with self.lock:
            r = self.db.execute("SELECT site, created, size, body FROM logs WHERE id=?", (log_id,)).fetchone()
        if not r:
            return None
        return {"site": r["site"], "created": r["created"], "size": r["size"],
                "text": gzip.decompress(r["body"]).decode("utf-8", "replace")}

    # --- mirror objects -----------------------------------------------------------------

    def object(self, key):
        with self.lock:
            r = self.db.execute("SELECT * FROM objects WHERE key=?", (key,)).fetchone()
        return dict(r) if r else None

    def put_object(self, key, **fields):
        cols = ["key"] + [f for f in OBJECT_FIELDS if f in fields]
        vals = [key] + [fields[f] for f in cols[1:]]
        updates = ", ".join(f"{c}=excluded.{c}" for c in cols[1:])
        with self.lock:
            self.db.execute(f"INSERT INTO objects ({', '.join(cols)}) VALUES ({','.join('?' * len(cols))})"
                            f" ON CONFLICT (key) DO UPDATE SET {updates}", vals)

    def update_object(self, key, **fields):
        cols = [f for f in OBJECT_FIELDS if f in fields]
        with self.lock:
            self.db.execute(f"UPDATE objects SET {', '.join(f'{c}=?' for c in cols)} WHERE key=?",
                            [fields[c] for c in cols] + [key])

    def touch_object(self, key, now=None):
        with self.lock:
            self.db.execute("UPDATE objects SET last_used=? WHERE key=?", (iso(now or utcnow()), key))

    def objects(self, source=None, since=None):
        q, args = "SELECT * FROM objects WHERE 1=1", []
        if source is not None:
            q += " AND source=?"
            args.append(source)
        if since:
            q += " AND fetched_at>=?"
            args.append(iso(since))
        with self.lock:
            return [dict(r) for r in self.db.execute(q + " ORDER BY key", args)]

    def stale_lookups(self, fetched_before, used_since, limit):
        """Objects fetched on demand that someone still asks for and that are due to be fetched again."""
        with self.lock:
            return [dict(r) for r in self.db.execute(
                "SELECT * FROM objects WHERE source='' AND fetched_at<? AND last_used>=? ORDER BY fetched_at LIMIT ?",
                (iso(fetched_before), iso(used_since), limit))]

    def drop_unused(self, used_before):
        with self.lock:
            rows = self.db.execute("SELECT key, sha256 FROM objects WHERE source='' AND last_used<?",
                                   (iso(used_before),)).fetchall()
            self.db.execute("DELETE FROM objects WHERE source='' AND last_used<?", (iso(used_before),))
        return [dict(r) for r in rows]

    def used_hashes(self):
        with self.lock:
            return {r["sha256"] for r in self.db.execute("SELECT DISTINCT sha256 FROM objects WHERE sha256!=''")}

    def object_stats(self):
        with self.lock:
            rows = self.db.execute("SELECT source, count(*) n, coalesce(sum(size),0) bytes FROM objects"
                                   " GROUP BY source").fetchall()
        return {r["source"]: {"objects": r["n"], "bytes": r["bytes"]} for r in rows}

    # --- prefetch queue -----------------------------------------------------------------

    def enqueue(self, urls, source, now=None):
        t = iso(now or utcnow())
        with self.lock:
            self.db.executemany("INSERT OR IGNORE INTO queue (url, source, added) VALUES (?,?,?)",
                                [(u, source, t) for u in urls])

    def queued(self, limit):
        with self.lock:
            return [dict(r) for r in self.db.execute("SELECT * FROM queue ORDER BY added, url LIMIT ?", (limit,))]

    def dequeue(self, url):
        with self.lock:
            self.db.execute("DELETE FROM queue WHERE url=?", (url,))

    def queue_length(self):
        with self.lock:
            return self.db.execute("SELECT count(*) FROM queue").fetchone()[0]

    # --- EPSS -----------------------------------------------------------------------------

    def replace_epss(self, rows, date):
        """rows: iterable of (cve, epss, percentile); replaces the whole table in one transaction."""
        with self.lock:
            self.db.execute("BEGIN")
            try:
                self.db.execute("DELETE FROM epss")
                batch = []
                n = 0
                for row in rows:
                    batch.append(row)
                    if len(batch) >= 5000:
                        self.db.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", batch)
                        n += len(batch)
                        batch = []
                if batch:
                    self.db.executemany("INSERT OR REPLACE INTO epss VALUES (?,?,?)", batch)
                    n += len(batch)
                self.db.execute("INSERT INTO meta (k, v) VALUES ('epss:date', ?) ON CONFLICT (k) DO UPDATE"
                                " SET v=excluded.v", (date,))
                self.db.execute("COMMIT")
            except Exception:
                self.db.execute("ROLLBACK")
                raise
        return n

    def epss(self, cves):
        if not cves:
            return []
        with self.lock:
            return [dict(r) for r in self.db.execute(
                f"SELECT * FROM epss WHERE cve IN ({','.join('?' * len(cves))}) ORDER BY cve", list(cves))]

    def epss_count(self):
        with self.lock:
            return self.db.execute("SELECT count(*) FROM epss").fetchone()[0]

    # --- meta -----------------------------------------------------------------------------

    def get_meta(self, k, default=None):
        with self.lock:
            r = self.db.execute("SELECT v FROM meta WHERE k=?", (k,)).fetchone()
        return r["v"] if r else default

    def set_meta(self, k, v):
        with self.lock:
            self.db.execute("INSERT INTO meta (k, v) VALUES (?, ?) ON CONFLICT (k) DO UPDATE SET v=excluded.v",
                            (k, v))

    def meta_prefix(self, prefix):
        with self.lock:
            return {r["k"][len(prefix):]: r["v"] for r in self.db.execute(
                "SELECT k, v FROM meta WHERE k LIKE ? ORDER BY k", (prefix.replace("%", "") + "%",))}

    def backup(self, path):
        """A consistent copy of the database (safe while the service runs). The mirror's object files are not
        in it: they can be fetched again, or carried with `feedhub bundle export`."""
        with self.lock:
            dest = sqlite3.connect(path)
            try:
                self.db.backup(dest)
            finally:
                dest.close()
