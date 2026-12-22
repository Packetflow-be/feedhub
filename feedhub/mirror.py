"""The mirror lane: public advisory data, kept and relayed as it was published.

A client asks for ``/v1/mirror/<host>/<path>?<query>`` instead of ``https://<host>/<path>?<query>``; it gets the
upstream bytes. Only allowed hosts (config.DEFAULT_HOSTS, the sources' hosts, ``mirror.allow_hosts``) are fetched:
this is not an open proxy.

- **Sources** (``mirror.sources``) are fetched ahead on a schedule and always served from the copy. After a change:
  a CSAF (ROLIE) feed queues its recent documents, an RSS feed the JSON documents it links (CSAF), the EPSS bulk file
  is loaded so ``api.first.org/data/v1/epss?cve=…`` is answered from it.
- **Anything else** on an allowed host is fetched on demand and cached (``lookup_ttl``); a 404 is cached too.
  Objects someone still asks for are refreshed in the background; ones nobody asked for in ``keep_days`` go.
- **Upstream** (``mirror.upstream``): fetch from another feedhub instead of the internet (a customer site behind
  HQ). **Offline** (``mirror.offline``): never fetch, serve what bundles brought.

Bodies are files, gzip-compressed and named by the SHA-256 of the body (``<data_dir>/objects/ab/<sha>.gz``); the
metadata is in SQLite. ``X-Feedhub-Fetched-At`` says when the origin was read (through upstreams too).
"""
import contextlib
import csv
import datetime
import functools
import gzip
import hashlib
import io
import json
import logging
import os
import re
import ssl
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.parse
import urllib.request

from . import __version__
from .store import iso, parse_iso, utcnow

log = logging.getLogger("feedhub")
CHUNK = 1 << 16
SHA_RE = re.compile(r"^[0-9a-f]{64}$")
JSON_LINK = re.compile(r"https://[^\s\"'<>]+?\.json\b")
BUNDLE_FORMAT = "feedhub-bundle/1"
SIG_NAMESPACE = "feedhub-bundle"


class NotAllowed(Exception):
    pass


class FetchError(Exception):
    def __init__(self, message, status=None):
        super().__init__(message)
        self.status = status


class Miss(Exception):
    """Offline and not in the copy."""


class TooMany(Exception):
    """More new on-demand objects this hour than mirror.new_per_hour."""


def normalize_query(query):
    return urllib.parse.urlencode(sorted(urllib.parse.parse_qsl(query or "", keep_blank_values=True)))


def object_key(host, path, query=""):
    q = normalize_query(query)
    return f"{host}/{path.lstrip('/')}" + (f"?{q}" if q else "")


def split_url(url):
    """(host, path, query) of an https URL."""
    p = urllib.parse.urlsplit(url)
    if p.scheme != "https" or not p.hostname:
        raise NotAllowed(f"not an https URL: {url}")
    return p.hostname.lower(), p.path.lstrip("/"), p.query


def origin_url(host, path, query=""):
    return f"https://{host}/{path.lstrip('/')}" + (f"?{query}" if query else "")


class _Redirects(urllib.request.HTTPRedirectHandler):
    """Follow redirects only to https URLs on allowed hosts (EPSS redirects to a dated file on the same host)."""

    def __init__(self, allowed):
        self.allowed = allowed

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        p = urllib.parse.urlsplit(newurl)
        if self.allowed is not None and (p.scheme != "https" or (p.hostname or "").lower() not in self.allowed):
            raise urllib.error.HTTPError(newurl, 502, f"redirect to a host that is not allowed: {p.hostname}",
                                         headers, fp)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


@functools.lru_cache(maxsize=8)
def _opener(verify_tls, allowed):
    """One opener per setting, shared by every fetch. A new one per fetch loads the CA store each time and does not
    give the memory back (~0.65 MB each): refreshing a few thousand documents ran a 1 GB host out of memory."""
    handlers = [_Redirects(allowed)]
    if not verify_tls:
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    return urllib.request.build_opener(*handlers)


def default_opener(url, headers, timeout, verify_tls=True, allowed=None):
    """(status, headers (lowercase), body file) for a GET; HTTP errors are a status, not an exception. With
    `allowed`, redirects leave those hosts only as an error."""
    req = urllib.request.Request(url, headers=headers)
    try:
        r = _opener(verify_tls, None if allowed is None else frozenset(allowed)) \
            .open(req, timeout=timeout)  # noqa: S310 (allowed hosts only)
    except urllib.error.HTTPError as e:
        return e.code, {k.lower(): v for k, v in e.headers.items()}, io.BytesIO(e.read() or b"")
    h = {k.lower(): v for k, v in r.headers.items()}
    body = gzip.GzipFile(fileobj=r) if h.get("content-encoding") == "gzip" else r
    return r.status, h, body


def feed_entries(text):
    """The entries of a ROLIE feed one at a time, without building the whole document (the WID feed is ~50 MB of
    JSON; parsed at once it takes hundreds of MB)."""
    start = text.find('"entry"')
    if start < 0:
        return
    i = text.find("[", start) + 1
    decoder = json.JSONDecoder()
    n = len(text)
    while i < n:
        while i < n and text[i] in " \t\r\n,":
            i += 1
        if i >= n or text[i] == "]":
            return
        entry, i = decoder.raw_decode(text, i)
        yield entry


class Mirror:
    def __init__(self, cfg, store, opener=None):
        self.cfg = cfg
        self.m = cfg.mirror
        self.store = store
        self.hosts = self.m.hosts()
        if opener is None:
            up_host = {urllib.parse.urlsplit(self.m.upstream.url).hostname} if self.m.upstream else None

            def opener(url, headers, timeout, verify_tls=True):
                # Redirects stay on the upstream feedhub, or on allowed hosts (the token never follows elsewhere)
                return default_opener(url, headers, timeout, verify_tls, up_host or self.hosts)
        self.opener = opener
        self._hour = None
        self._new = 0
        self.source_urls = {}
        for s in self.m.sources:
            host, path, query = split_url(s.url)
            self.source_urls[object_key(host, path, query)] = s

    # --- files --------------------------------------------------------------------------

    def path(self, sha):
        if not SHA_RE.match(sha or ""):
            raise ValueError("bad sha256")
        return os.path.join(self.cfg.objects_dir, sha[:2], f"{sha}.gz")

    def open_text(self, obj):
        with gzip.open(self.path(obj["sha256"]), "rb") as f:
            return f.read()

    def _store_body(self, body, limit=None):
        """Stream a body into the object store; (sha256, size). Larger than `limit`: FetchError, nothing kept."""
        os.makedirs(self.cfg.objects_dir, exist_ok=True)
        h = hashlib.sha256()
        size = 0
        fd, tmp = tempfile.mkstemp(dir=self.cfg.objects_dir, suffix=".part")
        try:
            with os.fdopen(fd, "wb") as raw, gzip.GzipFile(fileobj=raw, mode="wb", mtime=0) as gz:
                while chunk := body.read(CHUNK):
                    h.update(chunk)
                    gz.write(chunk)
                    size += len(chunk)
                    if limit and size > limit:
                        raise FetchError(f"larger than {limit} bytes")
            sha = h.hexdigest()
            dest = self.path(sha)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            os.replace(tmp, dest)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise
        return sha, size

    # --- fetching -----------------------------------------------------------------------

    def allowed(self, host, path=None):
        return host in self.hosts and (path is None or self.m.path_ok(host, path.lstrip("/")))

    def _request(self, host, path, query, old):
        """(url, headers, verify_tls) for the origin, or for the upstream feedhub."""
        headers = {"User-Agent": self.m.user_agent}
        up = self.m.upstream
        if up:
            url = f"{up.url}/v1/mirror/{host}/{path}" + (f"?{query}" if query else "")
            headers["Accept-Encoding"] = "gzip"
            if up.token():
                headers["Authorization"] = f"Bearer {up.token()}"
            if old and old["status"] == 200:
                headers["If-None-Match"] = f'"{old["sha256"]}"'
            return url, headers, up.verify_tls
        url = origin_url(host, path, query)
        if host == "api.github.com":
            headers["Accept"] = "application/vnd.github+json"
            token = os.environ.get(self.m.github_token_env, "") if self.m.github_token_env else ""
            if token and re.fullmatch(r"repos/[^/]+/[^/]+/security-advisories", path.strip("/")):
                headers["Authorization"] = f"Bearer {token}"
        if old and old["status"] == 200:
            if old["etag"]:
                headers["If-None-Match"] = old["etag"]
            if old["last_modified"]:
                headers["If-Modified-Since"] = old["last_modified"]
        return url, headers, True

    def fetch(self, host, path, query="", source="", now=None):
        """Fetch into the store; the object's metadata. 404/410 are kept as an answer; other failures raise."""
        if self.m.offline:
            raise FetchError("offline")
        now = now or utcnow()
        key = object_key(host, path, query)
        old = self.store.object(key)
        url, headers, verify = self._request(host, path, normalize_query(query) if self.m.upstream else query, old)
        try:
            status, h, body = self.opener(url, headers, 300, verify)
        except (OSError, ValueError) as e:  # ValueError: http.client.InvalidURL
            raise FetchError(f"{type(e).__name__}: {e}") from e
        # Through an upstream: when the origin was read there; else now
        origin_at = h.get("x-feedhub-fetched-at") if self.m.upstream else None
        try:
            origin_at = iso(parse_iso(origin_at)) if origin_at else iso(now)
        except ValueError:
            origin_at = iso(now)
        # A background refresh is not a use: keep when someone last asked for it
        common = {"url": origin_url(host, path, query), "host": host, "source": source, "fetched_at": iso(now),
                  "origin_fetched_at": origin_at, "last_used": old["last_used"] if old else iso(now)}
        if status == 304 and old:
            self.store.update_object(key, **common)
            return self.store.object(key)
        if status in (404, 410) and (source or (old and old["status"] == 200) or h.get("x-feedhub-miss")):
            # A source, or something we hold, that is suddenly gone; or an upstream that doesn't hold it (yet):
            # an error, not an answer. The copy stays.
            raise FetchError(f"HTTP {status} from {url}", status)
        if status in (404, 410):
            self.store.put_object(key, status=404, content_type="", sha256="", size=0, etag="", last_modified="",
                                  **common)
            return self.store.object(key)
        if status != 200:
            raise FetchError(f"HTTP {status} from {url}", status)
        sha, size = self._store_body(body, self.m.max_object_bytes)
        ctype = h.get("content-type", "application/octet-stream")
        self.store.put_object(key, status=200, content_type=ctype, sha256=sha, size=size,
                              etag=h.get("etag", "") if not self.m.upstream else "",
                              last_modified=h.get("last-modified", "") if not self.m.upstream else "", **common)
        return self.store.object(key)

    def get(self, host, path, query="", now=None):
        """(object, stale) for a client: from the copy when fresh enough, else fetched; stale when the fetch failed
        and an older copy is served. Raises NotAllowed, Miss (offline, not held) or FetchError."""
        host = host.lower()
        if not self.allowed(host, path):
            raise NotAllowed(f"{host}/{path}")
        now = now or utcnow()
        key = object_key(host, path, query)
        src = self.source_urls.get(key)
        obj = self.store.object(key)
        if obj:
            age = (now - parse_iso(obj["fetched_at"])).total_seconds()
            if src or self.m.offline or age < self.m.lookup_ttl:
                self.store.touch_object(key, now)
                return obj, False
        if self.m.offline:
            raise Miss(key)
        if obj is None and not src:
            hour = now.strftime("%Y%m%d%H")
            if hour != self._hour:
                self._hour, self._new = hour, 0
            if self._new >= self.m.new_per_hour:
                raise TooMany(key)
            self._new += 1
        try:
            obj = self.fetch(host, path, query, src.name if src else "", now)
            self.store.touch_object(key, now)
            return self.store.object(key), False
        except FetchError:
            if obj:
                self.store.touch_object(key, now)
                return obj, True
            raise

    # --- EPSS from the bulk file ----------------------------------------------------------

    def epss_answer(self, path, query):
        """FIRST's API answer for ?cve=a,b from the mirrored bulk file, or None (then the API is asked)."""
        if path.strip("/") != "data/v1/epss":
            return None
        params = dict(urllib.parse.parse_qsl(query or ""))
        if set(params) - {"cve"} or not params.get("cve") or not self.store.epss_count():
            return None
        cves = sorted({c.strip().upper() for c in params["cve"].split(",") if c.strip()})[:2000]
        date = self.store.get_meta("epss:date", "")
        data = [{"cve": r["cve"], "epss": r["epss"], "percentile": r["percentile"], "date": date}
                for r in self.store.epss(cves)]
        return {"status": "OK", "status-code": 200, "version": "1.0", "access": "public", "total": len(data),
                "offset": 0, "limit": len(cves), "data": data}

    def load_epss(self, obj):
        """The EPSS bulk file (CSV, gzip) into the table; returns rows loaded."""
        raw = self.open_text(obj)
        if raw[:2] == b"\x1f\x8b":
            raw = gzip.decompress(raw)
        text = io.StringIO(raw.decode("utf-8", "replace"))
        first = text.readline()
        date = ""
        m = re.search(r"score_date:(\d{4}-\d{2}-\d{2})", first)
        if m:
            date = m.group(1)
        else:
            text.seek(0)
        reader = csv.DictReader(text)
        rows = ((r["cve"].strip().upper(), r["epss"].strip(), r["percentile"].strip())
                for r in reader if r.get("cve", "").startswith("CVE-"))
        return self.store.replace_epss(rows, date)

    # --- sources (scheduled) --------------------------------------------------------------

    def refresh_source(self, src, now=None):
        """Fetch a source; after a change, queue what it links and load EPSS. Returns the object."""
        now = now or utcnow()
        host, path, query = split_url(src.url)
        before = self.store.object(object_key(host, path, query))
        obj = self.fetch(host, path, query, src.name, now)
        changed = not before or before["sha256"] != obj["sha256"]
        if obj["status"] != 200:
            raise FetchError(f"{src.name}: HTTP {obj['status']}")
        if changed or (src.kind == "epss" and not self.store.epss_count()):
            self.after_change(src, obj, now)
        return obj

    def after_change(self, src, obj, now=None):
        now = now or utcnow()
        if src.kind == "csaf-rolie":
            since = now - datetime.timedelta(days=self.m.prefetch_days)
            urls = []
            for entry in feed_entries(self.open_text(obj).decode("utf-8", "replace")):
                when = entry.get("updated") or entry.get("published")
                try:
                    recent = when and parse_iso(when) >= since
                except ValueError:
                    recent = False
                url = (entry.get("content") or {}).get("src", "")
                if recent and url.startswith("https://"):
                    urls.append(url)
            self._queue_missing(urls, src.name)
        elif src.kind == "rss":
            text = self.open_text(obj).decode("utf-8", "replace")
            self._queue_missing(sorted(set(JSON_LINK.findall(text))), src.name)
        elif src.kind == "epss":
            n = self.load_epss(obj)
            log.info("EPSS: %s scores loaded", n)

    def _queue_missing(self, urls, source):
        todo = []
        for u in urls:
            try:
                host, path, query = split_url(u)
            except NotAllowed:
                continue
            if self.allowed(host, path) and not self.store.object(object_key(host, path, query)):
                todo.append(u)
        if todo:
            self.store.enqueue(todo, source)

    def work_queue(self, limit=None, now=None):
        """Fetch queued documents (linked from sources); returns how many were fetched."""
        n = 0
        for q in self.store.queued(limit or self.m.prefetch_per_tick):
            try:
                host, path, query = split_url(q["url"])
                if self.allowed(host, path):
                    self.fetch(host, path, query, "", now)
                    n += 1
            except (FetchError, NotAllowed) as e:
                log.info("prefetch %s: %s", q["url"], e)
            self.store.dequeue(q["url"])
        return n

    def refresh_lookups(self, now=None):
        """Objects fetched on demand that are still asked for: fetched again before they are needed."""
        now = now or utcnow()
        n = 0
        due = self.store.stale_lookups(now - datetime.timedelta(seconds=self.m.lookup_ttl),
                                       now - datetime.timedelta(days=self.m.keep_days), self.m.refresh_per_tick)
        for obj in due:
            host, path, query = split_url(obj["url"])
            try:
                self.fetch(host, path, query, "", now)
                n += 1
            except FetchError as e:
                log.info("refresh %s: %s", obj["key"], e)
        return n

    def purge(self, now=None):
        """Drop objects nobody asked for in keep_days, and body files no object names."""
        now = now or utcnow()
        dropped = self.store.drop_unused(now - datetime.timedelta(days=self.m.keep_days))
        used = self.store.used_hashes()
        removed = 0
        young = now.timestamp() - 3600  # a body written in the last hour may be waiting for its row
        if os.path.isdir(self.cfg.objects_dir):
            for sub in os.listdir(self.cfg.objects_dir):
                d = os.path.join(self.cfg.objects_dir, sub)
                if not os.path.isdir(d):
                    continue
                for name in os.listdir(d):
                    sha = name.removesuffix(".gz")
                    f = os.path.join(d, name)
                    if name.endswith(".gz") and sha not in used and os.path.getmtime(f) < young:
                        os.unlink(f)
                        removed += 1
        return len(dropped), removed

    def status(self):
        """Per source: when it was read, its size, the last error."""
        out = {}
        for s in self.m.sources:
            host, path, query = split_url(s.url)
            obj = self.store.object(object_key(host, path, query))
            out[s.name] = {
                "kind": s.kind, "url": s.url, "attribution": s.attribution,
                "fetched_at": obj["origin_fetched_at"] if obj else None,
                "size": obj["size"] if obj else None,
                "error": self.store.get_meta(f"source:{s.name}:error") or None,
            }
        return out


# --- bundles (offline sites) ----------------------------------------------------------------

def export_bundle(cfg, store, dest, since=None, sign_key=None):
    """A tar of the copy: manifest.json, manifest.json.sig (when signed), objects/<sha>.gz. Returns objects."""
    mirror = Mirror(cfg, store)
    objs = [o for o in store.objects(since=since) if o["status"] in (200, 404)]
    manifest = {
        "format": BUNDLE_FORMAT, "created": iso(utcnow()), "from": cfg.base_url, "feedhub": __version__,
        "epss_date": store.get_meta("epss:date", ""),
        "objects": [{k: o[k] for k in ("key", "url", "host", "source", "status", "content_type", "sha256", "size",
                                       "fetched_at", "origin_fetched_at")} for o in objs],
    }
    data = json.dumps(manifest, indent=1, sort_keys=True).encode()
    with tempfile.TemporaryDirectory() as tmp:
        mpath = os.path.join(tmp, "manifest.json")
        with open(mpath, "wb") as f:
            f.write(data)
        if sign_key:
            subprocess.run(["ssh-keygen", "-q", "-Y", "sign", "-f", sign_key, "-n", SIG_NAMESPACE, mpath],
                           check=True, capture_output=True)
        with tarfile.open(dest, "w") as tar:
            tar.add(mpath, arcname="manifest.json")
            if sign_key:
                tar.add(mpath + ".sig", arcname="manifest.json.sig")
            seen = set()
            for o in objs:
                if o["sha256"] and o["sha256"] not in seen:
                    seen.add(o["sha256"])
                    tar.add(mirror.path(o["sha256"]), arcname=f"objects/{o['sha256']}.gz")
    return len(objs)


def _verify(tar, manifest_bytes, allowed_signers, identity):
    try:
        sig = tar.extractfile("manifest.json.sig").read()
    except KeyError as e:
        raise ValueError("the bundle is not signed") from e
    with tempfile.TemporaryDirectory() as tmp:
        sp = os.path.join(tmp, "manifest.json.sig")
        with open(sp, "wb") as f:
            f.write(sig)
        r = subprocess.run(["ssh-keygen", "-Y", "verify", "-f", allowed_signers, "-I", identity, "-n",
                            SIG_NAMESPACE, "-s", sp], input=manifest_bytes, capture_output=True)
        if r.returncode != 0:
            raise ValueError(f"signature not valid: {r.stderr.decode(errors='replace').strip()}")


def import_bundle(cfg, store, src, allowed_signers=None, identity=None, now=None):
    """Objects from a bundle that are newer than the copy; each body checked against its SHA-256. Returns
    {imported, skipped}. With allowed_signers, the manifest's signature must verify (ssh-keygen -Y)."""
    now = now or utcnow()
    mirror = Mirror(cfg, store)
    if not allowed_signers and cfg.mirror.bundle_signers:
        allowed_signers, identity = cfg.mirror.bundle_signers, identity or cfg.mirror.bundle_identity
    counts = {"imported": 0, "skipped": 0}
    epss_changed = None
    with tarfile.open(src, "r:*") as tar:
        manifest_bytes = tar.extractfile("manifest.json").read()
        if allowed_signers:
            _verify(tar, manifest_bytes, allowed_signers, identity or "feedhub")
        manifest = json.loads(manifest_bytes)
        if manifest.get("format") != BUNDLE_FORMAT:
            raise ValueError(f"not a feedhub bundle: {manifest.get('format')!r}")
        for o in manifest["objects"]:
            host, path, query = split_url(o["url"])
            key = object_key(host, path, query)
            old = store.object(key)
            if old and old["origin_fetched_at"] >= o["origin_fetched_at"]:
                counts["skipped"] += 1
                continue
            if o["status"] == 200:
                if not SHA_RE.match(o["sha256"]):
                    raise ValueError(f"bad sha256 for {key}")
                dest = mirror.path(o["sha256"])
                if not os.path.exists(dest):
                    member = tar.extractfile(f"objects/{o['sha256']}.gz")
                    with gzip.GzipFile(fileobj=member) as body:
                        data = body.read()
                    if hashlib.sha256(data).hexdigest() != o["sha256"]:
                        raise ValueError(f"{key}: the body does not match its sha256")
                    mirror._store_body(io.BytesIO(data))
            src_name = mirror.source_urls[key].name if key in mirror.source_urls else ""
            store.put_object(key, url=o["url"], host=host, source=src_name, status=o["status"],
                             content_type=o.get("content_type", ""), sha256=o["sha256"], size=o.get("size", 0),
                             fetched_at=o["fetched_at"], origin_fetched_at=o["origin_fetched_at"],
                             last_used=iso(now), etag="", last_modified="")
            counts["imported"] += 1
            src_cfg = mirror.source_urls.get(key)
            if src_cfg and src_cfg.kind == "epss" and o["status"] == 200:
                epss_changed = store.object(key)
    if epss_changed:
        mirror.load_epss(epss_changed)
    return counts
