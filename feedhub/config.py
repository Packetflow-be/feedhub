"""Configuration: one YAML file, secrets only by the name of an environment variable.

Two lanes, each on or off:

    database: /var/lib/feedhub/feedhub.db
    base_url: https://feed.internal.example.com
    mirror:                       # public advisory data, relayed as it is published
      public: false               # true: anyone may read the mirror lane (no token)
      offline: false              # true: never fetch; serve what bundles brought in
      upstream: {url: https://feed.example.com, token_env: FEEDHUB_UPSTREAM_TOKEN}   # another feedhub
      sources:                    # fetched ahead on a schedule (default: WID, KEV, EPSS)
        - {name: fortinet-psirt, kind: rss, url: https://filestore.fortinet.com/fortiguard/rss/ir.xml, every: 1h}
    events:                       # what sites report (runs, items, syncs), pulled by NetBox
      keep_days: 30
    tokens:
      - {name: netbox-pack, sha256: <hex>, read: [events, mirror], sites: [pack00bel]}
      - {name: patch, sha256: <hex>, write: [events], sites: [pack00bel]}

Tokens are stored as the SHA-256 of the token (``feedhub hash-token``), never the token itself.

A 0.1.0 configuration still loads: its channels and patchmap collector are ignored (to-dos live in NetBox now),
channel names in a token's read/write become the events and mirror scopes, ``runs.expected`` becomes
``events.expected``. ``check-config`` lists what it read differently or ignored.
"""
import hashlib
import hmac
import os
import re
import urllib.parse
from dataclasses import dataclass, field

import yaml

NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
DURATION_RE = re.compile(r"^(\d+)\s*([smhd]?)$")
UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}
SCOPES = ("mirror", "events")
KINDS = ("file", "csaf-rolie", "rss", "epss")

# Where the advisory data comes from. Every host here (and every source's host) may be fetched on demand.
DEFAULT_HOSTS = (
    "wid.cert-bund.de",  # CERT-Bund WID: CSAF feed and documents
    "www.cisa.gov",  # CISA KEV
    "api.first.org",  # FIRST EPSS API (answered from the EPSS bulk file when it is mirrored)
    "epss.empiricalsecurity.com",  # EPSS bulk file
    "api.github.com",  # repository security advisories
    "ubuntu.com",  # Ubuntu CVE tracker
    "api.osv.dev",  # OSV (Debian and others)
    "cveawg.mitre.org",  # CVE records (kernel.org's say which stable release has the fix)
)
# What may be asked of the default hosts (a regular expression on the path, without the leading /). A host
# without a rule here (a source's host, allow_hosts) allows any path; mirror.paths adds or replaces rules.
DEFAULT_PATHS = {
    "wid.cert-bund.de": r"\.well-known/csaf/",
    "www.cisa.gov": r"sites/default/files/feeds/",
    "api.first.org": r"data/v1/epss$",
    "epss.empiricalsecurity.com": r"epss_scores-[0-9a-z.-]+$",
    "api.github.com": r"repos/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security-advisories$",
    "ubuntu.com": r"security/cves/CVE-\d{4}-\d{4,}\.json$",
    "api.osv.dev": r"v1/vulns/[A-Za-z0-9._:-]+$",
    "cveawg.mitre.org": r"api/cve/CVE-\d{4}-\d{4,}\Z",
}
DEFAULT_SOURCES = (
    {"name": "wid", "kind": "csaf-rolie", "every": "1h",
     "url": "https://wid.cert-bund.de/.well-known/csaf/white/bsi-wid-white.json",
     "attribution": "CERT-Bund WID (BSI), CSAF TLP:CLEAR"},
    {"name": "kev", "kind": "file", "every": "6h",
     "url": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
     "attribution": "CISA Known Exploited Vulnerabilities catalog"},
    {"name": "epss", "kind": "epss", "every": "1d",
     "url": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
     "attribution": "FIRST EPSS (Exploit Prediction Scoring System)"},
)


class ConfigError(ValueError):
    pass


def seconds(value):
    """900 from 900, '900', '15m'; also '1d', '12h'."""
    if isinstance(value, int):
        return value
    m = DURATION_RE.match(str(value).strip())
    if not m:
        raise ConfigError(f"not a duration: {value!r} (use 30s, 15m, 12h, 1d)")
    return int(m.group(1)) * UNITS[m.group(2)]


def token_hash(token):
    return hashlib.sha256(token.encode()).hexdigest()


@dataclass
class Token:
    name: str
    sha256: str
    read: list = field(default_factory=list)  # scopes: mirror, events
    write: list = field(default_factory=list)  # scopes: events
    sites: list = field(default_factory=lambda: ["*"])

    def can(self, mode, scope):
        return scope in (self.read if mode == "read" else self.write)

    def site_ok(self, site):
        return "*" in self.sites or site in self.sites

    @property
    def all_sites(self):
        return "*" in self.sites


@dataclass
class Source:
    name: str
    kind: str
    url: str
    every: int
    attribution: str = ""

    @property
    def host(self):
        return urllib.parse.urlsplit(self.url).hostname


@dataclass
class Upstream:
    url: str
    token_env: str = ""
    verify_tls: bool = True

    def token(self):
        return os.environ.get(self.token_env, "") if self.token_env else ""


@dataclass
class Mirror:
    enabled: bool = True
    public: bool = False
    offline: bool = False
    upstream: Upstream | None = None
    sources: list = field(default_factory=list)
    allow_hosts: list = field(default_factory=list)
    lookup_ttl: int = 12 * 3600  # an object fetched on demand is fetched again when asked after this long
    keep_days: int = 30  # objects fetched on demand and not asked for in this long are dropped
    prefetch_days: int = 120  # CSAF feeds: documents of entries updated this recently are fetched ahead
    prefetch_per_tick: int = 200
    refresh_per_tick: int = 100
    github_token_env: str = ""
    user_agent: str = "Mozilla/5.0 (compatible; feedhub)"  # CISA refuses library default user agents
    paths: dict = field(default_factory=dict)  # host → compiled path rule
    max_object_bytes: int = 256 * 1024 * 1024  # the WID feed is ~55 MB
    new_per_hour: int = 2000  # new objects fetched on demand per hour (all clients): more is a 429
    bundle_signers: str = ""  # allowed_signers file: bundles must be signed by it (offline sites)
    bundle_identity: str = "feedhub"

    def hosts(self):
        return set(DEFAULT_HOSTS) | {s.host for s in self.sources} | set(self.allow_hosts)

    def path_ok(self, host, path):
        rule = self.paths.get(host)
        return rule is None or bool(rule.match(path))

    def source(self, name):
        return next((s for s in self.sources if s.name == name), None)


@dataclass
class Expected:
    site: str
    unit: str
    every: int


@dataclass
class Events:
    enabled: bool = True
    keep_days: int = 30  # events NetBox has not pulled by then are lost (it opens a to-do when that happens)
    log_keep_days: int = 14
    max_log_bytes: int = 1024 * 1024
    max_body_bytes: int = 5 * 1024 * 1024  # a POST larger than this is refused (413) before it is read
    page_bytes: int = 4 * 1024 * 1024  # /v1/events pages stop near this size (at least one event)
    expected: list = field(default_factory=list)  # runs that don't say how often they run: every from here

    def every_for(self, site, unit):
        for e in self.expected:
            if e.unit == unit and e.site in ("", site):
                return e.every
        return None


@dataclass
class Config:
    database: str
    data_dir: str = ""
    base_url: str = "http://localhost:8080"
    timezone: str = "Europe/Brussels"
    tick: int = 60
    mirror: Mirror = field(default_factory=Mirror)
    events: Events = field(default_factory=Events)
    tokens: list = field(default_factory=list)
    notes: list = field(default_factory=list)  # for check-config: 0.1.0 settings read differently or ignored

    def token(self, presented):
        """The Token for a presented secret, else None (constant-time compare)."""
        if not presented:
            return None
        h = token_hash(presented)
        found = None
        for t in self.tokens:
            if hmac.compare_digest(t.sha256, h):
                found = t
        return found

    @property
    def objects_dir(self):
        return os.path.join(self.data_dir, "objects")


def _source(s, where):
    if not isinstance(s, dict):
        raise ConfigError(f"{where}: a mapping with name, kind, url")
    for k in ("name", "kind", "url"):
        if not s.get(k):
            raise ConfigError(f"{where}: {k} is required")
    if not NAME_RE.match(s["name"]):
        raise ConfigError(f"{where}: name {s['name']!r}: lowercase letters, digits, - and _")
    if s["kind"] not in KINDS:
        raise ConfigError(f"{where}: kind must be one of {', '.join(KINDS)}")
    parts = urllib.parse.urlsplit(s["url"])
    if parts.scheme != "https" or not parts.hostname:
        raise ConfigError(f"{where}: url must be https://")
    return Source(name=s["name"], kind=s["kind"], url=s["url"], every=seconds(s.get("every", "1h")),
                  attribution=str(s.get("attribution", "")))


def _mirror(data, cfg):
    m = data.get("mirror")
    if m is False:
        return Mirror(enabled=False)
    m = m or {}
    up = None
    if m.get("upstream"):
        u = m["upstream"]
        if not str(u.get("url", "")).startswith(("https://", "http://")):
            raise ConfigError("mirror.upstream needs a url")
        up = Upstream(url=u["url"].rstrip("/"), token_env=u.get("token_env", ""),
                      verify_tls=bool(u.get("verify_tls", True)))
    raw_sources = m["sources"] if "sources" in m else list(DEFAULT_SOURCES)
    sources = [_source(s, f"mirror.sources[{i}]") for i, s in enumerate(raw_sources or [])]
    if len({s.name for s in sources}) != len(sources):
        raise ConfigError("mirror.sources: names must be unique")
    for s in m.get("extra_sources") or []:  # the defaults plus these
        sources.append(_source(s, "mirror.extra_sources"))
    hosts = [str(h).lower() for h in m.get("allow_hosts") or []]
    for h in hosts:
        if not HOST_RE.match(h):
            raise ConfigError(f"mirror.allow_hosts: {h!r} is not a host name")
    paths = {}
    for h, rule in {**DEFAULT_PATHS, **(m.get("paths") or {})}.items():
        if rule in (None, "", "*"):
            continue  # any path on this host
        try:
            paths[str(h).lower()] = re.compile(str(rule))
        except re.error as e:
            raise ConfigError(f"mirror.paths[{h}]: {e}") from None
    public = bool(m.get("public", False))
    if public and m.get("github_token_env"):
        # Anyone could make feedhub ask GitHub with that token (and cache the answer for everyone)
        raise ConfigError("mirror.github_token_env cannot be used with mirror.public")
    return Mirror(
        enabled=bool(m.get("enabled", True)),
        public=public,
        offline=bool(m.get("offline", False)),
        upstream=up,
        sources=sources,
        allow_hosts=hosts,
        lookup_ttl=seconds(m.get("lookup_ttl", "12h")),
        keep_days=int(m.get("keep_days", 30)),
        prefetch_days=int(m.get("prefetch_days", 120)),
        prefetch_per_tick=int(m.get("prefetch_per_tick", 200)),
        refresh_per_tick=int(m.get("refresh_per_tick", 100)),
        github_token_env=m.get("github_token_env", ""),
        user_agent=m.get("user_agent", Mirror.user_agent),
        paths=paths,
        max_object_bytes=int(m.get("max_object_bytes", 256 * 1024 * 1024)),
        new_per_hour=int(m.get("new_per_hour", 2000)),
        bundle_signers=str(m.get("bundle_signers", "")),
        bundle_identity=str(m.get("bundle_identity", "feedhub")),
    )


def _events(data, cfg):
    e = data.get("events")
    if e is False:
        return Events(enabled=False)
    e = e or {}
    expected = []
    legacy = (data.get("runs") or {}).get("expected") or []
    if legacy:
        cfg.notes.append("runs.expected: read as events.expected")
    for x in list(e.get("expected") or []) + list(legacy):
        if not x.get("unit") or not x.get("every"):
            raise ConfigError("events.expected entries need unit and every")
        expected.append(Expected(site=x.get("site", ""), unit=x["unit"], every=seconds(x["every"])))
    return Events(
        enabled=bool(e.get("enabled", True)),
        keep_days=int(e.get("keep_days", 30)),
        log_keep_days=int(e.get("log_keep_days", 14)),
        max_log_bytes=int(e.get("max_log_bytes", 1024 * 1024)),
        max_body_bytes=int(e.get("max_body_bytes", 5 * 1024 * 1024)),
        page_bytes=int(e.get("page_bytes", 4 * 1024 * 1024)),
        expected=expected,
    )


def _scopes(values, mode, name, cfg):
    """mirror/events; a 0.1.0 channel name (or *) maps to the scopes that replaced it."""
    out = []
    for v in values or []:
        if v in SCOPES:
            out.append(v)
        elif v == "*" or NAME_RE.match(str(v)):
            out += ["events", "mirror"] if mode == "read" else ["events"]
            cfg.notes.append(f"token {name}: {mode} {v!r} read as {'events, mirror' if mode == 'read' else 'events'}")
        else:
            raise ConfigError(f"token {name}: {mode} {v!r} is not a scope ({', '.join(SCOPES)})")
    out = sorted(set(out))
    if mode == "write" and "mirror" in out:
        raise ConfigError(f"token {name}: the mirror lane is read-only")
    return out


def parse(data):
    if not isinstance(data, dict) or not data.get("database"):
        raise ConfigError("database is required")
    db = data["database"]
    cfg = Config(
        database=db,
        data_dir=data.get("data_dir") or (os.path.dirname(os.path.abspath(db)) if db != ":memory:" else ""),
        base_url=str(data.get("base_url", "http://localhost:8080")).rstrip("/"),
        timezone=data.get("timezone", "Europe/Brussels"),
        tick=seconds(data.get("tick", 60)),
    )
    for old in ("channels", "collectors"):
        if data.get(old):
            cfg.notes.append(f"{old}: to-dos, matching and Teams moved to NetBox (netbox-patchmap)")
    cfg.mirror = _mirror(data, cfg)
    cfg.events = _events(data, cfg)
    for t in data.get("tokens") or []:
        if not t.get("name") or not re.match(r"^[0-9a-f]{64}$", str(t.get("sha256", ""))):
            raise ConfigError("each token needs a name and a sha256 (64 hex characters)")
        if "sites" in t and not t["sites"]:
            raise ConfigError(f"token {t['name']}: sites is empty (leave it out for every site)")
        sites = [str(s) for s in t.get("sites") or ["*"]]
        cfg.tokens.append(Token(name=t["name"], sha256=t["sha256"], read=_scopes(t.get("read"), "read", t["name"], cfg),
                                write=_scopes(t.get("write"), "write", t["name"], cfg), sites=sites))
    if len({t.sha256 for t in cfg.tokens}) != len(cfg.tokens):
        raise ConfigError("two tokens have the same hash")
    if len({t.name for t in cfg.tokens}) != len(cfg.tokens):
        raise ConfigError("two tokens have the same name")
    if cfg.mirror.public and cfg.events.enabled:
        # Not an error: a public mirror next to an internal events lane is possible behind a proxy that only
        # publishes /v1/mirror. Said out loud so nobody publishes the events lane by accident.
        cfg.notes.append("mirror.public with events on: publish only /v1/mirror and /v1/sources")
    return cfg


def load(path):
    with open(path) as f:
        return parse(yaml.safe_load(f))
