"""Configuration: one YAML file, secrets only by the name of an environment variable.

    database: /var/lib/feedhub/feedhub.db
    base_url: https://feed.internal.packetflow.be
    timezone: Europe/Brussels
    channels:
      advisories:
        title: Advisories
        retention_days: 30
        teams: {webhook_env: FEEDHUB_TEAMS_ADVISORIES, immediate: p1, digest: p2, digest_at: "07:00"}
      patching: {title: Patching}
      runs:
        title: Automation runs
        teams: {webhook_env: FEEDHUB_TEAMS_RUNS, immediate: p2, resolved: true}
    tokens:
      - {name: louis, sha256: <hex>, read: ["*"]}
      - {name: patch, sha256: <hex>, write: [patching]}
    runs:
      channel: runs
      expected:
        - {site: pack00bel, unit: patch-site-pack.service, every: 1d}
    collectors:
      patchmap: {url: https://netbox.internal.packetflow.be, token_env: FEEDHUB_NETBOX_TOKEN,
                 site: pack00bel, channel: advisories, every: 15m}

Tokens are stored as the SHA-256 of the token (``feedhub hash-token``), never the token itself.
"""
import hashlib
import hmac
import re
from dataclasses import dataclass, field

import yaml

PRIORITIES = ("p1", "p2", "p3", "p4")
NAME_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,39}$")
DURATION_RE = re.compile(r"^(\d+)\s*([smhd]?)$")
UNITS = {"": 1, "s": 1, "m": 60, "h": 3600, "d": 86400}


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


def rank(priority):
    """0 for p1 … 3 for p4: lower is more urgent."""
    return PRIORITIES.index(priority)


@dataclass
class Teams:
    webhook_env: str
    immediate: str | None = "p1"  # open items this urgent or more: one card right away
    digest: str | None = None  # open items this urgent or more, not sent at once: one card a day at digest_at
    digest_at: str = "07:00"
    resolved: bool = False  # a card when an item that was announced closes


@dataclass
class Channel:
    name: str
    title: str
    retention_days: int = 30  # done items stay in the feeds this long
    keep_days: int = 365  # and in the database this long
    teams: Teams | None = None


@dataclass
class Token:
    name: str
    sha256: str
    read: list = field(default_factory=list)
    write: list = field(default_factory=list)

    def can(self, mode, channel):
        allowed = self.read if mode == "read" else self.write
        return "*" in allowed or channel in allowed


@dataclass
class Expected:
    site: str
    unit: str
    every: int


@dataclass
class Patchmap:
    url: str
    token_env: str
    site: str
    channel: str = "advisories"
    every: int = 900
    verify_tls: bool = True


@dataclass
class Config:
    database: str
    base_url: str = "http://localhost:8080"
    timezone: str = "Europe/Brussels"
    tick: int = 60
    channels: dict = field(default_factory=dict)
    tokens: list = field(default_factory=list)
    runs_channel: str = "runs"
    expected: list = field(default_factory=list)
    patchmap: Patchmap | None = None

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


def _priority(value, where):
    if value is None:
        return None
    if value not in PRIORITIES:
        raise ConfigError(f"{where}: priority must be one of {', '.join(PRIORITIES)}")
    return value


def parse(data):
    if not isinstance(data, dict) or not data.get("database"):
        raise ConfigError("database is required")
    cfg = Config(
        database=data["database"],
        base_url=str(data.get("base_url", "http://localhost:8080")).rstrip("/"),
        timezone=data.get("timezone", "Europe/Brussels"),
        tick=seconds(data.get("tick", 60)),
    )
    for name, c in (data.get("channels") or {}).items():
        if not NAME_RE.match(name):
            raise ConfigError(f"channel name {name!r}: lowercase letters, digits, - and _")
        c = c or {}
        teams = None
        if c.get("teams"):
            t = c["teams"]
            if not t.get("webhook_env"):
                raise ConfigError(f"channel {name}: teams needs webhook_env")
            if isinstance(t.get("digest_at"), int):  # YAML 1.1 reads an unquoted 19:00 as 1140 (base 60)
                t = {**t, "digest_at": f"{t['digest_at'] // 60:02d}:{t['digest_at'] % 60:02d}"}
            if not re.match(r"^\d{2}:\d{2}$", str(t.get("digest_at", "07:00"))):
                raise ConfigError(f"channel {name}: digest_at is HH:MM")
            teams = Teams(
                webhook_env=t["webhook_env"],
                immediate=_priority(t.get("immediate", "p1"), f"channel {name} immediate"),
                digest=_priority(t.get("digest"), f"channel {name} digest"),
                digest_at=str(t.get("digest_at", "07:00")),
                resolved=bool(t.get("resolved", False)),
            )
        cfg.channels[name] = Channel(
            name=name,
            title=c.get("title", name.capitalize()),
            retention_days=int(c.get("retention_days", 30)),
            keep_days=int(c.get("keep_days", 365)),
            teams=teams,
        )
    for t in data.get("tokens") or []:
        if not t.get("name") or not re.match(r"^[0-9a-f]{64}$", str(t.get("sha256", ""))):
            raise ConfigError("each token needs a name and a sha256 (64 hex characters)")
        for mode in ("read", "write"):
            for ch in t.get(mode) or []:
                if ch != "*" and ch not in cfg.channels:
                    raise ConfigError(f"token {t['name']}: unknown channel {ch!r}")
        cfg.tokens.append(Token(name=t["name"], sha256=t["sha256"], read=list(t.get("read") or []),
                                write=list(t.get("write") or [])))
    if len({t.sha256 for t in cfg.tokens}) != len(cfg.tokens):
        raise ConfigError("two tokens have the same hash")
    runs = data.get("runs") or {}
    cfg.runs_channel = runs.get("channel", "runs")
    for e in runs.get("expected") or []:
        if not e.get("unit") or not e.get("every"):
            raise ConfigError("runs.expected entries need unit and every")
        cfg.expected.append(Expected(site=e.get("site", ""), unit=e["unit"], every=seconds(e["every"])))
    if cfg.expected and cfg.runs_channel not in cfg.channels:
        raise ConfigError(f"runs.expected needs the channel {cfg.runs_channel!r}")
    pm = (data.get("collectors") or {}).get("patchmap")
    if pm:
        for k in ("url", "token_env", "site"):
            if not pm.get(k):
                raise ConfigError(f"collectors.patchmap needs {k}")
        cfg.patchmap = Patchmap(url=pm["url"].rstrip("/"), token_env=pm["token_env"], site=pm["site"],
                                channel=pm.get("channel", "advisories"), every=seconds(pm.get("every", "15m")),
                                verify_tls=bool(pm.get("verify_tls", True)))
        if cfg.patchmap.channel not in cfg.channels:
            raise ConfigError(f"collectors.patchmap: unknown channel {cfg.patchmap.channel!r}")
    return cfg


def load(path):
    with open(path) as f:
        return parse(yaml.safe_load(f))
