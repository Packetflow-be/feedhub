import datetime
import gzip
import io
import json

import pytest

from feedhub.config import parse, token_hash
from feedhub.store import Store

TOKENS = {"admin": "a" * 32, "netbox": "n" * 32, "patch": "p" * 32, "other": "o" * 32, "mirror": "m" * 32}
NOW = datetime.datetime(2026, 12, 21, 10, 0, tzinfo=datetime.UTC)

WID = "https://wid.cert-bund.de/.well-known/csaf/white/bsi-wid-white.json"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
RSS = "https://filestore.fortinet.com/fortiguard/rss/ir.xml"
DOC_NEW = "https://wid.cert-bund.de/.well-known/csaf/white/2026/wid-sec-w-2026-0001.json"
DOC_OLD = "https://wid.cert-bund.de/.well-known/csaf/white/2020/wid-sec-w-2020-0001.json"
CSAF_FG = "https://filestore.fortinet.com/fortiguard/psirt/csaf_x_fg-ir-26-280.json"


def wid_feed():
    return json.dumps({"feed": {"id": "wid", "entry": [
        {"id": "WID-SEC-W-2026-0001", "updated": "2026-12-20T10:00:00Z", "content": {"src": DOC_NEW}},
        {"id": "WID-SEC-W-2020-0001", "updated": "2020-01-01T10:00:00Z", "content": {"src": DOC_OLD}},
    ]}}).encode()


def epss_csv():
    text = ("#model_version:v2025.03.14,score_date:2026-12-21T12:55:00Z\ncve,epss,percentile\n"
            "CVE-2026-0001,0.91234,0.99900\nCVE-2026-0002,0.00100,0.10000\n")
    return gzip.compress(text.encode())


RSS_BODY = (f'<?xml version="1.0"?><rss xmlns:csaf="https://fortiguard.fortinet.com/rss/ns/csaf" version="2.0">'
            f'<channel><item><title>x</title><csaf:link>{CSAF_FG}</csaf:link></item></channel></rss>').encode()


class Upstream:
    """A fake internet: url → (status, headers, body); records every request."""

    def __init__(self, pages=None):
        self.pages = dict(pages or {})
        self.calls = []

    def __call__(self, url, headers, timeout, verify_tls=True):
        self.calls.append((url, dict(headers)))
        if url not in self.pages:
            return 404, {}, io.BytesIO(b"")
        status, h, body = self.pages[url]
        if callable(body):
            body = body(headers)
        if isinstance(body, Exception):
            raise body
        etag = {k.lower(): v for k, v in h.items()}.get("etag")
        if etag and headers.get("If-None-Match") == etag:
            return 304, {k.lower(): v for k, v in h.items()}, io.BytesIO(b"")
        return status, {k.lower(): v for k, v in h.items()}, io.BytesIO(body)


def internet():
    return Upstream({
        WID: (200, {"Content-Type": "application/json", "ETag": '"w1"'}, wid_feed()),
        KEV: (200, {"Content-Type": "application/json"}, b'{"vulnerabilities": [{"cveID": "CVE-2026-0001"}]}'),
        EPSS: (200, {"Content-Type": "application/gzip"}, epss_csv()),
        RSS: (200, {"Content-Type": "application/rss+xml"}, RSS_BODY),
        DOC_NEW: (200, {"Content-Type": "application/json"}, b'{"document": {"title": "new"}}'),
        DOC_OLD: (200, {"Content-Type": "application/json"}, b'{"document": {"title": "old"}}'),
        CSAF_FG: (200, {"Content-Type": "application/json"}, b'{"document": {"title": "fg"}}'),
        "https://ubuntu.com/security/cves/CVE-2026-0001.json":
            (200, {"Content-Type": "application/json"}, b'{"id": "CVE-2026-0001", "packages": []}'),
        "https://api.github.com/repos/netbox-community/netbox/security-advisories?per_page=100":
            (200, {"Content-Type": "application/json"}, b"[]"),
    })


def make_cfg(tmp_path, **extra):
    data = {
        "database": str(tmp_path / "feedhub.db"),
        "base_url": "https://feed.example.test",
        "mirror": {"extra_sources": [{"name": "fortinet", "kind": "rss", "url": RSS, "every": "1h"}]},
        "tokens": [
            {"name": "admin", "sha256": token_hash(TOKENS["admin"]), "read": ["events", "mirror"],
             "write": ["events"]},
            {"name": "netbox", "sha256": token_hash(TOKENS["netbox"]), "read": ["events", "mirror"],
             "sites": ["s1"]},
            {"name": "patch", "sha256": token_hash(TOKENS["patch"]), "write": ["events"], "sites": ["s1"]},
            {"name": "other", "sha256": token_hash(TOKENS["other"]), "write": ["events"], "sites": ["s2"]},
            {"name": "mirror", "sha256": token_hash(TOKENS["mirror"]), "read": ["mirror"]},
        ],
        "events": {"expected": [{"site": "s1", "unit": "zabbix-status.service", "every": "15m"}]},
    }
    for k, v in extra.items():
        if isinstance(v, dict) and isinstance(data.get(k), dict):
            data[k] = {**data[k], **v}
        else:
            data[k] = v
    return parse(data)


@pytest.fixture
def cfg(tmp_path):
    return make_cfg(tmp_path)


@pytest.fixture
def store(cfg):
    return Store(cfg.database)


@pytest.fixture
def net():
    return internet()


def auth(name):
    return {"Authorization": f"Bearer {TOKENS[name]}"}
