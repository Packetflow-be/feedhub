import datetime
import gzip

import pytest
from conftest import CSAF_FG, DOC_NEW, DOC_OLD, NOW, WID, Upstream, make_cfg

from feedhub import worker
from feedhub.mirror import FetchError, Mirror, Miss, NotAllowed, object_key, split_url
from feedhub.store import Store


def test_keys_normalise_the_query():
    assert object_key("api.first.org", "/data/v1/epss", "cve=B&a=1") == "api.first.org/data/v1/epss?a=1&cve=B"
    assert object_key("h.example", "x") == "h.example/x"
    with pytest.raises(NotAllowed):
        split_url("http://plain.example/x")


def test_not_an_open_proxy(cfg, store, net):
    m = Mirror(cfg, store, net)
    with pytest.raises(NotAllowed):
        m.get("evil.example", "x")
    assert net.calls == []


def test_on_demand_cached_then_refetched_after_ttl(cfg, store, net):
    m = Mirror(cfg, store, net)
    obj, stale = m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW)
    assert obj["status"] == 200 and not stale and len(net.calls) == 1
    assert gzip.open(m.path(obj["sha256"])).read() == b'{"id": "CVE-2026-0001", "packages": []}'
    m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW + datetime.timedelta(hours=1))
    assert len(net.calls) == 1  # from the copy
    m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW + datetime.timedelta(hours=13))
    assert len(net.calls) == 2  # older than lookup_ttl


def test_a_404_is_an_answer_and_cached(cfg, store, net):
    m = Mirror(cfg, store, net)
    obj, _ = m.get("ubuntu.com", "security/cves/CVE-1999-9999.json", now=NOW)
    assert obj["status"] == 404
    m.get("ubuntu.com", "security/cves/CVE-1999-9999.json", now=NOW + datetime.timedelta(minutes=5))
    assert len(net.calls) == 1


def test_upstream_down_serves_the_stale_copy(cfg, store, net):
    m = Mirror(cfg, store, net)
    m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW)
    net.pages["https://ubuntu.com/security/cves/CVE-2026-0001.json"] = (200, {}, OSError("down"))
    obj, stale = m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW + datetime.timedelta(days=1))
    assert stale and obj["status"] == 200


def test_server_error_without_copy_raises(cfg, store):
    m = Mirror(cfg, store, Upstream({"https://api.osv.dev/v1/vulns/X": (500, {}, b"")}))
    with pytest.raises(FetchError):
        m.get("api.osv.dev", "v1/vulns/X", now=NOW)


def test_github_gets_its_accept_header_and_token(cfg, store, net, monkeypatch):
    monkeypatch.setenv("GH", "ghp_test")
    cfg.mirror.github_token_env = "GH"
    m = Mirror(cfg, store, net)
    m.get("api.github.com", "repos/netbox-community/netbox/security-advisories", "per_page=100", now=NOW)
    url, headers = net.calls[0]
    assert headers["Accept"] == "application/vnd.github+json" and headers["Authorization"] == "Bearer ghp_test"


def test_sources_refresh_and_queue_their_documents(cfg, store, net):
    m = Mirror(cfg, store, net)
    result = worker.refresh_sources(store, cfg, m, NOW)
    assert result == {"wid": "ok", "kev": "ok", "epss": "ok", "fortinet": "ok"}
    queued = {q["url"] for q in store.queued(100)}
    assert queued == {DOC_NEW, CSAF_FG}  # the 2020 document is older than prefetch_days
    assert m.work_queue(now=NOW) == 2 and store.queue_length() == 0
    obj, _ = m.get(*split_url(DOC_NEW)[:2], now=NOW)
    assert obj["status"] == 200
    assert DOC_OLD not in {c[0] for c in net.calls}
    # not due again within the hour; a conditional GET (ETag) when it is
    assert worker.refresh_sources(store, cfg, m, NOW + datetime.timedelta(minutes=30)) == {}
    worker.refresh_sources(store, cfg, m, NOW + datetime.timedelta(hours=2))
    wid_calls = [h for u, h in net.calls if u == WID]
    assert wid_calls[-1].get("If-None-Match") == '"w1"'


def test_a_source_is_served_from_the_copy_whatever_its_age(cfg, store, net):
    m = Mirror(cfg, store, net)
    worker.refresh_sources(store, cfg, m, NOW)
    n = len(net.calls)
    m.get(*split_url(WID)[:2], now=NOW + datetime.timedelta(days=3))
    assert len(net.calls) == n


def test_failed_source_keeps_the_copy_and_records_why(cfg, store, net):
    m = Mirror(cfg, store, net)
    worker.refresh_sources(store, cfg, m, NOW)
    net.pages[WID] = (503, {}, b"")
    worker.refresh_sources(store, cfg, m, NOW + datetime.timedelta(hours=2))
    st = m.status()["wid"]
    assert "HTTP 503" in st["error"] and st["fetched_at"] == "2026-12-21T10:00:00Z"
    obj, _ = m.get(*split_url(WID)[:2])
    assert obj["status"] == 200


def test_epss_from_the_bulk_file(cfg, store, net):
    m = Mirror(cfg, store, net)
    worker.refresh_sources(store, cfg, m, NOW)
    assert store.epss_count() == 2 and store.get_meta("epss:date") == "2026-12-21"
    a = m.epss_answer("data/v1/epss", "cve=CVE-2026-0002,cve-2026-0001,CVE-2000-1")
    assert [(r["cve"], r["epss"]) for r in a["data"]] == [("CVE-2026-0001", "0.91234"), ("CVE-2026-0002", "0.00100")]
    assert m.epss_answer("data/v1/epss", "cve=CVE-2026-0001&envelope=true") is None  # other params: the API
    assert m.epss_answer("data/v1/other", "cve=CVE-2026-0001") is None


def test_offline_serves_only_the_copy(tmp_path, net):
    cfg = make_cfg(tmp_path, mirror={"offline": True})
    store = Store(cfg.database)
    m = Mirror(cfg, store, net)
    with pytest.raises(Miss):
        m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW)
    assert worker.refresh_sources(store, cfg, m, NOW) == {} and net.calls == []


def test_through_an_upstream_feedhub(tmp_path, monkeypatch):
    monkeypatch.setenv("UP_TOKEN", "u" * 32)
    cfg = make_cfg(tmp_path, mirror={"upstream": {"url": "https://hq.example", "token_env": "UP_TOKEN"}})
    store = Store(cfg.database)
    up = Upstream({"https://hq.example/v1/mirror/ubuntu.com/security/cves/CVE-2026-0001.json":
                   (200, {"X-Feedhub-Fetched-At": "2026-12-20T08:00:00Z", "ETag": '"abc"'}, b"{}")})
    m = Mirror(cfg, store, up)
    obj, _ = m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW)
    url, headers = up.calls[0]
    assert headers["Authorization"] == "Bearer " + "u" * 32 and headers["Accept-Encoding"] == "gzip"
    assert obj["origin_fetched_at"] == "2026-12-20T08:00:00Z"  # when HQ read the origin, not now
    assert obj["url"] == "https://ubuntu.com/security/cves/CVE-2026-0001.json"


def test_purge_drops_unused_lookups_and_orphan_files(cfg, store, net):
    m = Mirror(cfg, store, net)
    worker.refresh_sources(store, cfg, m, NOW)
    m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW)
    later = NOW + datetime.timedelta(days=40)
    dropped, files = m.purge(later)
    assert dropped == 1 and files == 1
    assert store.object(object_key("ubuntu.com", "security/cves/CVE-2026-0001.json")) is None
    assert store.object(object_key(*split_url(WID))) is not None  # sources stay


def test_refresh_lookups_only_those_still_asked_for(cfg, store, net):
    m = Mirror(cfg, store, net)
    m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW)
    n = len(net.calls)
    assert m.refresh_lookups(now=NOW + datetime.timedelta(hours=13)) == 1 and len(net.calls) == n + 1
    assert m.refresh_lookups(now=NOW + datetime.timedelta(days=45)) == 0


def test_body_streamed_not_kept_in_memory(cfg, store):
    big = b"x" * (3 * 1024 * 1024)
    m = Mirror(cfg, store, Upstream({"https://api.osv.dev/v1/vulns/BIG": (200, {}, big)}))
    obj, _ = m.get("api.osv.dev", "v1/vulns/BIG", now=NOW)
    assert obj["size"] == len(big) and len(open(m.path(obj["sha256"]), "rb").read()) < 100_000


def test_redirects_stay_on_allowed_hosts():
    import http.server
    import threading

    from feedhub.mirror import default_opener

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(302)
            self.send_header("Location", "https://evil.example/x" if self.path == "/out" else "/ok")
            self.end_headers()

        def log_message(self, *a):
            pass

    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        status, _, _ = default_opener(f"http://127.0.0.1:{srv.server_port}/out", {}, 5, True, {"127.0.0.1"})
        assert status == 502
    finally:
        srv.shutdown()


def test_cve_records_one_at_a_time_and_nothing_else(cfg, store):
    url = "https://cveawg.mitre.org/api/cve/CVE-2026-53266"
    net = Upstream({url: (200, {"Content-Type": "application/json"}, b'{"dataType": "CVE_RECORD"}')})
    m = Mirror(cfg, store, net)
    obj, stale = m.get("cveawg.mitre.org", "api/cve/CVE-2026-53266", now=NOW)
    assert obj["status"] == 200 and not stale
    m.get("cveawg.mitre.org", "api/cve/CVE-2026-53266", now=NOW + datetime.timedelta(hours=1))
    assert len(net.calls) == 1  # from the copy
    m.get("cveawg.mitre.org", "api/cve/CVE-2026-53266", now=NOW + datetime.timedelta(hours=13))
    assert len(net.calls) == 2  # older than lookup_ttl
    for path in ("api/cve", "api/cve/", "api/cve/CVE-2026-1", "api/cve/CVE-2026-53266/x", "api/cve/CVE-2026-53266\n",
                 "api/cve/../org", "api/cve-id/CVE-2026-53266", "api/org", "x/api/cve/CVE-2026-53266"):
        with pytest.raises(NotAllowed):
            m.get("cveawg.mitre.org", path, now=NOW)
    assert len(net.calls) == 2


def test_fetches_share_one_client(monkeypatch):
    """A client per fetch leaked its CA store: thousands of refreshes ran the host out of memory."""
    import io
    import urllib.request

    from feedhub import mirror

    built = []

    class Fake:
        def open(self, req, timeout):
            r = io.BytesIO(b"{}")
            r.status, r.headers = 200, {}
            return r

    monkeypatch.setattr(urllib.request, "build_opener", lambda *h: built.append(h) or Fake())
    mirror._opener.cache_clear()
    try:
        for i in range(50):
            assert mirror.default_opener(f"https://a.example/{i}", {}, 5, True, {"a.example", "b.example"})[0] == 200
        assert len(built) == 1
        mirror.default_opener("https://a.example/x", {}, 5, False, {"a.example"})
        assert len(built) == 2  # another setting: another client
    finally:
        mirror._opener.cache_clear()
