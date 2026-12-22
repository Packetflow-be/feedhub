import gzip

import pytest
from conftest import NOW, TOKENS, WID, auth, make_cfg
from fastapi.testclient import TestClient

from feedhub import worker
from feedhub.app import create_app
from feedhub.store import Store


@pytest.fixture
def client(cfg, store, net):
    return TestClient(create_app(cfg, store, background=False, opener=net))


def test_healthz_needs_no_token(client):
    r = client.get("/healthz").json()
    assert r["status"] == "ok" and r["version"] == "0.2.2" and r["events"]["enabled"]
    assert set(r["mirror"]["sources"]) == {"wid", "kev", "epss", "fortinet"}


# --- events lane ---------------------------------------------------------------------------

def test_the_010_writes_still_work(client):
    """The patch role posts /v1/items, timers post /v1/runs, sources may post /v1/sync: same payloads."""
    r = client.post("/v1/items", headers=auth("patch"), json={"channel": "patching", "site": "s1", "items": [
        {"key": "nbx01/reboot", "title": "Reboot pending", "priority": "p3", "host": "pack00bel-nbx01"}]})
    assert r.status_code == 200 and r.json()["seq"] == 1
    r = client.post("/v1/sync", headers=auth("patch"), json={"channel": "patching", "site": "s1", "items": []})
    assert r.status_code == 200
    r = client.post("/v1/runs", headers=auth("patch"), json={
        "unit": "patch-site-pack.service", "site": "s1", "host": "aut01", "result": "exit-code", "exit_status": "2",
        "log_tail": "boom"})
    assert r.status_code == 200
    ev = client.get("/v1/events", headers=auth("netbox")).json()
    assert [e["kind"] for e in ev["events"]] == ["items", "sync", "run"]
    assert ev["events"][0]["body"]["items"][0]["key"] == "nbx01/reboot" and ev["events"][0]["writer"] == "patch"
    assert ev["events"][1]["body"]["source"] == "patch"  # sync without a source: the writer
    assert ev["last"] == 3 and ev["latest"] == 3 and not ev["gap"] and not ev["more"]


def test_site_scope_on_write_and_read(client):
    assert client.post("/v1/items", headers=auth("patch"), json={
        "channel": "patching", "site": "s2", "items": []}).status_code == 403
    assert client.post("/v1/items", headers=auth("other"), json={
        "channel": "patching", "site": "s2", "items": [{"key": "k", "title": "t"}]}).status_code == 200
    client.post("/v1/items", headers=auth("patch"), json={"channel": "patching", "site": "s1",
                                                          "items": [{"key": "k", "title": "t"}]})
    nb = client.get("/v1/events", headers=auth("netbox")).json()["events"]
    assert {e["site"] for e in nb} == {"s1"}
    assert client.get("/v1/events?site=s2", headers=auth("netbox")).status_code == 403
    assert len(client.get("/v1/events", headers=auth("admin")).json()["events"]) == 2


def test_tokens_need_the_right_scope(client):
    assert client.post("/v1/items", json={"channel": "a", "items": []}).status_code == 401
    assert client.post("/v1/items", headers=auth("netbox"), json={"channel": "a", "site": "s1",
                                                                  "items": []}).status_code == 403
    assert client.get("/v1/events", headers=auth("patch")).status_code == 403
    assert client.get("/v1/events", headers=auth("mirror")).status_code == 403


def test_run_with_every_log_and_ansible_hosts(client, store):
    r = client.post("/v1/runs", headers=auth("patch"), json={
        "unit": "ansible/site.yml", "site": "s1", "host": "aut01", "result": "failed", "kind": "ansible",
        "every": "1d", "log": "PLAY RECAP\n" + "x" * 100, "hosts": {"nbx01": {"ok": 3, "failures": 1}},
        "failures": [{"host": "nbx01", "task": "Restart", "msg": "boom"}]})
    assert r.status_code == 200
    body = client.get("/v1/events", headers=auth("netbox")).json()["events"][0]["body"]
    assert body["every"] == 86400 and body["hosts"]["nbx01"]["failures"] == 1 and "log" not in body
    assert body["log_url"].startswith("https://feed.example.test/v1/logs/")
    log_id = body["log_url"].rsplit("/", 1)[1]
    r = client.get(f"/v1/logs/{log_id}", headers=auth("netbox"))
    assert r.status_code == 200 and r.text.startswith("PLAY RECAP")
    assert client.get(f"/v1/logs/{log_id}", headers=auth("mirror")).status_code == 403
    assert client.get("/v1/logs/" + "0" * 32, headers=auth("netbox")).status_code == 404


def test_every_from_config_when_the_run_does_not_say(client):
    client.post("/v1/runs", headers=auth("patch"), json={"unit": "zabbix-status.service", "site": "s1",
                                                         "result": "success"})
    body = client.get("/v1/events", headers=auth("netbox")).json()["events"][0]["body"]
    assert body["every"] == 900 and body["finished"]


def test_bad_every_and_long_logs(cfg, store, net):
    cfg.events.max_log_bytes = 50
    client = TestClient(create_app(cfg, store, background=False, opener=net))
    assert client.post("/v1/runs", headers=auth("patch"), json={
        "unit": "u", "site": "s1", "result": "success", "every": "soon"}).status_code == 422
    client.post("/v1/runs", headers=auth("patch"), json={
        "unit": "u", "site": "s1", "result": "failed", "log": "A" * 100 + "END"})
    body = client.get("/v1/events", headers=auth("netbox")).json()["events"][0]["body"]
    text = client.get("/v1/logs/" + body["log_url"].rsplit("/", 1)[1], headers=auth("netbox")).text
    assert text.endswith("END") and text.startswith("[…]")


def test_events_paging_and_gap(client, store):
    for i in range(5):
        client.post("/v1/items", headers=auth("patch"), json={"channel": "c", "site": "s1",
                                                              "items": [{"key": f"k{i}", "title": "t"}]})
    r = client.get("/v1/events?after=0&limit=2", headers=auth("netbox")).json()
    assert [e["seq"] for e in r["events"]] == [1, 2] and r["more"]
    r = client.get(f"/v1/events?after={r['last']}&limit=10", headers=auth("netbox")).json()
    assert [e["seq"] for e in r["events"]] == [3, 4, 5] and not r["more"]
    store.db.execute("DELETE FROM events WHERE seq<=3")
    r = client.get("/v1/events?after=1", headers=auth("netbox")).json()
    assert r["gap"] and [e["seq"] for e in r["events"]] == [4, 5]
    assert not client.get("/v1/events?after=5", headers=auth("netbox")).json()["gap"]
    st = client.get("/v1/status", headers=auth("admin")).json()
    assert st["readers"]["netbox"]["last"] == 5


def test_validation(client):
    bad = [
        {"channel": "patching", "site": "s1", "items": [{"key": "k", "title": "t", "link": "javascript:x"}]},
        {"channel": "Bad Channel", "site": "s1", "items": []},
        {"channel": "c", "site": "s 1", "items": []},
    ]
    for b in bad:
        assert client.post("/v1/items", headers=auth("admin"), json=b).status_code == 422
    assert client.post("/v1/sync", headers=auth("admin"), json={"channel": "c", "items": [
        {"key": "a", "title": "t"}, {"key": "a", "title": "t"}]}).status_code == 422


# --- mirror lane ---------------------------------------------------------------------------

def test_mirror_relays_bytes_as_published(client, net):
    r = client.get("/v1/mirror/ubuntu.com/security/cves/CVE-2026-0001.json", headers=auth("netbox"))
    assert r.status_code == 200 and r.content == b'{"id": "CVE-2026-0001", "packages": []}'
    assert r.headers["x-feedhub-fetched-at"] and r.headers["etag"]
    assert r.headers["content-type"].startswith("application/json")
    r2 = client.get("/v1/mirror/ubuntu.com/security/cves/CVE-2026-0001.json",
                    headers={**auth("netbox"), "If-None-Match": r.headers["etag"]})
    assert r2.status_code == 304
    raw = client.get("/v1/mirror/ubuntu.com/security/cves/CVE-2026-0001.json",
                     headers={**auth("netbox"), "Accept-Encoding": "identity"})
    assert raw.content == r.content and "content-encoding" not in raw.headers


def test_mirror_gzip_for_clients_that_ask(client):
    with client.stream("GET", "/v1/mirror/ubuntu.com/security/cves/CVE-2026-0001.json",
                       headers={**auth("netbox"), "Accept-Encoding": "gzip"}) as r:
        raw = b"".join(r.iter_raw())
    assert r.headers["content-encoding"] == "gzip" and gzip.decompress(raw).startswith(b'{"id"')


def test_mirror_query_and_404_and_not_allowed(client):
    r = client.get("/v1/mirror/api.github.com/repos/netbox-community/netbox/security-advisories?per_page=100",
                   headers=auth("netbox"))
    assert r.status_code == 200 and r.json() == []
    assert client.get("/v1/mirror/ubuntu.com/security/cves/CVE-1-1.json", headers=auth("netbox")).status_code == 404
    assert client.get("/v1/mirror/evil.example/x", headers=auth("netbox")).status_code == 404
    assert client.get("/v1/mirror/ubuntu.com/x", headers=auth("patch")).status_code == 403
    assert client.get("/v1/mirror/ubuntu.com/x").status_code == 401


def test_mirror_epss_answer(client, cfg, store, net):
    worker.refresh_sources(store, cfg, client.app.state.mirror, NOW)
    r = client.get("/v1/mirror/api.first.org/data/v1/epss?cve=CVE-2026-0001", headers=auth("mirror"))
    assert r.json()["data"] == [{"cve": "CVE-2026-0001", "epss": "0.91234", "percentile": "0.99900",
                                 "date": "2026-12-21"}]
    assert r.headers["x-feedhub-fetched-at"] == "2026-12-21T10:00:00Z"


def test_sources_status_and_index(client, cfg, store):
    worker.refresh_sources(store, cfg, client.app.state.mirror, NOW)
    s = client.get("/v1/sources", headers=auth("mirror")).json()
    assert s["sources"]["wid"]["fetched_at"] == "2026-12-21T10:00:00Z" and s["epss_date"] == "2026-12-21"
    page = client.get(f"/?token={TOKENS['admin']}")
    assert page.status_code == 200 and "wid" in page.text and "Events (last 24 h)" in page.text
    assert "feedhub_token" in page.headers.get("set-cookie", "")
    assert client.get("/").status_code == 401
    mirror_only = client.get(f"/?token={TOKENS['mirror']}")
    assert "Events" not in mirror_only.text


def test_public_mirror_without_events(tmp_path, net):
    cfg = make_cfg(tmp_path, mirror={"public": True}, events=False)
    client = TestClient(create_app(cfg, Store(cfg.database), background=False, opener=net))
    assert client.get("/v1/mirror/ubuntu.com/security/cves/CVE-2026-0001.json").status_code == 200
    assert client.get("/v1/sources").status_code == 200 and client.get("/").status_code == 200
    assert client.get("/v1/events", headers=auth("admin")).status_code == 404
    assert client.post("/v1/runs", headers=auth("admin"), json={"unit": "u", "result": "success"}).status_code == 404


def test_upstream_failure_is_502(client, net):
    net.pages["https://api.osv.dev/v1/vulns/X"] = (500, {}, b"")
    assert client.get("/v1/mirror/api.osv.dev/v1/vulns/X", headers=auth("netbox")).status_code == 502


def test_source_url_served_from_copy(client, cfg, store, net):
    worker.refresh_sources(store, cfg, client.app.state.mirror, NOW)
    n = len(net.calls)
    r = client.get("/v1/mirror/" + WID.removeprefix("https://"), headers=auth("netbox"))
    assert r.status_code == 200 and r.json()["feed"]["id"] == "wid" and len(net.calls) == n


def test_tick_runs_everything_once(cfg, store, net):
    from feedhub.mirror import Mirror
    m = Mirror(cfg, store, net)
    worker.tick(store, cfg, m, NOW)
    assert store.queue_length() == 0 and store.epss_count() == 2
