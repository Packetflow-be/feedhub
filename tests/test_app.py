import feedparser
import pytest
from conftest import TOKENS
from fastapi.testclient import TestClient

from feedhub.app import create_app
from feedhub.store import Store


@pytest.fixture
def client(cfg):
    store = Store(":memory:")
    with TestClient(create_app(cfg, store, background=False), base_url="https://testserver") as c:
        c.store = store
        yield c


def h(name):
    return {"Authorization": f"Bearer {TOKENS[name]}"}


def post_patch(client, *items, site="s1"):
    body = {"channel": "patching", "site": site, "items": list(items)}
    return client.post("/v1/items", headers=h("patch"), json=body)


def test_healthz_needs_no_token(client):
    r = client.get("/healthz")
    assert r.status_code == 200 and r.json()["status"] == "ok"


def test_tokens_and_scopes(client):
    item = {"key": "nbx01/reboot", "title": "Reboot pending"}
    assert client.post("/v1/items", json={"channel": "patching", "items": [item]}).status_code == 401
    assert client.post("/v1/items", headers={"Authorization": "Bearer wrong"},
                       json={"channel": "patching", "items": [item]}).status_code == 401
    assert post_patch(client, item).status_code == 200
    # a writer cannot read, a reader cannot write, nobody writes outside its channels
    assert client.get("/c/patching.atom", headers=h("patch")).status_code == 403
    for who, ch in (("reader", "patching"), ("patch", "advisories")):
        r = client.post("/v1/items", headers=h(who), json={"channel": ch, "items": [item]})
        assert r.status_code == 403
    assert client.get("/c/runs", headers=h("reader")).status_code == 403
    assert client.get("/c/nope.atom", headers=h("admin")).status_code == 404
    assert client.get(f"/c/patching.atom?token={TOKENS['reader']}").status_code == 200


def test_validation(client):
    bad = [{"key": "", "title": "x"}, {"key": "k", "title": "x", "priority": "p9"},
           {"key": "k", "title": "x", "link": "javascript:alert(1)"}, {"key": "k", "title": "x" * 301}]
    for item in bad:
        assert post_patch(client, item).status_code == 422, item
    r = client.post("/v1/sync", headers=h("patch"),
                    json={"channel": "patching", "items": [{"key": "a", "title": "x"}, {"key": "a", "title": "y"}]})
    assert r.status_code == 422


def test_atom_feed_parses_and_shows_done(client):
    post_patch(client, {"key": "nbx01/reboot", "title": "Reboot pending", "host": "pack00bel-nbx01",
                        "priority": "p2", "action": "make patch HOSTS=pack00bel-nbx01", "link": "https://x.test/r"})
    f = feedparser.parse(client.get("/c/patching.atom", headers=h("reader")).text)
    assert not f.bozo, f.bozo_exception
    [e] = f.entries
    assert e.title == "P2 Reboot pending [pack00bel-nbx01]"
    assert e.link == "https://x.test/r"
    assert "make patch HOSTS=pack00bel-nbx01" in e.content[0].value
    first_id = e.id
    post_patch(client, {"key": "nbx01/reboot", "title": "Reboot pending", "host": "pack00bel-nbx01",
                        "status": "done"})
    f = feedparser.parse(client.get("/c/patching.atom", headers=h("reader")).text)
    assert f.entries[0].title.startswith("Done: Reboot pending") and f.entries[0].id == first_id


def test_rss_and_json(client):
    post_patch(client, {"key": "a", "title": "<script>x</script>", "summary": "line1\nline2"})
    f = feedparser.parse(client.get("/c/patching.rss", headers=h("reader")).text)
    assert not f.bozo and f.entries[0].title == "P3 <script>x</script>"
    j = client.get("/c/patching.json", headers=h("reader")).json()
    assert j[0]["key"] == "a" and "announced" not in j[0]
    assert client.get("/c/patching.xml", headers=h("reader")).status_code == 404


def test_html_escapes_and_sets_cookie(client):
    post_patch(client, {"key": "a", "title": "<script>x</script>", "priority": "p1"})
    r = client.get(f"/c/patching?token={TOKENS['reader']}")
    assert r.status_code == 200 and "<script>x" not in r.text and "&lt;script&gt;" in r.text
    assert "feedhub_token" in r.headers["set-cookie"]
    # the cookie now authenticates the links on the page
    assert client.get("/c/advisories").status_code == 200
    assert "Patching" in client.get("/").text


def test_sync_endpoint(client):
    r = client.post("/v1/sync", headers=h("patch"), json={"channel": "patching", "site": "s1", "items": [
        {"key": "a", "title": "A"}, {"key": "b", "title": "B"}]})
    assert r.json()["counts"] == {"new": 2}
    r = client.post("/v1/sync", headers=h("patch"), json={"channel": "patching", "site": "s1", "items": [
        {"key": "b", "title": "B"}]})
    assert r.json()["counts"] == {"unchanged": 1, "closed": 1}
    j = client.get("/v1/items?channel=patching&status=open", headers=h("reader")).json()
    assert [i["key"] for i in j] == ["b"] and j[0]["source"] == "patch"


def test_runs_open_and_close(client):
    run = {"unit": "patch-site-pack.service", "site": "s1", "host": "aut01", "result": "exit-code",
           "exit_status": 2, "log_tail": "boom"}
    assert client.post("/v1/runs", headers=h("patch"), json=run).status_code == 403
    assert client.post("/v1/runs", headers=h("runs"), json=run).json()["counts"] == {"new": 1}
    [i] = client.get("/v1/items?channel=runs&status=open", headers=h("admin")).json()
    assert i["title"] == "patch-site-pack.service failed (exit-code, exit 2)" and i["summary"] == "boom"
    r = client.post("/v1/runs", headers=h("runs"), json={**run, "result": "success", "exit_status": 0})
    assert r.json()["counts"] == {"closed": 1}
    runs = client.get("/v1/runs", headers=h("admin")).json()
    assert runs[0]["runs"] == 2 and runs[0]["failures"] == 1
    assert "Last runs" in client.get("/c/runs", headers=h("admin")).text
    assert client.post("/v1/runs", headers=h("runs"), json={**run, "unit": "bad unit;rm"}).status_code == 422
