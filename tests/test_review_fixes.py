"""Regressions for the review of 0.2.0 (one test per finding)."""
import datetime
import shutil
import subprocess

import pytest
from conftest import KEV, NOW, Upstream, auth, make_cfg
from fastapi.testclient import TestClient

from feedhub import worker
from feedhub.app import create_app
from feedhub.config import ConfigError, parse
from feedhub.mirror import FetchError, Mirror, NotAllowed, export_bundle, import_bundle, split_url
from feedhub.store import Store


def client_for(cfg, net):
    return TestClient(create_app(cfg, Store(cfg.database), background=False, opener=net))


# 1. the GitHub token: never on a public mirror, only for security advisories
def test_public_mirror_refuses_a_github_token():
    with pytest.raises(ConfigError, match="github_token_env"):
        parse({"database": "x", "mirror": {"public": True, "github_token_env": "GH"}})


def test_github_paths_and_token(cfg, store, monkeypatch):
    monkeypatch.setenv("GH", "ghp_x")
    cfg.mirror.github_token_env = "GH"
    net = Upstream({"https://api.github.com/repos/a/b/contents/x": (200, {}, b"secret")})
    m = Mirror(cfg, store, net)
    with pytest.raises(NotAllowed):
        m.get("api.github.com", "repos/a/b/contents/x", now=NOW)
    with pytest.raises(NotAllowed):
        m.get("ubuntu.com", "security/notices", now=NOW)
    assert net.calls == []
    url, headers, _ = m._request("api.github.com", "repos/a/b/security-advisories", "per_page=100", None)
    assert headers["Authorization"] == "Bearer ghp_x"
    _, headers, _ = m._request("api.github.com", "repos/a/b/pulls", "", None)
    assert "Authorization" not in headers


def test_paths_can_be_opened_per_host(tmp_path):
    cfg = make_cfg(tmp_path, mirror={"paths": {"ubuntu.com": "*"}})
    assert cfg.mirror.path_ok("ubuntu.com", "anything") and cfg.mirror.path_ok("filestore.fortinet.com", "x")


# 2. mirrored content never runs on feedhub's origin
def test_mirror_answers_are_sandboxed(tmp_path):
    cfg = make_cfg(tmp_path, mirror={"allow_hosts": ["docs.vendor.example"]})
    net = Upstream({"https://docs.vendor.example/page": (200, {"Content-Type": "text/html"}, b"<script>x</script>")})
    r = client_for(cfg, net).get("/v1/mirror/docs.vendor.example/page", headers=auth("netbox"))
    assert r.status_code == 200
    assert r.headers["x-content-type-options"] == "nosniff"
    assert r.headers["content-security-policy"].startswith("sandbox")
    assert r.headers["content-disposition"] == "attachment"


# 3. size and rate limits
def test_body_larger_than_the_limit_is_not_kept(tmp_path):
    cfg = make_cfg(tmp_path, mirror={"max_object_bytes": 1000})
    store = Store(cfg.database)
    m = Mirror(cfg, store, Upstream({"https://api.osv.dev/v1/vulns/BIG": (200, {}, b"x" * 5000)}))
    with pytest.raises(FetchError, match="larger than"):
        m.get("api.osv.dev", "v1/vulns/BIG", now=NOW)
    assert store.objects() == []


def test_new_lookups_per_hour(tmp_path):
    cfg = make_cfg(tmp_path, mirror={"new_per_hour": 2})
    net = Upstream({f"https://api.osv.dev/v1/vulns/X{i}": (200, {}, b"{}") for i in range(4)})
    c = client_for(cfg, net)
    codes = [c.get(f"/v1/mirror/api.osv.dev/v1/vulns/X{i}", headers=auth("netbox")).status_code for i in range(3)]
    assert codes == [200, 200, 429]
    assert c.get("/v1/mirror/api.osv.dev/v1/vulns/X0", headers=auth("netbox")).status_code == 200  # held


def test_request_bodies_over_the_limit(tmp_path, net):
    cfg = make_cfg(tmp_path, events={"max_body_bytes": 2000})
    c = client_for(cfg, net)
    r = c.post("/v1/runs", content=b"{" + b" " * 5000 + b"}",
               headers={**auth("patch"), "Content-Type": "application/json"})
    assert r.status_code == 413
    assert c.post("/v1/runs", headers=auth("patch"), json={"unit": "u", "site": "s1", "result": "success"}) \
        .status_code == 200


def test_events_routes_do_not_exist_when_the_lane_is_off(tmp_path, net):
    cfg = make_cfg(tmp_path, events=False)
    c = client_for(cfg, net)
    assert c.post("/v1/runs", json={}).status_code == 404  # not 401: there is nothing here
    assert c.get("/v1/events").status_code == 404


def test_event_pages_have_a_byte_budget(tmp_path, net):
    cfg = make_cfg(tmp_path, events={"page_bytes": 3000})
    c = client_for(cfg, net)
    for i in range(5):
        c.post("/v1/items", headers=auth("patch"), json={"channel": "c", "site": "s1", "items": [
            {"key": f"k{i}", "title": "t", "summary": "s" * 1500}]})
    r = c.get("/v1/events", headers=auth("netbox")).json()
    assert len(r["events"]) == 1 and r["more"]
    r = c.get(f"/v1/events?after={r['last']}", headers=auth("netbox")).json()
    assert len(r["events"]) == 1 and r["more"] and r["db"]


# 4. a good copy is not thrown away by a 404 or an upstream that doesn't hold it
def test_a_source_404_keeps_the_copy(cfg, store, net):
    m = Mirror(cfg, store, net)
    worker.refresh_sources(store, cfg, m, NOW)
    net.pages[KEV] = (404, {}, b"")
    worker.refresh_sources(store, cfg, m, NOW + datetime.timedelta(hours=7))
    obj, _ = m.get(*split_url(KEV)[:2])
    assert obj["status"] == 200 and "HTTP 404" in m.status()["kev"]["error"]


def test_a_lookup_that_vanishes_keeps_the_copy(cfg, store, net):
    m = Mirror(cfg, store, net)
    m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW)
    del net.pages["https://ubuntu.com/security/cves/CVE-2026-0001.json"]
    obj, stale = m.get("ubuntu.com", "security/cves/CVE-2026-0001.json", now=NOW + datetime.timedelta(days=1))
    assert obj["status"] == 200 and stale


def test_upstream_miss_is_not_a_404(tmp_path):
    cfg = make_cfg(tmp_path, mirror={"upstream": {"url": "https://hq.example"}})
    up = Upstream({"https://hq.example/v1/mirror/ubuntu.com/security/cves/CVE-2026-0002.json":
                   (404, {"X-Feedhub-Miss": "1"}, b"")})
    m = Mirror(cfg, Store(cfg.database), up)
    with pytest.raises(FetchError):
        m.get("ubuntu.com", "security/cves/CVE-2026-0002.json", now=NOW)


# 6. bundles: signatures mandatory when configured
@pytest.mark.skipif(not shutil.which("ssh-keygen"), reason="needs ssh-keygen")
def test_configured_signers_refuse_an_unsigned_bundle(tmp_path, net):
    (tmp_path / "hq").mkdir()
    hq = make_cfg(tmp_path / "hq")
    hs = Store(hq.database)
    worker.refresh_sources(hs, hq, Mirror(hq, hs, net), NOW)
    export_bundle(hq, hs, tmp_path / "u.tar")
    key = tmp_path / "k"
    subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True)
    (tmp_path / "signers").write_text("feedhub " + (tmp_path / "k.pub").read_text())
    (tmp_path / "p").mkdir()
    plant = make_cfg(tmp_path / "p", mirror={"offline": True, "bundle_signers": str(tmp_path / "signers")})
    with pytest.raises(ValueError, match="not signed"):
        import_bundle(plant, Store(plant.database), tmp_path / "u.tar")
    export_bundle(hq, hs, tmp_path / "s.tar", sign_key=str(key))
    assert import_bundle(plant, Store(plant.database), tmp_path / "s.tar")["imported"] > 0


# 8. an empty site list is a mistake, not every site
def test_empty_sites_is_refused():
    with pytest.raises(ConfigError, match="sites is empty"):
        parse({"database": "x", "tokens": [{"name": "t", "sha256": "0" * 64, "read": ["events"], "sites": []}]})


# 12. the path is relayed as sent; a URL urllib refuses is a 502, not a 500
def test_raw_path_is_relayed_encoded(tmp_path):
    cfg = make_cfg(tmp_path, mirror={"allow_hosts": ["files.vendor.example"]})
    net = Upstream({"https://files.vendor.example/a%2Fb": (200, {}, b"encoded")})
    c = client_for(cfg, net)
    r = c.get("/v1/mirror/files.vendor.example/a%2Fb", headers=auth("netbox"))
    assert r.status_code == 200 and r.content == b"encoded"
    assert net.calls[0][0] == "https://files.vendor.example/a%2Fb"


def test_invalid_url_is_a_fetch_error(cfg, store):
    def opener(url, headers, timeout, verify_tls=True):
        raise ValueError("URL can't contain control characters")
    with pytest.raises(FetchError):
        Mirror(cfg, store, opener).get("api.osv.dev", "v1/vulns/X", now=NOW)
