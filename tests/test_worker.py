import datetime

from conftest import NOW, make_cfg

from feedhub import worker
from feedhub.store import iso

INSTALLATIONS = {"count": 2, "next": None, "results": [
    {"id": 7, "software": {"id": 1, "name": "FortiOS", "display": "FortiOS"}, "version": "7.4.9",
     "device": {"id": 3, "name": "pack00bel-fw001"}, "virtual_machine": None},
    {"id": 8, "software": {"id": 2, "name": "Proxmox VE"}, "version": "9.3.1",
     "device": None, "virtual_machine": {"id": 4, "name": "prox01"}},
]}
ADVISORIES = {"count": 2, "next": None, "results": [
    {"id": 100, "identifier": "WID-SEC-W-2026-5183", "title": "Fortinet FortiOS: Mehrere Schwachstellen",
     "severity": {"value": "critical", "label": "Critical"}, "cvss": 9.8, "epss": 0.02,
     "document_url": "https://wid.example/5183", "summary": "Several flaws",
     "products": [{"name": "Fortinet / FortiOS / <7.4.10", "range": "<7.4.10", "cves": []}],
     "cves": ["CVE-2026-1", "CVE-2026-2"]},
    {"id": 101, "identifier": "WID-SEC-W-2026-6000", "title": "Linux Kernel", "products": [], "cves": []},
]}


def matches(*results):
    return {"count": len(results), "next": None, "results": list(results)}


def fake_fetch(match_pages):
    pages = {"installations/": INSTALLATIONS, "advisories/": ADVISORIES}

    def fetch(url):
        assert url.startswith("https://nb.test/api/plugins/patchmap/")
        for k, v in pages.items():
            if k in url:
                return v
        assert "matches/?open=true" in url
        return match_pages
    return fetch


def pm_cfg():
    return make_cfg(collectors={"patchmap": {"url": "https://nb.test/", "token_env": "NB", "site": "s1",
                                             "every": "15m"}})


M1 = {"id": 55, "display_url": "https://nb.test/plugins/patchmap/matches/55/", "advisory": {"id": 100},
      "installation": {"id": 7}, "status": {"value": "affected"}, "priority": {"value": "p2"},
      "cves": ["CVE-2026-1"], "known_exploited": False}
M2 = {"id": 56, "display_url": "https://nb.test/plugins/patchmap/matches/56/", "advisory": {"id": 101},
      "installation": {"id": 8}, "status": {"value": "check"}, "priority": {"value": "p1"},
      "cves": [], "known_exploited": True}


def test_patchmap_items_and_sync(store):
    cfg = pm_cfg()
    counts = worker.run_patchmap(store, cfg, NOW, fake_fetch(matches(M1, M2)))
    assert counts == {"new": 2}
    items = {i["key"]: i for i in store.items(["advisories"])}
    fw = items["WID-SEC-W-2026-5183|FortiOS|7.4.9"]
    assert fw["title"] == "FortiOS 7.4.9: WID-SEC-W-2026-5183 Fortinet FortiOS: Mehrere Schwachstellen"
    assert fw["priority"] == "p2" and fw["host"] == "pack00bel-fw001" and fw["site"] == "s1"
    assert fw["action"] == "Upgrade FortiOS 7.4.9 on pack00bel-fw001 (affected: <7.4.10)"
    assert "CVSS 9.8" in fw["summary"] and "https://wid.example/5183" in fw["summary"]
    assert fw["link"] == "https://nb.test/plugins/patchmap/matches/55/"
    pve = items["WID-SEC-W-2026-6000|Proxmox VE|9.3.1"]
    assert pve["priority"] == "p1" and pve["action"].startswith("Known exploited: act within 48 h. Check whether")
    # the match is set to not affected in NetBox: it leaves the open list and closes here
    assert worker.run_patchmap(store, cfg, NOW, fake_fetch(matches(M1))) == {"unchanged": 1, "closed": 1}


def test_one_item_per_advisory_and_version_across_hosts(store):
    INSTALLATIONS["results"].append({"id": 9, "software": {"id": 1, "name": "FortiOS"}, "version": "7.4.9",
                                     "device": {"id": 5, "name": "pack00bel-fw002"}, "virtual_machine": None})
    try:
        m3 = {**M1, "id": 57, "installation": {"id": 9}, "priority": {"value": "p1"}, "known_exploited": True}
        ADVISORIES["results"][0]["display_url"] = "https://nb.test/plugins/patchmap/advisories/100/"
        worker.run_patchmap(store, pm_cfg(), NOW, fake_fetch(matches(M1, m3)))
        [i] = store.items(["advisories"])
        assert i["title"].startswith("FortiOS 7.4.9: WID-SEC-W-2026-5183")
        assert i["priority"] == "p1" and i["host"] == "2 hosts"
        assert "Hosts (2): pack00bel-fw001, pack00bel-fw002" in i["summary"]
        assert i["action"] == ("Known exploited: act within 48 h. Upgrade FortiOS 7.4.9 on pack00bel-fw001,"
                               " pack00bel-fw002 (affected: <7.4.10)")
        assert i["link"] == "https://nb.test/plugins/patchmap/advisories/100/"
    finally:
        INSTALLATIONS["results"].pop()
        ADVISORIES["results"][0].pop("display_url", None)


def test_failed_fetch_closes_nothing(store):
    cfg = pm_cfg()
    worker.run_patchmap(store, cfg, NOW, fake_fetch(matches(M1, M2)))

    def broken(url):
        raise OSError("NetBox down")
    worker.tick(store, cfg, NOW + datetime.timedelta(hours=1), fetch=broken, poster=lambda *a: None, env={})
    assert len(store.items(["advisories"], status="open")) == 2
    assert "NetBox down" in worker.status(store, cfg)["patchmap"]["error"]


def test_paging():
    pages = {"u1": {"results": [1, 2], "next": "u2"}, "u2": {"results": [3], "next": None}}
    assert worker.paged(pages.get, "u1") == [1, 2, 3]


def test_notify_immediate_digest_and_resolved(store, cfg):
    sent = []

    def poster(url, payload):
        sent.append((url, payload["attachments"][0]["content"]["body"][0]["text"]))
    env = {"HOOK_ADV": "https://hook/adv", "HOOK_RUNS": "https://hook/runs"}
    store.upsert("advisories", "s1", "pm", [{"key": "a", "title": "P1 thing", "priority": "p1"},
                                            {"key": "b", "title": "P2 thing", "priority": "p2"},
                                            {"key": "c", "title": "P3 thing", "priority": "p3"}], NOW)
    early = NOW.replace(hour=5)  # 06:00 Brussels: before the digest
    worker.notify(store, cfg, early, poster, env)
    assert sent == [("https://hook/adv", "Advisories: 1 new")]
    worker.notify(store, cfg, early, poster, env)
    assert len(sent) == 1  # announced once
    worker.notify(store, cfg, NOW, poster, env)  # 11:00 Brussels: the digest, with b only
    assert sent[-1] == ("https://hook/adv", "Advisories: 1 new since the last digest")
    worker.notify(store, cfg, NOW + datetime.timedelta(hours=1), poster, env)
    assert len(sent) == 2  # one digest a day
    # resolved cards only where the channel wants them, and only for announced items
    worker.record_run(store, cfg, "s1", {"unit": "u.service", "result": "exit-code", "exit_status": 1}, NOW)
    worker.notify(store, cfg, NOW, poster, env)
    assert sent[-1] == ("https://hook/runs", "Automation runs: 1 new")
    worker.record_run(store, cfg, "s1", {"unit": "u.service", "result": "success"}, NOW)
    worker.notify(store, cfg, NOW, poster, env)
    assert sent[-1] == ("https://hook/runs", "Automation runs: 1 resolved")
    store.sync("advisories", "s1", "pm", [], NOW)  # closes a, b, c; advisories has no resolved cards
    n = len(sent)
    worker.notify(store, cfg, NOW, poster, env)
    assert len(sent) == n


def test_notify_failure_retries(store, cfg):
    store.upsert("advisories", "s1", "pm", [{"key": "a", "title": "x", "priority": "p1"}], NOW)

    def down(url, payload):
        raise OSError("Teams down")
    worker.tick(store, cfg, NOW, poster=down, env={"HOOK_ADV": "https://hook"})
    assert store.items(["advisories"])[0]["announced"] is None
    sent = []
    worker.tick(store, cfg, NOW, poster=lambda u, p: sent.append(p), env={"HOOK_ADV": "https://hook"})
    assert len(sent) == 1


def test_no_webhook_no_card(store, cfg):
    store.upsert("advisories", "s1", "pm", [{"key": "a", "title": "x", "priority": "p1"}], NOW)
    worker.notify(store, cfg, NOW, lambda *a: 1 / 0, env={})
    assert store.items(["advisories"])[0]["announced"] is None


def test_missed_runs(store, cfg):
    worker.record_run(store, cfg, "s1", {"unit": "patch.service", "result": "success", "host": "aut01",
                                         "finished": iso(NOW)}, NOW)
    assert worker.check_missed(store, cfg, NOW + datetime.timedelta(hours=30)) == 0
    later = NOW + datetime.timedelta(hours=37)
    assert worker.check_missed(store, cfg, later) == 1
    assert worker.check_missed(store, cfg, later + datetime.timedelta(minutes=1)) == 0  # stable, no churn
    [i] = store.items(["runs"], status="open")
    assert i["key"] == "patch.service/missed" and i["host"] == "aut01"
    assert i["updated"] == iso(later)
    worker.record_run(store, cfg, "s1", {"unit": "patch.service", "result": "success"}, later)
    assert store.items(["runs"], status="open") == []
