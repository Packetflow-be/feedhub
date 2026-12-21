import datetime

from conftest import NOW


def item(key, **kw):
    return {"key": key, "title": kw.pop("title", f"title {key}"), **kw}


def test_upsert_is_idempotent(store):
    assert store.upsert("patching", "s1", "patch", [item("a")], NOW) == {"new": 1}
    assert store.upsert("patching", "s1", "patch", [item("a")], NOW) == {"unchanged": 1}
    later = NOW + datetime.timedelta(hours=1)
    assert store.upsert("patching", "s1", "patch", [item("a", title="new title")], later) == {"changed": 1}
    [row] = store.items(["patching"])
    assert row["title"] == "new title" and row["first_seen"] == "2026-12-21T10:00:00Z"
    assert row["updated"] == "2026-12-21T11:00:00Z"


def test_close_and_reopen(store):
    store.upsert("patching", "s1", "patch", [item("a")], NOW)
    store.mark([store.items(["patching"])[0]["id"]], "announced", NOW)
    assert store.upsert("patching", "s1", "patch", [item("a", status="done")], NOW) == {"closed": 1}
    assert store.items(["patching"])[0]["closed"] == "2026-12-21T10:00:00Z"
    assert store.upsert("patching", "s1", "patch", [item("a")], NOW) == {"reopened": 1}
    row = store.items(["patching"])[0]
    assert row["status"] == "open" and row["closed"] is None and row["announced"] is None


def test_same_key_other_site_is_another_item(store):
    store.upsert("patching", "s1", "patch", [item("a")], NOW)
    store.upsert("patching", "s2", "patch", [item("a")], NOW)
    assert len(store.items(["patching"])) == 2
    assert len(store.items(["patching"], site="s2")) == 1


def test_sync_closes_missing_items_of_that_source_only(store):
    store.sync("advisories", "s1", "patchmap", [item("x"), item("y")], NOW)
    store.upsert("advisories", "s1", "someone-else", [item("z")], NOW)
    counts = store.sync("advisories", "s1", "patchmap", [item("y")], NOW)
    assert counts == {"unchanged": 1, "closed": 1}
    status = {i["key"]: i["status"] for i in store.items(["advisories"])}
    assert status == {"x": "done", "y": "open", "z": "open"}


def test_more_urgent_priority_is_announced_again(store):
    store.upsert("advisories", "s1", "pm", [item("a", priority="p3")], NOW)
    store.mark([store.items(["advisories"])[0]["id"]], "announced", NOW)
    store.upsert("advisories", "s1", "pm", [item("a", priority="p1")], NOW)
    assert store.items(["advisories"])[0]["announced"] is None
    store.mark([store.items(["advisories"])[0]["id"]], "announced", NOW)
    store.upsert("advisories", "s1", "pm", [item("a", priority="p2")], NOW)  # less urgent: not again
    assert store.items(["advisories"])[0]["announced"] is not None


def test_order_and_retention(store):
    old = NOW - datetime.timedelta(days=10)
    store.upsert("patching", "s1", "p", [item("low", priority="p4"), item("high", priority="p1"), item("old"),
                                         item("recent")], old)
    store.upsert("patching", "s1", "p", [item("old", status="done")], old)
    store.upsert("patching", "s1", "p", [item("recent", status="done")], NOW)
    keys = [i["key"] for i in store.channel_items("patching", 7, NOW)]
    assert keys == ["high", "low", "recent"]
    assert store.purge("patching", 5, NOW) == 1


def test_done_for_an_unknown_item_is_skipped(store):
    assert store.upsert("patching", "s1", "p", [item("never", status="done")], NOW) == {"skipped": 1}
    assert store.items(["patching"]) == []


def test_counts_and_priority_filter(store):
    store.upsert("advisories", "s1", "p", [item("a", priority="p1"), item("b", priority="p3")], NOW)
    assert store.counts() == {"advisories": {"p1": 1, "p3": 1}}
    assert [i["key"] for i in store.items(["advisories"], max_priority="p2")] == ["a"]


def test_runs_table(store):
    store.record_run("s1", "u.service", "h", "exit-code", "1", None, "2026-12-21T10:00:00Z")
    store.record_run("s1", "u.service", "h", "success", "0", None, "2026-12-21T11:00:00Z")
    store.record_run("s1", "u.service", "h", "exit-code", "2", None, "2026-12-21T12:00:00Z")
    r = store.run("s1", "u.service")
    assert (r["runs"], r["failures"], r["last_success"], r["result"]) == (3, 2, "2026-12-21T11:00:00Z", "exit-code")


def test_backup(store, tmp_path):
    store.upsert("patching", "s1", "p", [item("a")], NOW)
    store.backup(str(tmp_path / "b.db"))
    from feedhub.store import Store
    assert len(Store(str(tmp_path / "b.db")).items(["patching"])) == 1


def test_a_done_item_stays_as_it_was_closed(store):
    store.upsert("patching", "s1", "p", [item("a", title="patching failed")], NOW)
    store.upsert("patching", "s1", "p", [item("a", title="patching failed", status="done")], NOW)
    later = NOW + datetime.timedelta(days=1)
    assert store.upsert("patching", "s1", "p", [item("a", title="patching ok", status="done")], later) == {
        "unchanged": 1}
    [row] = store.items(["patching"])
    assert row["title"] == "patching failed" and row["updated"] == "2026-12-21T10:00:00Z"
