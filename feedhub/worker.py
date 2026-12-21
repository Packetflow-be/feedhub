"""What runs on a timer inside feedhub: the patchmap collector, missed runs, Teams, purging."""
import json
import logging
import os
import ssl
import urllib.request

from . import __version__, render, teams
from .store import iso, parse_iso, utcnow

log = logging.getLogger("feedhub")
UA = f"feedhub/{__version__}"


# --- runs ---------------------------------------------------------------------------

def record_run(store, cfg, site, run, now=None):
    """A timer run: a failure opens <unit>, a success closes <unit> and <unit>/missed."""
    now = now or utcnow()
    unit = run["unit"]
    finished = run.get("finished") or iso(now)
    store.record_run(site, unit, run.get("host", ""), run["result"], str(run.get("exit_status", "")),
                     run.get("started"), finished)
    channel = cfg.runs_channel
    if channel not in cfg.channels:
        return {}
    if run["result"] == "success":
        n = store.close(channel, site, [unit, f"{unit}/missed"], now)
        return {"closed": n} if n else {}
    exit_status = run.get("exit_status", "")
    title = f"{unit} failed ({run['result']}" + (f", exit {exit_status})" if exit_status not in ("", None) else ")")
    item = {"key": unit, "title": title, "priority": run.get("priority") or "p2", "host": run.get("host", ""),
            "summary": run.get("log_tail", ""), "link": run.get("link", ""),
            "action": run.get("action") or f"journalctl -u {unit}"}
    return store.upsert(channel, site, "runs", [item], now)


def check_missed(store, cfg, now=None):
    """Expected units that stopped reporting: open <unit>/missed after 1.5 x their interval (at least +15 min)."""
    now = now or utcnow()
    channel = cfg.runs_channel
    opened = 0
    for e in cfg.expected:
        last = store.run(e.site, e.unit)
        if not last:
            continue
        grace = max(e.every * 1.5, e.every + 900)
        age = (now - parse_iso(last["finished"])).total_seconds()
        key = f"{e.unit}/missed"
        if age > grace:
            r = store.upsert(channel, e.site, "runs", [{
                "key": key, "title": f"{e.unit} did not run since {last['finished']}", "priority": "p2",
                "host": last["host"], "action": f"systemctl list-timers; journalctl -u {e.unit}",
                "summary": f"Expected every {e.every // 60} min; the last report came at {last['finished']}"
                           f" ({last['result']})."}], now)
            opened += r.get("new", 0) + r.get("reopened", 0)
    return opened


# --- patchmap (netbox-patchmap advisories matched to installations) ------------------

def _fetch_json(url, token, verify_tls=True, timeout=60):
    scheme = "Bearer" if token.startswith("nbt_") else "Token"  # NetBox v2 tokens are Bearer
    req = urllib.request.Request(url, headers={"Authorization": f"{scheme} {token}", "Accept": "application/json",
                                               "User-Agent": UA})
    ctx = None if verify_tls else ssl._create_unverified_context()
    with urllib.request.urlopen(req, timeout=timeout, context=ctx) as r:
        return json.loads(r.read())


def paged(fetch, url):
    out = []
    while url:
        page = fetch(url)
        out += page.get("results", [])
        url = page.get("next")
    return out


def _choice(v):
    return v.get("value") if isinstance(v, dict) else (v or "")


def _ranges(advisory, software):
    name = software.lower()
    return sorted({p["range"] for p in advisory.get("products") or []
                   if p.get("range") and name.split()[0] in p.get("name", "").lower()})


def _host(installation):
    h = installation.get("device") or installation.get("virtual_machine") or {}
    return h.get("name") or h.get("display") or ""


def group_item(group, advisory):
    """One to-do per advisory, software and version: the hosts it is open on, the most urgent priority."""
    m0, inst0 = group[0]
    sw = (inst0.get("software") or {}).get("name") or (inst0.get("software") or {}).get("display", "?")
    version = inst0.get("version") or ""
    hosts = sorted({_host(i) for _, i in group})
    statuses = {_choice(m.get("status")) for m, _ in group}
    status = "affected" if "affected" in statuses else "check"
    prios = [p for p in (_choice(m.get("priority")) for m, _ in group) if p in ("p1", "p2", "p3", "p4")]
    priority = min(prios) if prios else "p3"
    kev = any(m.get("known_exploited") for m, _ in group)
    ident = advisory.get("identifier") or str(advisory.get("id"))
    cves = sorted({c for m, _ in group for c in (m.get("cves") or [])}) or advisory.get("cves") or []
    facts = [f"Status: {status}"]
    if advisory.get("severity"):
        facts.append(f"severity {_choice(advisory['severity'])}")
    if advisory.get("cvss"):
        facts.append(f"CVSS {advisory['cvss']}")
    if advisory.get("epss"):
        facts.append(f"EPSS {advisory['epss']:.2f}")
    if kev:
        facts.append("known exploited (CISA KEV)")
    summary = ", ".join(facts) + "."
    summary += f"\nHosts ({len(hosts)}): " + ", ".join(hosts)
    if cves:
        summary += "\nCVEs: " + " ".join(cves[:12]) + (" …" if len(cves) > 12 else "")
    if advisory.get("document_url"):
        summary += f"\nAdvisory: {advisory['document_url']}"
    if advisory.get("summary"):
        summary += "\n\n" + advisory["summary"][:1500]
    where = hosts[0] if len(hosts) == 1 else f"{len(hosts)} hosts"
    on = ", ".join(hosts[:6]) + (" …" if len(hosts) > 6 else "")
    ranges = _ranges(advisory, sw)
    if status == "affected":
        action = f"Upgrade {sw} {version} on {on}" + (f" (affected: {', '.join(ranges[:4])})" if ranges else "")
    else:
        action = f"Check whether {sw} {version} is affected ({on}), then set the matches in NetBox"
    if kev:
        action = "Known exploited: act within 48 h. " + action
    link = m0.get("display_url") if len(group) == 1 else (advisory.get("display_url") or m0.get("display_url"))
    return {
        "key": f"{ident}|{sw}|{version}",
        "title": f"{sw} {version}: {ident} {advisory.get('title', '')}".strip(),
        "summary": summary,
        "priority": priority,
        "host": where,
        "link": link or "",
        "action": action,
    }


def collect_patchmap(pm, fetch):
    """The open matches (affected or check), one item per advisory + software + version."""
    base = f"{pm.url}/api/plugins/patchmap/"
    installations = {i["id"]: i for i in paged(fetch, base + "installations/?limit=500")}
    advisories = {a["id"]: a for a in paged(fetch, base + "advisories/?open=true&limit=500")}
    groups = {}
    for m in paged(fetch, base + "matches/?open=true&limit=500"):
        inst = installations.get((m.get("installation") or {}).get("id"))
        if inst is None:
            continue
        adv_id = (m.get("advisory") or {}).get("id")
        sw = (inst.get("software") or {}).get("id")
        groups.setdefault((adv_id, sw, inst.get("version") or ""), []).append((m, inst))
    items = []
    for (adv_id, _, _), group in groups.items():
        adv = advisories.get(adv_id) or group[0][0].get("advisory") or {}
        items.append(group_item(group, adv))
    return items


def run_patchmap(store, cfg, now=None, fetch=None):
    pm = cfg.patchmap
    now = now or utcnow()
    if fetch is None:
        token = os.environ.get(pm.token_env, "")
        if not token:
            raise RuntimeError(f"{pm.token_env} is not set")

        def fetch(url):
            return _fetch_json(url, token, pm.verify_tls)
    items = collect_patchmap(pm, fetch)
    counts = store.sync(pm.channel, pm.site, "patchmap", items, now)
    store.set_meta("collector:patchmap:ok", iso(now))
    store.set_meta("collector:patchmap:open", str(len(items)))
    return counts


# --- Teams -------------------------------------------------------------------------

def notify(store, cfg, now=None, poster=None, env=None):
    now = now or utcnow()
    env = os.environ if env is None else env
    poster = poster or teams.post
    sent = 0
    local = render.local_now(now, cfg.timezone)
    for ch in cfg.channels.values():
        t = ch.teams
        if not t:
            continue
        hook = env.get(t.webhook_env)
        if not hook:
            continue
        link = render.channel_url(cfg.base_url, ch.name)
        if t.immediate:
            items = store.unannounced(ch.name, t.immediate)
            if items:
                poster(hook, teams.card(f"{ch.title}: {len(items)} new", items, link))
                store.mark([i["id"] for i in items], "announced", now)
                sent += 1
        if t.digest:
            day = local.strftime("%Y-%m-%d")
            due = local.strftime("%H:%M") >= t.digest_at
            if due and store.get_meta(f"digest:{ch.name}") != day:
                items = store.unannounced(ch.name, t.digest)
                if items:
                    poster(hook, teams.card(f"{ch.title}: {len(items)} new since the last digest", items, link))
                    store.mark([i["id"] for i in items], "announced", now)
                    sent += 1
                store.set_meta(f"digest:{ch.name}", day)
        done = store.resolved_unannounced(ch.name)
        if done and t.resolved:
            poster(hook, teams.card(f"{ch.title}: {len(done)} resolved", done, link, resolved=True))
            sent += 1
        if done:
            store.mark([i["id"] for i in done], "announced_closed", now)
    return sent


# --- the loop -------------------------------------------------------------------------

def _due(store, name, every, now):
    last = store.get_meta(f"due:{name}")
    if last and (now - parse_iso(last)).total_seconds() < every:
        return False
    store.set_meta(f"due:{name}", iso(now))
    return True


def tick(store, cfg, now=None, fetch=None, poster=None, env=None):
    """One pass; every step on its own, so one failing step never stops the others."""
    now = now or utcnow()
    if cfg.patchmap and _due(store, "patchmap", cfg.patchmap.every, now):
        try:
            counts = run_patchmap(store, cfg, now, fetch)
            log.info("patchmap: %s", counts)
        except Exception as e:  # keep the last good state: nothing closes on a failed fetch
            store.set_meta("collector:patchmap:error", f"{iso(now)} {type(e).__name__}: {e}"[:500])
            log.warning("patchmap collector failed: %s", e)
    if cfg.expected:
        try:
            check_missed(store, cfg, now)
        except Exception as e:
            log.warning("missed-run check failed: %s", e)
    if _due(store, "purge", 86400, now):
        for ch in cfg.channels.values():
            store.purge(ch.name, ch.keep_days, now)
    try:
        notify(store, cfg, now, poster, env)
    except Exception as e:  # Teams down: the items stay unannounced and go out on a later pass
        log.warning("Teams notification failed: %s", e)


def status(store, cfg):
    out = {}
    if cfg.patchmap:
        out["patchmap"] = {k: store.get_meta(f"collector:patchmap:{k}") for k in ("ok", "open", "error")}
    return out

