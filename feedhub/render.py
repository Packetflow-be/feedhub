"""Atom, RSS 2.0, JSON and an HTML to-do list for a channel's items."""
import datetime
import email.utils
import html
import urllib.parse
import xml.etree.ElementTree as ET

from . import __version__
from .store import iso, parse_iso

ATOM = "http://www.w3.org/2005/Atom"
LABEL = {"p1": "P1", "p2": "P2", "p3": "P3", "p4": "P4"}


def entry_id(base_url, item):
    host = urllib.parse.urlsplit(base_url).hostname or "feedhub"
    path = "/".join(urllib.parse.quote(x, safe="") for x in (item["channel"], item["site"], item["key"]))
    return f"tag:{host},2026:{path}"


def entry_title(item):
    where = f" [{item['host']}]" if item["host"] and item["host"] not in item["title"] else ""
    if item["status"] == "done":
        return f"Done: {item['title']}{where}"
    return f"{LABEL[item['priority']]} {item['title']}{where}"


def entry_html(item):
    rows = [("Status", "done" if item["status"] == "done" else "open"),
            ("Priority", LABEL[item["priority"]])]
    if item["host"]:
        rows.append(("Host", item["host"]))
    if item["site"]:
        rows.append(("Site", item["site"]))
    if item["action"]:
        rows.append(("To do", item["action"]))
    rows.append(("Since", item["first_seen"]))
    if item["closed"]:
        rows.append(("Closed", item["closed"]))
    out = "".join(f"<p><b>{html.escape(k)}:</b> {html.escape(v)}</p>" for k, v in rows)
    if item["summary"]:
        out += "<p>" + html.escape(item["summary"]).replace("\n", "<br>") + "</p>"
    return out


def channel_url(base_url, channel, ext=""):
    return f"{base_url}/c/{channel}{ext}"


def atom(base_url, channel, items, now):
    ET.register_namespace("", ATOM)
    feed = ET.Element(f"{{{ATOM}}}feed")
    ET.SubElement(feed, f"{{{ATOM}}}id").text = f"{channel_url(base_url, channel.name)}"
    ET.SubElement(feed, f"{{{ATOM}}}title").text = f"{channel.title} (feedhub)"
    ET.SubElement(feed, f"{{{ATOM}}}updated").text = max((i["updated"] for i in items), default=iso(now))
    ET.SubElement(feed, f"{{{ATOM}}}link", rel="self", href=channel_url(base_url, channel.name, ".atom"))
    ET.SubElement(feed, f"{{{ATOM}}}link", rel="alternate", href=channel_url(base_url, channel.name))
    ET.SubElement(feed, f"{{{ATOM}}}generator", version=__version__).text = "feedhub"
    author = ET.SubElement(feed, f"{{{ATOM}}}author")
    ET.SubElement(author, f"{{{ATOM}}}name").text = "feedhub"
    for i in sorted(items, key=lambda x: x["updated"], reverse=True):
        e = ET.SubElement(feed, f"{{{ATOM}}}entry")
        ET.SubElement(e, f"{{{ATOM}}}id").text = entry_id(base_url, i)
        ET.SubElement(e, f"{{{ATOM}}}title").text = entry_title(i)
        ET.SubElement(e, f"{{{ATOM}}}updated").text = i["updated"]
        ET.SubElement(e, f"{{{ATOM}}}published").text = i["first_seen"]
        ET.SubElement(e, f"{{{ATOM}}}link", rel="alternate", href=i["link"] or channel_url(base_url, channel.name))
        ET.SubElement(e, f"{{{ATOM}}}category", term=i["priority"])
        ET.SubElement(e, f"{{{ATOM}}}category", term=i["status"])
        ET.SubElement(e, f"{{{ATOM}}}content", type="html").text = entry_html(i)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(feed, encoding="unicode")


def _rfc822(text):
    return email.utils.format_datetime(parse_iso(text))


def rss(base_url, channel, items, now):
    root = ET.Element("rss", version="2.0")
    ch = ET.SubElement(root, "channel")
    ET.SubElement(ch, "title").text = f"{channel.title} (feedhub)"
    ET.SubElement(ch, "link").text = channel_url(base_url, channel.name)
    ET.SubElement(ch, "description").text = f"{channel.title}: open to-dos and recently closed ones"
    ET.SubElement(ch, "lastBuildDate").text = email.utils.format_datetime(now)
    ET.SubElement(ch, "generator").text = f"feedhub {__version__}"
    for i in sorted(items, key=lambda x: x["updated"], reverse=True):
        e = ET.SubElement(ch, "item")
        ET.SubElement(e, "title").text = entry_title(i)
        ET.SubElement(e, "link").text = i["link"] or channel_url(base_url, channel.name)
        # A new guid per change, so readers show a closed or changed item again
        ET.SubElement(e, "guid", isPermaLink="false").text = f"{entry_id(base_url, i)}@{i['updated']}"
        ET.SubElement(e, "pubDate").text = _rfc822(i["updated"])
        ET.SubElement(e, "category").text = i["priority"]
        ET.SubElement(e, "description").text = entry_html(i)
    return '<?xml version="1.0" encoding="utf-8"?>\n' + ET.tostring(root, encoding="unicode")


PUBLIC = ("channel", "site", "key", "source", "title", "summary", "priority", "status", "host", "link", "action",
          "first_seen", "updated", "closed")


def as_json(items):
    return [{k: i[k] for k in PUBLIC} for i in items]


CSS = """
body{font:15px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;color:#1c1c1c}
h1{font-size:1.4rem;margin:0 0 .25rem}nav{margin:0 0 1.5rem;color:#555}nav a{margin-right:1rem}
table{border-collapse:collapse;width:100%}th,td{text-align:left;padding:.45rem .5rem;border-bottom:1px solid #e3e3e3;
vertical-align:top}th{font-weight:600;color:#555;font-size:.85rem}.p{font-weight:700;white-space:nowrap}
.p1{color:#b00020}.p2{color:#b35c00}.p3{color:#555}.p4{color:#888}code{font-size:.85rem;background:#f4f4f4;
padding:.1rem .3rem;white-space:pre-wrap}details{margin-top:.25rem;color:#444}summary{cursor:pointer;color:#555}
.done td{color:#777}.muted{color:#777}h2{font-size:1.1rem;margin:2rem 0 .5rem}.when{white-space:nowrap}
@media (max-width:700px){body{margin:1rem auto}thead{display:none}tr{display:block;padding:.6rem 0;
border-bottom:1px solid #e3e3e3}td{display:block;border:0;padding:.1rem 0}td.p{display:inline-block;margin-right:.5rem}
td.p+td{display:inline}}
"""


def _page(title, nav, body):
    return (f"<!DOCTYPE html><html lang=en><head><meta charset=utf-8><meta name=viewport "
            f"content='width=device-width,initial-scale=1'><title>{html.escape(title)}</title>"
            f"<style>{CSS}</style></head><body><h1>{html.escape(title)}</h1><nav>{nav}</nav>{body}</body></html>")


def _nav(channels):
    links = "".join(f"<a href='/c/{html.escape(c.name)}'>{html.escape(c.title)}</a>" for c in channels)
    return f"<a href='/'>All</a>{links}"


def _link(url, text):
    if url.startswith(("https://", "http://")):
        return f"<a href='{html.escape(url, quote=True)}'>{html.escape(text)}</a>"
    return html.escape(text)


def _when(text, tz):
    if not text:
        return ""
    return local_now(parse_iso(text), tz).strftime("%-d %b %H:%M")


def _rows(items, tz):
    out = []
    for i in items:
        detail = ""
        if i["summary"]:
            text = html.escape(i["summary"]).replace("\n", "<br>")
            detail = f"<details><summary>details</summary>{text}</details>"
        action = html.escape(i["action"])
        when = i["closed"] if i["status"] == "done" else i["first_seen"]
        out.append(
            f"<tr class='{'done' if i['status'] == 'done' else ''}'><td class='p {i['priority']}'>"
            f"{LABEL[i['priority']]}</td><td>{_link(i['link'], i['title'])}{detail}</td>"
            f"<td>{html.escape(i['host'])}</td><td>{action}</td><td class='muted when'>{_when(when, tz)}</td></tr>")
    return "".join(out)


def _table(items, tz, when="Since"):
    return ("<table><thead><tr><th>Prio</th><th>What</th><th>Host</th><th>To do</th>"
            f"<th>{when}</th></tr></thead><tbody>{_rows(items, tz)}</tbody></table>")


def channel_html(channel, items, readable, runs=None, tz="UTC"):
    open_ = [i for i in items if i["status"] == "open"]
    done = [i for i in items if i["status"] == "done"]
    body = _table(open_, tz) if open_ else "<p>Nothing to do.</p>"
    if runs is not None:
        body += "<h2>Last runs</h2><table><thead><tr><th>Site</th><th>Unit</th><th>Host</th><th>Result</th>" \
                "<th>Finished</th><th>Last success</th><th>Runs / failed</th></tr></thead><tbody>"
        for r in runs:
            cls = "" if r["result"] == "success" else " class='p p1'"
            body += (f"<tr><td>{html.escape(r['site'])}</td><td>{html.escape(r['unit'])}</td>"
                     f"<td>{html.escape(r['host'])}</td><td{cls}>{html.escape(r['result'])}</td>"
                     f"<td class='muted when'>{_when(r['finished'], tz)}</td>"
                     f"<td class='muted when'>{_when(r['last_success'], tz) or 'never'}</td>"
                     f"<td>{r['runs']} / {r['failures']}</td></tr>")
        body += "</tbody></table>"
    if done:
        body += f"<h2>Done, last {channel.retention_days} days</h2>" + _table(done, tz, when="Closed")
    feeds = (f"<p class=muted>Feeds: <a href='/c/{channel.name}.atom'>Atom</a> · "
             f"<a href='/c/{channel.name}.rss'>RSS</a> · <a href='/c/{channel.name}.json'>JSON</a></p>")
    return _page(f"{channel.title}: {len(open_)} open", _nav(readable), body + feeds)


def index_html(readable, counts):
    rows = ""
    for c in readable:
        n = counts.get(c.name, {})
        parts = " · ".join(f"<span class='p {p}'>{LABEL[p]} {n[p]}</span>" for p in sorted(n)) or "nothing open"
        rows += f"<tr><td><a href='/c/{html.escape(c.name)}'>{html.escape(c.title)}</a></td><td>{parts}</td></tr>"
    body = f"<table><thead><tr><th>Feed</th><th>Open</th></tr></thead><tbody>{rows}</tbody></table>"
    return _page("feedhub", _nav(readable), body)


def local_now(now, tz):
    try:
        from zoneinfo import ZoneInfo
        return now.astimezone(ZoneInfo(tz))
    except Exception:  # unknown zone: UTC
        return now.astimezone(datetime.UTC)
