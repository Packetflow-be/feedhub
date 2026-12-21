"""The index page: what the mirror holds and how fresh it is; for an events reader, what came in."""
import html

CSS = """body{font:15px/1.45 system-ui,sans-serif;margin:2rem auto;max-width:72rem;padding:0 1rem;color:#1b1f24}
h1{font-size:1.4rem}h2{font-size:1.1rem;margin-top:2rem}table{border-collapse:collapse;width:100%}
td,th{border-bottom:1px solid #d8dde3;padding:.35rem .5rem;text-align:left;vertical-align:top}
th{font-weight:600;color:#57606a}.err{color:#b42318}.muted{color:#57606a}code{font-size:.9em}"""


def _e(v):
    return html.escape("" if v is None else str(v))


def _size(n):
    if n is None:
        return ""
    for unit in ("B", "kB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


def index_html(cfg, sources, stats, queued, epss_date, events=None):
    rows = []
    for name, s in sources.items():
        err = f'<div class="err">{_e(s["error"])}</div>' if s["error"] else ""
        rows.append(f"<tr><td><code>{_e(name)}</code></td><td>{_e(s['kind'])}</td>"
                    f"<td><a href=\"{_e(s['url'])}\">{_e(s['url'])}</a>{err}</td>"
                    f"<td>{_e(s['fetched_at'] or 'not yet')}</td><td>{_size(s['size'])}</td>"
                    f"<td class=\"muted\">{_e(s['attribution'])}</td></tr>")
    looked = stats.get("", {})
    mode = "offline (bundles only)" if cfg.mirror.offline else (
        f"through {cfg.mirror.upstream.url}" if cfg.mirror.upstream else "from the origins")
    parts = [f"<!doctype html><html><head><meta charset=utf-8><title>feedhub</title><style>{CSS}</style></head>"
             "<body><h1>feedhub</h1>"]
    if cfg.mirror.enabled:
        parts.append(
            f"<h2>Mirror</h2><p>Public advisory data, relayed as published ({_e(mode)}). Ask "
            "<code>/v1/mirror/&lt;host&gt;/&lt;path&gt;</code> for <code>https://&lt;host&gt;/&lt;path&gt;</code>."
            f" EPSS scores of {_e(epss_date or '—')}; {looked.get('objects', 0)} documents fetched on demand "
            f"({_size(looked.get('bytes', 0))}); {queued} queued.</p>"
            "<table><tr><th>Source</th><th>Kind</th><th>URL</th><th>Read</th><th>Size</th><th>From</th></tr>"
            + "".join(rows) + "</table>")
    if events is not None:
        ev = []
        for site, kinds in sorted(events["last_24h"].items()):
            ev.append(f"<tr><td>{_e(site or '—')}</td><td>"
                      + ", ".join(f"{_e(k)} {n}" for k, n in sorted(kinds.items())) + "</td></tr>")
        rd = "".join(f"<tr><td>{_e(n)}</td><td>{_e(r['pulled_at'])}</td><td>{r['behind']}</td></tr>"
                     for n, r in sorted(events["readers"].items()))
        parts.append("<h2>Events (last 24 h)</h2><table><tr><th>Site</th><th>Received</th></tr>" + "".join(ev)
                     + "</table>")
        if rd:
            parts.append("<h2>Readers</h2><table><tr><th>Token</th><th>Last pull</th><th>Behind</th></tr>" + rd
                         + "</table>")
    parts.append("<p class=muted>To-dos are in NetBox (netbox-patchmap), not here.</p></body></html>")
    return "".join(parts)
