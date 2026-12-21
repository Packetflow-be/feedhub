#!/usr/bin/env python3
"""feedhub-post: report to feedhub from systemd units, cron and scripts. Standard library only: copy this one
file anywhere (infra ships it as scripts/feedhub-post).

  # systemd: after every run of the service (systemd sets SERVICE_RESULT, EXIT_STATUS, INVOCATION_ID)
  ExecStopPost=-/usr/local/bin/feedhub-post run --unit %n --user --every 15m

  # cron or anything else: wrap the command (its output still goes to stdout; exit code kept)
  feedhub-post run --unit zabbix-export --every 1d -- /path/to/zabbix-export-git.sh

  feedhub-post item --channel patching --key pack00bel-nbx01/reboot --title "Reboot pending" --priority p3
  feedhub-post item --channel patching --key pack00bel-nbx01/reboot --title "Reboot pending" --status done
  feedhub-post sync --channel patching --source patch items.json     # JSON list of items; - for stdin

Environment: FEEDHUB_URL, FEEDHUB_TOKEN or FEEDHUB_TOKEN_FILE, FEEDHUB_SITE (or --url/--token-file/--site).
A report that cannot be sent is a warning, never a failure of the unit it reports on.

--every tells NetBox how often the unit runs: it opens "<unit>/missed" when reports stop. On a failure the whole
output goes along (--log failure, the default): feedhub keeps it, NetBox gets the last lines and a link.
"""
import argparse
import collections
import datetime
import json
import os
import socket
import subprocess
import sys
import urllib.error
import urllib.request

TAIL = 20
MAX_LOG = 1024 * 1024


def now_iso():
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def send(url, token, path, payload, timeout=20):
    req = urllib.request.Request(url.rstrip("/") + path, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}",
                                          "User-Agent": "feedhub-post"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def journal(unit, user, lines=TAIL, invocation=None):
    """This run's journal (systemd sets INVOCATION_ID for ExecStopPost), else the unit's last lines."""
    sel = [f"_SYSTEMD_INVOCATION_ID={invocation}"] if invocation else ["-n", str(lines), "-u", unit]
    cmd = ["journalctl", "--no-pager", "-o", "cat"] + sel + (["--user"] if user else [])
    try:
        out = subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout
    except (OSError, subprocess.SubprocessError):
        return ""
    if invocation and not out.strip():  # user units log the invocation under another field on some versions
        return journal(unit, user, lines)
    return out


def journal_tail(unit, user, lines=TAIL):
    return journal(unit, user, lines)[-8000:]


def wrap(cmd):
    """Run cmd, pass its output through; (exit code, last lines, whole output up to MAX_LOG from the end)."""
    tail = collections.deque(maxlen=TAIL)
    whole = collections.deque()
    size = 0
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    except OSError as e:
        return 127, str(e), str(e)
    for line in p.stdout:
        sys.stdout.write(line)
        tail.append(line)
        whole.append(line)
        size += len(line)
        while size > MAX_LOG and len(whole) > 1:
            size -= len(whole.popleft())
    return p.wait(), "".join(tail)[-8000:], "".join(whole)


def tail_of(text, lines=TAIL):
    return "\n".join(text.rstrip("\n").split("\n")[-lines:])[-8000:]


def main(argv=None):
    ap = argparse.ArgumentParser(prog="feedhub-post", description=__doc__.split("\n\n")[0])
    ap.add_argument("--url", default=os.environ.get("FEEDHUB_URL"))
    ap.add_argument("--token-file", default=os.environ.get("FEEDHUB_TOKEN_FILE"))
    ap.add_argument("--site", default=os.environ.get("FEEDHUB_SITE", ""))
    ap.add_argument("--dry-run", action="store_true", help="print the payload, send nothing")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run", help="report a run of a unit or command")
    r.add_argument("--unit", required=True)
    r.add_argument("--user", action="store_true", help="a systemd user unit (journalctl --user)")
    r.add_argument("--result", help="default: $SERVICE_RESULT, or success/exit-code from the wrapped command")
    r.add_argument("--exit-status", help="default: $EXIT_STATUS")
    r.add_argument("--no-log", action="store_true", help="send no output at all (same as --log never)")
    r.add_argument("--log", choices=["failure", "always", "never"], default="failure",
                   help="when to send the whole output (feedhub keeps it; default: on failure)")
    r.add_argument("--every", help="how often it runs (15m, 12h, 1d): NetBox opens <unit>/missed when it stops")
    r.add_argument("--kind", choices=["systemd", "cron", "ansible", "script"],
                   help="default: systemd without a command, cron with one")
    r.add_argument("--link", default="", help="a page about this unit (http/https)")
    r.add_argument("--priority", choices=["p1", "p2", "p3", "p4"], help="of the to-do a failure opens (p2)")
    r.add_argument("command", nargs=argparse.REMAINDER, help="-- command to run and report")
    i = sub.add_parser("item", help="open, update or close one item")
    i.add_argument("--channel", required=True)
    i.add_argument("--key", required=True)
    i.add_argument("--title", required=True)
    i.add_argument("--priority", default="p3", choices=["p1", "p2", "p3", "p4"])
    i.add_argument("--status", default="open", choices=["open", "done"])
    for f in ("host", "link", "action", "summary"):
        i.add_argument(f"--{f}", default="")
    s = sub.add_parser("sync", help="the complete open set of a source: the rest of its items close")
    s.add_argument("--channel", required=True)
    s.add_argument("--source")
    s.add_argument("file", help="JSON list of items, - for stdin")
    a = ap.parse_args(argv)

    rc = 0
    if a.cmd == "run":
        cmd = a.command[1:] if a.command[:1] == ["--"] else a.command
        started = now_iso()
        mode = "never" if a.no_log else a.log
        if cmd:
            rc, tail, whole = wrap(cmd)
            result = a.result or ("success" if rc == 0 else "exit-code")
            exit_status = a.exit_status if a.exit_status is not None else str(rc)
        else:
            started = None
            result = a.result or os.environ.get("SERVICE_RESULT", "success")
            exit_status = a.exit_status if a.exit_status is not None else os.environ.get("EXIT_STATUS", "")
            ok = result == "success"
            whole = "" if (mode == "never" or (ok and mode == "failure")) else \
                journal(a.unit, a.user, invocation=os.environ.get("INVOCATION_ID"))[-MAX_LOG:]
            tail = tail_of(whole) if whole else ("" if ok or mode == "never" else journal_tail(a.unit, a.user))
        ok = result == "success"
        if mode == "never" or ok:
            tail = ""
        send_log = mode == "always" or (mode == "failure" and not ok)
        action = f"journalctl {'--user ' if a.user else ''}-u {a.unit}" if not cmd else ""
        payload = {"unit": a.unit, "site": a.site, "host": socket.gethostname(), "result": result,
                   "exit_status": exit_status, "started": started, "finished": now_iso(), "log_tail": tail,
                   "action": action, "kind": a.kind or ("cron" if cmd else "systemd"), "link": a.link}
        if a.every:
            payload["every"] = a.every
        if a.priority:
            payload["priority"] = a.priority
        if send_log and whole:
            payload["log"] = whole
        path = "/v1/runs"
    elif a.cmd == "item":
        path, payload = "/v1/items", {"channel": a.channel, "site": a.site, "items": [{
            "key": a.key, "title": a.title, "priority": a.priority, "status": a.status, "host": a.host,
            "link": a.link, "action": a.action, "summary": a.summary}]}
    else:
        with (sys.stdin if a.file == "-" else open(a.file)) as f:
            items = json.load(f)
        path, payload = "/v1/sync", {"channel": a.channel, "site": a.site, "source": a.source, "items": items}

    if a.dry_run:
        print(json.dumps({"path": path, "payload": payload}, indent=1))
        return rc
    token = os.environ.get("FEEDHUB_TOKEN")
    if not token and a.token_file:
        try:
            with open(a.token_file) as f:
                token = f.read().strip()
        except OSError as e:
            print(f"feedhub-post: {e}", file=sys.stderr)
    if not a.url or not token:
        print("feedhub-post: no FEEDHUB_URL or token: nothing sent", file=sys.stderr)
        return rc
    try:
        send(a.url, token, path, payload)
    except (OSError, urllib.error.URLError, ValueError) as e:
        print(f"feedhub-post: not sent: {e}", file=sys.stderr)
    return rc


if __name__ == "__main__":
    sys.exit(main())
