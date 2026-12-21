#!/usr/bin/env python3
"""feedhub-post: report to feedhub from systemd units, cron and scripts. Standard library only: copy this one
file anywhere (infra ships it as scripts/feedhub-post).

  # systemd: after every run of the service (systemd sets SERVICE_RESULT and EXIT_STATUS)
  ExecStopPost=-/usr/local/bin/feedhub-post run --unit %n --user

  # cron or anything else: wrap the command (its output still goes to stdout; exit code kept)
  feedhub-post run --unit zabbix-export -- /path/to/zabbix-export-git.sh

  feedhub-post item --channel patching --key pack00bel-nbx01/reboot --title "Reboot pending" --priority p3
  feedhub-post item --channel patching --key pack00bel-nbx01/reboot --title "Reboot pending" --status done
  feedhub-post sync --channel patching --source patch items.json     # JSON list of items; - for stdin

Environment: FEEDHUB_URL, FEEDHUB_TOKEN or FEEDHUB_TOKEN_FILE, FEEDHUB_SITE (or --url/--token-file/--site).
A report that cannot be sent is a warning, never a failure of the unit it reports on.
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


def now_iso():
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def send(url, token, path, payload, timeout=20):
    req = urllib.request.Request(url.rstrip("/") + path, data=json.dumps(payload).encode(), method="POST",
                                 headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}",
                                          "User-Agent": "feedhub-post"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read() or b"{}")


def journal_tail(unit, user, lines=TAIL):
    cmd = ["journalctl", "--no-pager", "-o", "cat", "-n", str(lines), "-u", unit] + (["--user"] if user else [])
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=20).stdout[-8000:]
    except (OSError, subprocess.SubprocessError):
        return ""


def wrap(cmd):
    """Run cmd, pass its output through, keep the last lines; (exit code, tail)."""
    tail = collections.deque(maxlen=TAIL)
    try:
        p = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace")
    except OSError as e:
        return 127, str(e)
    for line in p.stdout:
        sys.stdout.write(line)
        tail.append(line)
    return p.wait(), "".join(tail)[-8000:]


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
    r.add_argument("--no-log", action="store_true", help="do not send the last lines of output")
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
        if cmd:
            rc, tail = wrap(cmd)
            result = a.result or ("success" if rc == 0 else "exit-code")
            exit_status = a.exit_status if a.exit_status is not None else str(rc)
        else:
            started = None
            result = a.result or os.environ.get("SERVICE_RESULT", "success")
            exit_status = a.exit_status if a.exit_status is not None else os.environ.get("EXIT_STATUS", "")
            tail = "" if result == "success" else journal_tail(a.unit, a.user)
        if a.no_log or result == "success":
            tail = ""
        action = f"journalctl {'--user ' if a.user else ''}-u {a.unit}" if not cmd else ""
        path, payload = "/v1/runs", {"unit": a.unit, "site": a.site, "host": socket.gethostname(), "result": result,
                                     "exit_status": exit_status, "started": started, "finished": now_iso(),
                                     "log_tail": tail, "action": action}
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
