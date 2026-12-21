# feedhub callback for Ansible: report every playbook run to feedhub's events lane. Standard library only.
# Apache-2.0, https://github.com/Packetflow-be/feedhub
#
#   ansible.cfg:  [defaults]
#                 callback_plugins = /path/to/feedhub/contrib/ansible
#                 callbacks_enabled = feedhub
#   environment:  FEEDHUB_URL, FEEDHUB_TOKEN or FEEDHUB_TOKEN_FILE, FEEDHUB_SITE,
#                 FEEDHUB_UNIT (default ansible/<playbook file>), FEEDHUB_EVERY (e.g. 1d: a missed run opens a to-do)
#
# NetBox (netbox-patchmap) opens a to-do per host that failed or was unreachable, and one for the run; the next
# good run closes them. A report that cannot be sent is a warning; it never fails the playbook. Check mode
# (--check) runs are not reported unless FEEDHUB_REPORT_CHECK=1.
DOCUMENTATION = """
name: feedhub
type: notification
short_description: report playbook runs to feedhub
description:
  - Posts one run per playbook to feedhub (/v1/runs) with per-host stats and the failed tasks.
requirements:
  - FEEDHUB_URL and FEEDHUB_TOKEN (or FEEDHUB_TOKEN_FILE) in the environment
"""

import datetime
import json
import os
import socket
import urllib.error
import urllib.request

from ansible import context
from ansible.plugins.callback import CallbackBase

MAX_LOG = 1024 * 1024


def _now():
    return datetime.datetime.now(datetime.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _msg(result):
    r = result._result
    parts = [str(r.get("msg") or "")]
    for k in ("stderr", "stdout", "module_stderr"):
        if r.get(k):
            parts.append(str(r[k])[-2000:])
    return "\n".join(p for p in parts if p).strip()[:4000]


class CallbackModule(CallbackBase):
    CALLBACK_VERSION = 2.0
    CALLBACK_TYPE = "notification"
    CALLBACK_NAME = "feedhub"
    CALLBACK_NEEDS_ENABLED = True

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.started = _now()
        self.playbook = "playbook"
        self.failures = []

    def v2_playbook_on_start(self, playbook):
        self.playbook = os.path.basename(getattr(playbook, "_file_name", "") or "playbook")

    def v2_runner_on_failed(self, result, ignore_errors=False):
        if ignore_errors:
            return
        self.failures.append({"host": result._host.get_name(), "task": result._task.get_name()[:300],
                              "msg": _msg(result)})

    def v2_runner_on_unreachable(self, result):
        self.failures.append({"host": result._host.get_name(), "task": result._task.get_name()[:300],
                              "msg": "unreachable: " + _msg(result)})

    def v2_playbook_on_stats(self, stats):
        if (context.CLIARGS or {}).get("check") and os.environ.get("FEEDHUB_REPORT_CHECK") != "1":
            return
        url = os.environ.get("FEEDHUB_URL", "")
        token = os.environ.get("FEEDHUB_TOKEN", "")
        if not token and os.environ.get("FEEDHUB_TOKEN_FILE"):
            try:
                with open(os.environ["FEEDHUB_TOKEN_FILE"]) as f:
                    token = f.read().strip()
            except OSError as e:
                self._display.warning(f"feedhub: {e}")
        if not url or not token:
            return
        hosts = {h: {k: int(v) for k, v in stats.summarize(h).items()} for h in sorted(stats.processed)}
        bad = sorted(h for h, s in hosts.items() if s.get("failures") or s.get("unreachable"))
        lines = [f"PLAY RECAP {self.playbook}"]
        lines += [f"{h}: " + " ".join(f"{k}={v}" for k, v in sorted(s.items())) for h, s in hosts.items()]
        for f in self.failures:
            lines += ["", f"[{f['host']}] {f['task']}", f["msg"]]
        log = "\n".join(lines)[-MAX_LOG:]
        payload = {
            "unit": os.environ.get("FEEDHUB_UNIT") or f"ansible/{self.playbook}",
            "site": os.environ.get("FEEDHUB_SITE", ""),
            "host": socket.gethostname(),
            "result": "failed" if bad else "success",
            "exit_status": 2 if bad else 0,
            "started": self.started,
            "finished": _now(),
            "kind": "ansible",
            "hosts": hosts,
            "failures": self.failures[:500],
            "log_tail": "\n".join(lines[-20:])[-8000:] if bad else "",
            "action": (f"Read the run's log; ansible-playbook {self.playbook} --limit {','.join(bad[:20])}"
                       if bad else ""),
        }
        if os.environ.get("FEEDHUB_EVERY"):
            payload["every"] = os.environ["FEEDHUB_EVERY"]
        if bad:
            payload["log"] = log
        req = urllib.request.Request(url.rstrip("/") + "/v1/runs", data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "Authorization": f"Bearer {token}",
                                              "User-Agent": "feedhub-ansible"})
        try:
            urllib.request.urlopen(req, timeout=20).read()  # noqa: S310 (the operator's feedhub)
        except (OSError, urllib.error.URLError, ValueError) as e:
            self._display.warning(f"feedhub: run not reported: {e}")
