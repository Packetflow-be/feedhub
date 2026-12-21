"""The Ansible callback, run by a real ansible-playbook against a local feedhub (skipped without Ansible)."""
import json
import os
import pathlib
import shutil
import socket
import subprocess
import threading
import time

import pytest
import uvicorn
from conftest import TOKENS, make_cfg

from feedhub.app import create_app
from feedhub.store import Store

ROOT = pathlib.Path(__file__).parent.parent
pytestmark = pytest.mark.skipif(not shutil.which("ansible-playbook"), reason="needs ansible-playbook")


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def test_playbook_run_is_reported(tmp_path):
    cfg = make_cfg(tmp_path)
    store = Store(cfg.database)
    port = free_port()
    server = uvicorn.Server(uvicorn.Config(create_app(cfg, store, background=False), port=port, log_level="error"))
    t = threading.Thread(target=server.run, daemon=True)
    t.start()
    while not server.started:
        time.sleep(0.05)
    try:
        play = tmp_path / "site.yml"
        play.write_text(
            "- hosts: localhost\n  gather_facts: false\n  tasks:\n"
            "    - ansible.builtin.command: /bin/true\n"
            "    - name: Break\n      ansible.builtin.command: /bin/false\n")
        env = {**os.environ, "ANSIBLE_CALLBACK_PLUGINS": str(ROOT / "contrib" / "ansible"),
               "ANSIBLE_CALLBACKS_ENABLED": "feedhub", "FEEDHUB_URL": f"http://127.0.0.1:{port}",
               "FEEDHUB_TOKEN": TOKENS["patch"], "FEEDHUB_SITE": "s1", "FEEDHUB_EVERY": "1d",
               "ANSIBLE_LOCALHOST_WARNING": "false", "ANSIBLE_INVENTORY_UNPARSED_WARNING": "false"}
        r = subprocess.run(["ansible-playbook", "-i", "localhost,", "-c", "local", str(play)], env=env,
                           capture_output=True, text=True, timeout=120)
        assert r.returncode == 2, r.stdout + r.stderr
        events = store.events()
        assert len(events) == 1, r.stdout + r.stderr
        body = events[0]["body"]
        assert body["unit"] == "ansible/site.yml" and body["kind"] == "ansible" and body["result"] == "failed"
        assert body["hosts"]["localhost"]["failures"] == 1 and body["every"] == 86400
        assert body["failures"][0]["task"] == "Break" and body["log_url"]
        assert json.dumps(body)  # serialisable as stored
    finally:
        server.should_exit = True
        t.join(5)
