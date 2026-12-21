import io
import json

from feedhub import post


def dry(capsys, monkeypatch, *args, env=None):
    for k in ("FEEDHUB_URL", "FEEDHUB_TOKEN", "FEEDHUB_TOKEN_FILE", "SERVICE_RESULT", "EXIT_STATUS", "INVOCATION_ID"):
        monkeypatch.delenv(k, raising=False)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    rc = post.main(["--site", "s1", "--dry-run", *args])
    out = capsys.readouterr().out
    return rc, out, json.loads(out[out.index('{\n "path"'):])


def test_exec_stop_post_failure_sends_this_runs_journal(capsys, monkeypatch):
    seen = {}

    def journal(unit, user, lines=20, invocation=None):
        seen.update(unit=unit, user=user, invocation=invocation)
        return "".join(f"line {i}\n" for i in range(30))
    monkeypatch.setattr(post, "journal", journal)
    rc, _, p = dry(capsys, monkeypatch, "run", "--unit", "patch-site-pack.service", "--user", "--every", "1d",
                   env={"SERVICE_RESULT": "exit-code", "EXIT_STATUS": "2", "INVOCATION_ID": "abc"})
    pl = p["payload"]
    assert rc == 0 and p["path"] == "/v1/runs" and seen["invocation"] == "abc" and seen["user"]
    assert (pl["unit"], pl["result"], pl["exit_status"], pl["site"], pl["every"], pl["kind"]) == (
        "patch-site-pack.service", "exit-code", "2", "s1", "1d", "systemd")
    assert pl["log"].startswith("line 0") and pl["log_tail"].startswith("line 10") and pl["log_tail"].endswith("29")
    assert pl["action"] == "journalctl --user -u patch-site-pack.service"


def test_success_sends_no_output(capsys, monkeypatch):
    monkeypatch.setattr(post, "journal", lambda *a, **k: 1 / 0)
    _, _, p = dry(capsys, monkeypatch, "run", "--unit", "x.service", env={"SERVICE_RESULT": "success",
                                                                         "EXIT_STATUS": "0"})
    assert p["payload"]["result"] == "success" and p["payload"]["log_tail"] == "" and "log" not in p["payload"]


def test_log_never(capsys, monkeypatch):
    monkeypatch.setattr(post, "journal", lambda *a, **k: 1 / 0)
    _, _, p = dry(capsys, monkeypatch, "run", "--unit", "x.service", "--log", "never",
                  env={"SERVICE_RESULT": "exit-code"})
    assert p["payload"]["log_tail"] == "" and "log" not in p["payload"]


def test_wraps_a_command_and_keeps_its_exit_code(capsys, monkeypatch):
    rc, out, p = dry(capsys, monkeypatch, "run", "--unit", "zabbix-export", "--every", "1d", "--", "sh", "-c",
                     "echo hello; exit 3")
    assert rc == 3 and out.startswith("hello\n")
    pl = p["payload"]
    assert pl["result"] == "exit-code" and pl["exit_status"] == "3" and pl["kind"] == "cron"
    assert pl["log_tail"] == "hello\n" and pl["log"] == "hello\n"


def test_always_sends_the_output_of_a_good_run(capsys, monkeypatch):
    _, _, p = dry(capsys, monkeypatch, "run", "--unit", "u", "--log", "always", "--", "echo", "fine")
    assert p["payload"]["log"] == "fine\n" and p["payload"]["log_tail"] == ""


def test_without_url_is_a_warning_not_a_failure(capsys, monkeypatch):
    monkeypatch.delenv("FEEDHUB_URL", raising=False)
    monkeypatch.delenv("FEEDHUB_TOKEN", raising=False)
    assert post.main(["item", "--channel", "patching", "--key", "k", "--title", "t"]) == 0
    assert "nothing sent" in capsys.readouterr().err


def test_unreachable_is_a_warning(capsys, monkeypatch):
    monkeypatch.setenv("FEEDHUB_TOKEN", "t" * 32)
    assert post.main(["--url", "http://127.0.0.1:9", "run", "--unit", "u", "--", "true"]) == 0
    assert "not sent" in capsys.readouterr().err


def test_sync_reads_stdin(capsys, monkeypatch):
    monkeypatch.setattr("sys.stdin", io.StringIO('[{"key": "a", "title": "A"}]'))
    _, _, p = dry(capsys, monkeypatch, "sync", "--channel", "patching", "--source", "patch", "-")
    assert p["payload"] == {"channel": "patching", "site": "s1", "source": "patch",
                            "items": [{"key": "a", "title": "A"}]}
