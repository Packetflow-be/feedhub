import json

import pytest
from conftest import make_cfg

from feedhub import post
from feedhub.config import ConfigError, parse, seconds, token_hash


def test_durations():
    assert [seconds(x) for x in (90, "90", "15m", "12h", "1d")] == [90, 90, 900, 43200, 86400]
    with pytest.raises(ConfigError):
        seconds("soon")


@pytest.mark.parametrize("data", [
    {},
    {"database": "x", "channels": {"Bad Name": {}}},
    {"database": "x", "tokens": [{"name": "t", "sha256": "short"}]},
    {"database": "x", "channels": {"a": {}}, "tokens": [{"name": "t", "sha256": "0" * 64, "read": ["b"]}]},
    {"database": "x", "channels": {"a": {"teams": {"webhook_env": "H", "immediate": "p7"}}}},
    {"database": "x", "runs": {"expected": [{"unit": "u", "every": "1d"}]}},
    {"database": "x", "collectors": {"patchmap": {"url": "u", "token_env": "T", "site": "s"}}},
])
def test_bad_configs(data):
    with pytest.raises(ConfigError):
        parse(data)


def test_token_lookup(cfg):
    assert cfg.token("r" * 32).name == "reader"
    assert cfg.token("nope") is None and cfg.token("") is None
    assert make_cfg().tokens[0].sha256 == token_hash("a" * 32)


def dry(capsys, monkeypatch, *args, env=None):
    for k in ("FEEDHUB_URL", "FEEDHUB_TOKEN", "FEEDHUB_TOKEN_FILE", "SERVICE_RESULT", "EXIT_STATUS"):
        monkeypatch.delenv(k, raising=False)
    for k, v in (env or {}).items():
        monkeypatch.setenv(k, v)
    rc = post.main(["--site", "s1", "--dry-run", *args])
    out = capsys.readouterr().out
    return rc, out, json.loads(out[out.index('{\n "path"'):])


def test_post_exec_stop_post_failure(capsys, monkeypatch):
    monkeypatch.setattr(post, "journal_tail", lambda unit, user: f"tail of {unit} user={user}")
    rc, _, p = dry(capsys, monkeypatch, "run", "--unit", "patch-site-pack.service", "--user",
                   env={"SERVICE_RESULT": "exit-code", "EXIT_STATUS": "2"})
    assert rc == 0 and p["path"] == "/v1/runs"
    pl = p["payload"]
    assert (pl["unit"], pl["result"], pl["exit_status"], pl["site"]) == ("patch-site-pack.service", "exit-code", "2",
                                                                          "s1")
    assert pl["log_tail"] == "tail of patch-site-pack.service user=True"
    assert pl["action"] == "journalctl --user -u patch-site-pack.service"


def test_post_exec_stop_post_success_sends_no_log(capsys, monkeypatch):
    monkeypatch.setattr(post, "journal_tail", lambda *a: 1 / 0)
    _, _, p = dry(capsys, monkeypatch, "run", "--unit", "x.service", env={"SERVICE_RESULT": "success",
                                                                         "EXIT_STATUS": "0"})
    assert p["payload"]["result"] == "success" and p["payload"]["log_tail"] == ""


def test_post_wraps_a_command_and_keeps_its_exit_code(capsys, monkeypatch):
    rc, out, p = dry(capsys, monkeypatch, "run", "--unit", "zabbix-export", "--", "sh", "-c", "echo hello; exit 3")
    assert rc == 3 and out.startswith("hello\n")
    assert p["payload"]["result"] == "exit-code" and p["payload"]["exit_status"] == "3"
    assert p["payload"]["log_tail"] == "hello\n"


def test_post_without_url_is_a_warning_not_a_failure(capsys, monkeypatch):
    monkeypatch.delenv("FEEDHUB_URL", raising=False)
    monkeypatch.delenv("FEEDHUB_TOKEN", raising=False)
    assert post.main(["item", "--channel", "patching", "--key", "k", "--title", "t"]) == 0
    assert "nothing sent" in capsys.readouterr().err


def test_post_unreachable_is_a_warning(capsys, monkeypatch):
    monkeypatch.setenv("FEEDHUB_TOKEN", "t" * 32)
    assert post.main(["--url", "http://127.0.0.1:9", "run", "--unit", "u", "--", "true"]) == 0
    assert "not sent" in capsys.readouterr().err


def test_post_sync_reads_stdin(capsys, monkeypatch):
    import io
    monkeypatch.setattr("sys.stdin", io.StringIO('[{"key": "a", "title": "A"}]'))
    _, _, p = dry(capsys, monkeypatch, "sync", "--channel", "patching", "--source", "patch", "-")
    assert p["payload"] == {"channel": "patching", "site": "s1", "source": "patch",
                            "items": [{"key": "a", "title": "A"}]}


def test_example_config_parses():
    import pathlib

    import yaml
    cfg = parse(yaml.safe_load((pathlib.Path(__file__).parent.parent / "config.example.yml").read_text()))
    assert list(cfg.channels) == ["advisories", "patching", "runs"] and cfg.patchmap.every == 900


def test_digest_at_read_as_base_60_by_yaml():
    import yaml
    text = "database: x\nchannels:\n  a:\n    teams: {webhook_env: H, digest: p2, digest_at: 19:00}"
    cfg = parse(yaml.safe_load(text))
    assert cfg.channels["a"].teams.digest_at == "19:00"
