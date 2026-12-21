import pathlib

import pytest
import yaml
from conftest import TOKENS, make_cfg

from feedhub.config import DEFAULT_HOSTS, ConfigError, parse, seconds, token_hash

ROOT = pathlib.Path(__file__).parent.parent


def test_durations():
    assert [seconds(x) for x in (90, "90", "15m", "12h", "1d")] == [90, 90, 900, 43200, 86400]
    with pytest.raises(ConfigError):
        seconds("soon")


@pytest.mark.parametrize("data", [
    {},
    {"database": "x", "tokens": [{"name": "t", "sha256": "short"}]},
    {"database": "x", "tokens": [{"name": "t", "sha256": "0" * 64, "write": ["mirror"]}]},
    {"database": "x", "tokens": [{"name": "t", "sha256": "0" * 64, "read": ["Not A Scope"]}]},
    {"database": "x", "tokens": [{"name": "t", "sha256": "0" * 64}, {"name": "t", "sha256": "1" * 64}]},
    {"database": "x", "mirror": {"sources": [{"name": "a", "kind": "file", "url": "http://plain.example"}]}},
    {"database": "x", "mirror": {"sources": [{"name": "a", "kind": "ftp", "url": "https://x.example/f"}]}},
    {"database": "x", "mirror": {"allow_hosts": ["not a host"]}},
    {"database": "x", "mirror": {"upstream": {"token_env": "T"}}},
    {"database": "x", "events": {"expected": [{"unit": "u"}]}},
])
def test_bad_configs(data):
    with pytest.raises(ConfigError):
        parse(data)


def test_defaults(tmp_path):
    cfg = parse({"database": str(tmp_path / "f.db")})
    assert cfg.mirror.enabled and cfg.events.enabled and not cfg.mirror.public
    assert [s.name for s in cfg.mirror.sources] == ["wid", "kev", "epss"]
    assert set(DEFAULT_HOSTS) <= cfg.mirror.hosts()
    assert cfg.data_dir == str(tmp_path) and cfg.objects_dir == str(tmp_path / "objects")


def test_lanes_off(tmp_path):
    cfg = parse({"database": "x", "mirror": False, "events": False})
    assert not cfg.mirror.enabled and not cfg.events.enabled


def test_extra_sources_add_their_host(cfg):
    assert [s.name for s in cfg.mirror.sources] == ["wid", "kev", "epss", "fortinet"]
    assert "filestore.fortinet.com" in cfg.mirror.hosts()


def test_token_scopes_and_sites(cfg):
    nb = cfg.token(TOKENS["netbox"])
    assert nb.can("read", "events") and nb.can("read", "mirror") and not nb.can("write", "events")
    assert nb.site_ok("s1") and not nb.site_ok("s2") and not nb.all_sites
    assert cfg.token(TOKENS["admin"]).all_sites
    assert cfg.token("nope") is None and cfg.token("") is None


def test_a_010_config_still_loads(tmp_path):
    """fd001's 0.1.0 configuration: channels, channel tokens, runs.expected, the patchmap collector."""
    old = {
        "database": str(tmp_path / "f.db"), "base_url": "https://feed.internal.example",
        "channels": {"advisories": {"title": "Advisories", "teams": {"webhook_env": "H", "immediate": "p1"}},
                     "patching": {"title": "Patching"}, "runs": {"title": "Automation runs"}},
        "tokens": [{"name": "louis", "sha256": token_hash("l" * 32), "read": ["*"]},
                   {"name": "netbox", "sha256": token_hash("n" * 32), "read": ["advisories", "patching"]},
                   {"name": "patch", "sha256": token_hash("p" * 32), "write": ["patching"]},
                   {"name": "runs", "sha256": token_hash("r" * 32), "write": ["runs"]}],
        "runs": {"expected": [{"site": "pack00bel", "unit": "patch-site-pack.service", "every": "1d"}]},
        "collectors": {"patchmap": {"url": "https://netbox.example", "token_env": "T", "site": "pack00bel"}},
    }
    cfg = parse(old)
    assert cfg.token("l" * 32).read == ["events", "mirror"]
    assert cfg.token("n" * 32).read == ["events", "mirror"]
    assert cfg.token("p" * 32).write == ["events"] and cfg.token("r" * 32).write == ["events"]
    assert cfg.events.every_for("pack00bel", "patch-site-pack.service") == 86400
    assert cfg.events.every_for("other", "patch-site-pack.service") is None
    assert any("channels" in n for n in cfg.notes) and any("collectors" in n for n in cfg.notes)


def test_public_mirror_with_events_is_noted(tmp_path):
    cfg = make_cfg(tmp_path, mirror={"public": True})
    assert any("publish only /v1/mirror" in n for n in cfg.notes)


@pytest.mark.parametrize("name", ["config.example.yml", "contrib/config.public.yml", "contrib/config.offline.yml"])
def test_example_configs_parse(name):
    cfg = parse(yaml.safe_load((ROOT / name).read_text()))
    assert cfg.mirror.enabled
