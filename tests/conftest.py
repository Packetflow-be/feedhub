import datetime

import pytest

from feedhub.config import parse, token_hash
from feedhub.store import Store

TOKENS = {"admin": "a" * 32, "reader": "r" * 32, "patch": "p" * 32, "runs": "u" * 32}
NOW = datetime.datetime(2026, 12, 21, 10, 0, tzinfo=datetime.UTC)


def make_cfg(**extra):
    data = {
        "database": ":memory:",
        "base_url": "https://feed.example.test",
        "channels": {
            "advisories": {"title": "Advisories",
                           "teams": {"webhook_env": "HOOK_ADV", "immediate": "p1", "digest": "p2",
                                     "digest_at": "07:00"}},
            "patching": {"title": "Patching", "retention_days": 7},
            "runs": {"title": "Automation runs", "teams": {"webhook_env": "HOOK_RUNS", "immediate": "p2",
                                                            "resolved": True}},
        },
        "tokens": [
            {"name": "admin", "sha256": token_hash(TOKENS["admin"]), "read": ["*"], "write": ["*"]},
            {"name": "reader", "sha256": token_hash(TOKENS["reader"]), "read": ["advisories", "patching"]},
            {"name": "patch", "sha256": token_hash(TOKENS["patch"]), "write": ["patching"]},
            {"name": "runs", "sha256": token_hash(TOKENS["runs"]), "write": ["runs"]},
        ],
        "runs": {"expected": [{"site": "s1", "unit": "patch.service", "every": "1d"}]},
    }
    data.update(extra)
    return parse(data)


@pytest.fixture
def cfg():
    return make_cfg()


@pytest.fixture
def store():
    return Store(":memory:")
