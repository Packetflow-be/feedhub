# Changelog

## 0.1.0 (2026-12-21)

First version: items upserted by channel + site + key, `/v1/items`, `/v1/sync` (closes what a source no longer
reports), `/v1/runs` (failed run opens, success closes, missed runs from `runs.expected`); Atom, RSS, JSON and an
HTML to-do list per channel; read/write tokens per channel (sha256 in the config); Teams Workflow cards
(immediate, daily digest, resolved); the netbox-patchmap collector (open matches, one item per advisory +
software + version); `feedhub-post` for systemd, cron and scripts; `feedhub backup`.
