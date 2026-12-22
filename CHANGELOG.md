# Changelog

## 0.2.2 (2026-12-22)

Fetching no longer leaks memory: one HTTP client is shared by every fetch. 0.2.0 and 0.2.1 built one per document,
about 0.65 MB each that never came back; the 12-hourly refresh of ~4,400 documents ran a 1 GB host out of memory.

## 0.2.1 (2026-12-21)

- **CVE records:** the mirror relays `cveawg.mitre.org/api/cve/CVE-…` (that path only), fetched on demand and kept
  like the Ubuntu and OSV lookups (`lookup_ttl`). netbox-patchmap 0.6.0 reads kernel.org's records there to judge
  Proxmox kernels. No configuration change, unless `mirror.paths` has its own rule for this host. A feedhub with an
  `upstream` needs the upstream on 0.2.1 first.

## 0.2.0 (2026-12-21)

feedhub becomes the intake for NetBox, in two lanes; **to-dos move to NetBox** (netbox-patchmap 0.5.0).

- **Mirror lane:** `GET /v1/mirror/<host>/<path>` relays allowed hosts' advisory data as published (content type,
  ETag/304, gzip, `X-Feedhub-Fetched-At`), cached on disk by SHA-256. Sources fetched ahead on a schedule (WID CSAF
  feed with its recent documents, CISA KEV, the EPSS bulk file, vendor RSS with linked CSAF); anything else on an
  allowed host fetched on demand, refreshed while asked for, dropped when not. EPSS API questions answered from
  the bulk file. `upstream` (another feedhub), `offline` (bundles only), `public` (no token for this lane).
  `/v1/sources`. Bundles: `feedhub bundle export|import`, signed with `ssh-keygen -Y`, every body checked.
- **Events lane:** `/v1/items`, `/v1/sync`, `/v1/runs` keep 0.1.0's payloads and become numbered events that NetBox
  pulls (`/v1/events?after=`, with `gap` when some were deleted first). Runs may carry `every`, `kind`, `link`, the
  whole `log` (kept apart, `/v1/logs/<id>`) and Ansible's per-host `hosts`/`failures`. `/v1/status`.
- **Tokens** get scopes (`read: [events, mirror]`, `write: [events]`) and `sites`.
- `feedhub-post run`: `--every`, `--log failure|always|never` (whole output; systemd: this invocation's journal),
  `--kind`, `--link`, `--priority`.
- **Ansible callback** `contrib/ansible/feedhub.py`: one run per playbook with per-host results.
- CLI: `refresh`, `bundle export|import`; `check-config` shows lanes, scopes and how a 0.1.0 config was read.
- **Removed:** to-do items, channels, the HTML/Atom/RSS/JSON to-do feeds, Teams cards and the patchmap collector
  (all in NetBox now). A 0.1.0 configuration still loads.

## 0.1.0 (2026-12-21)

First version: items upserted by channel + site + key, `/v1/items`, `/v1/sync` (closes what a source no longer
reports), `/v1/runs` (failed run opens, success closes, missed runs from `runs.expected`); Atom, RSS, JSON and an
HTML to-do list per channel; read/write tokens per channel (sha256 in the config); Teams Workflow cards
(immediate, daily digest, resolved); the netbox-patchmap collector (open matches, one item per advisory +
software + version); `feedhub-post` for systemd, cron and scripts; `feedhub backup`.
