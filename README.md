# feedhub

The place where things come in, for NetBox. Two lanes, each on or off:

- **Mirror lane:** public advisory data (CSAF feeds, CISA KEV, EPSS, vendor RSS, GitHub/Ubuntu/OSV/CVE lookups) kept
  and relayed **exactly as published**. NetBox ([netbox-patchmap](https://github.com/Packetflow-be/netbox-patchmap))
  reads every advisory source through it, so NetBox itself needs no internet access, and a site without internet
  is fed by signed bundles.
- **Events lane:** what automation reports (systemd timers, cron jobs, Ansible runs, the patch run) is kept until
  NetBox pulls it. NetBox turns it into to-dos on the devices and VMs it is about.

feedhub stores and relays; it does not judge. Matching advisories to software and deciding what is a to-do happen
in NetBox.

```
 internet                                   sites (timers, cron, Ansible, make patch)
 WID, KEV, EPSS, vendor RSS,                         │ POST /v1/runs, /v1/items, /v1/sync
 GitHub, Ubuntu, OSV, CVE                            ▼
        │                  ┌──────────────────── feedhub ────────────────────┐
        └─────────────────►│ mirror lane (public data)  │ events lane (site) │
                           └───────────┬────────────────┴─────────┬─────────┘
                    GET /v1/mirror/... │                          │ GET /v1/events?after=n
                                       ▼                          ▼
                                NetBox (netbox-patchmap): advisories, matches, to-dos, Teams
```

The same feedhub runs at every tier: HQ reads the internet; a customer's feedhub reads HQ's mirror (`upstream`);
an air-gapped plant's feedhub reads bundles (`offline`). Public data flows **down** the tiers. A site's events
stay at that site's feedhub; they go up only where a site is yours to manage.

## Mirror lane

Ask `GET /v1/mirror/<host>/<path>?<query>` for `https://<host>/<path>?<query>`: the bytes as the origin sent them,
with the origin's content type, an `ETag` (`If-None-Match` gives 304), gzip when the client asks for it, and
`X-Feedhub-Fetched-At`: when the origin was read (through an upstream feedhub too). That header is how NetBox
knows how old its advisory data is.

Only allowed hosts are fetched (the defaults below, the hosts of `mirror.sources`, `mirror.allow_hosts`): feedhub
is not an open proxy. Anything else is a 404.

| Default source | Kind | What feedhub does with it |
|---|---|---|
| `wid` CERT-Bund WID CSAF feed | `csaf-rolie` | fetched every hour; documents of entries updated in the last `prefetch_days` (120) fetched ahead |
| `kev` CISA KEV | `file` | every 6 hours |
| `epss` FIRST EPSS bulk file | `epss` | every day; loaded so that `api.first.org/data/v1/epss?cve=…` is answered from it |
| vendor feeds (`extra_sources`, e.g. Fortinet PSIRT) | `rss` | every hour; the JSON (CSAF) documents they link fetched ahead |

Everything else on an allowed host (`api.github.com`, `ubuntu.com`, `api.osv.dev`, `cveawg.mitre.org`, documents) is
fetched on demand and kept (`lookup_ttl` 12 h, a 404 too); feedhub refreshes what is still asked for in the
background and drops what nobody asked for in `keep_days` (30). A source is always served from the copy; when it can't
be refreshed, `/v1/sources` and `/healthz` say why and the copy keeps being served. An origin that is down and an object that
was fetched before: the old copy is served with `X-Feedhub-Stale: 1`.

Sizes, measured 2026-12-21 from a cold start: 4 sources + 4,399 prefetched CSAF documents = 26 MB on disk, 431,519
EPSS scores, 184 MB peak memory, 10.5 minutes for the first fill (afterwards the queue drains 200 documents a
tick). `/v1/sources` lists what is held.

**Upstream** (`mirror.upstream: {url, token_env}`): fetch from another feedhub's `/v1/mirror/` instead of the
origins. That feedhub needs a token with `read: [mirror]` for this one.

**Offline** (`mirror.offline: true`): never fetch; serve what bundles brought in, 404 (`X-Feedhub-Miss: 1`) for
the rest.

```
feedhub bundle export bundle.tar --sign-key /etc/feedhub/bundle-signing-key     # where there is internet
feedhub bundle export update.tar --since 2026-12-01 --sign-key …                  # only what changed since
feedhub bundle import bundle.tar --allowed-signers /etc/feedhub/allowed_signers   # on the offline site
```

A bundle is a tar: `manifest.json` (every object, its SHA-256 and when the origin was read), its SSH signature
(`ssh-keygen -Y sign`, namespace `feedhub-bundle`), and the bodies. Import checks the signature (with
`--allowed-signers`) and every body against its SHA-256, and only takes objects newer than what it holds. Carry
bundles the way the site's other updates come in (with the Pulp/WSUS media).

## Events lane

Writes (the payloads of feedhub 0.1.0, unchanged):

```
POST /v1/items  {"channel": "patching", "site": "pack00bel", "items": [{"key", "title", "summary", "priority",
                 "status": "open|done", "host", "link", "action"}]}
POST /v1/sync   {"channel": "patching", "site": "pack00bel", "source": "patch", "items": [...]}   # the complete set
POST /v1/runs   {"unit", "site", "host", "result", "exit_status", "started", "finished", "log_tail", "action",
                 "priority", "link", "every": "15m", "kind": "systemd|cron|ansible|script", "log": "<whole output>",
                 "hosts": {"<host>": {"ok", "changed", "failures", "unreachable", …}}, "failures": [{host, task, msg}]}
```

Each write is one event, numbered, kept `events.keep_days` (30). A run's whole `log` (up to `max_log_bytes`, the end
kept) is stored on its own for `log_keep_days` (14); the event carries `log_url` instead.

Reads (NetBox): `GET /v1/events?after=<number>&limit=500` → `{events, last, latest, oldest, gap, more}`: pass
`last` as the next `after`. `gap` is true when events were deleted before this reader got them. `/v1/logs/<id>`
returns a log, `/v1/status` the events per site in the last 24 h and when each reader last pulled.

**Tokens** (`feedhub hash-token`; only the SHA-256 goes in the config): `read: [events, mirror]`, `write:
[events]`, `sites: [pack00bel]` (default all). A token reads and writes only its sites' events and logs. One
writer token per site and source; one reader token per NetBox.

### Reporting from systemd, cron and scripts

`feedhub-post` (one stdlib-only file, `feedhub/post.py`; infra ships it as `scripts/feedhub-post`):

```
ExecStopPost=-/usr/local/bin/feedhub-post run --unit %n --user --every 15m      # systemd (user) service
feedhub-post run --unit zabbix-export --every 1d -- /usr/local/bin/export.sh     # cron: wraps the command
feedhub-post item --channel patching --key nbx01/reboot --title "Reboot pending" --priority p3
```

`--every` tells NetBox how often the unit runs: it opens `<unit>/missed` when reports stop. On a failure the whole
output goes along (systemd: this invocation's journal, `INVOCATION_ID`; cron: what the command printed); `--log
always|failure|never`. It reads `FEEDHUB_URL`, `FEEDHUB_TOKEN` or `FEEDHUB_TOKEN_FILE`, `FEEDHUB_SITE`. A report
that cannot be sent is a warning on stderr, never a failure of the unit it reports on.

### Reporting from Ansible

`contrib/ansible/feedhub.py` is a callback plugin (stdlib only): one run per playbook with every host's stats and
the failed tasks.

```ini
# ansible.cfg
[defaults]
callback_plugins = /opt/feedhub/contrib/ansible
callbacks_enabled = feedhub
```

Environment: `FEEDHUB_URL`, `FEEDHUB_TOKEN`/`FEEDHUB_TOKEN_FILE`, `FEEDHUB_SITE`, optional `FEEDHUB_UNIT` (default
`ansible/<playbook>`) and `FEEDHUB_EVERY`. NetBox opens one to-do per host that failed or was unreachable, on that
host, and closes it when the host's next run is clean. `--check` runs are not reported (`FEEDHUB_REPORT_CHECK=1`
to report them).

## To-dos

They live in NetBox now (netbox-patchmap 0.5.0+): *Software → To-dos*, a dashboard widget, an *Open to-dos* panel
on every device and VM, Teams cards (immediate, daily digest, resolved). feedhub 0.1.0's HTML/RSS/Atom feeds, its
channels and Teams settings and its patchmap collector are gone.

## Run

```
pip install git+https://github.com/Packetflow-be/feedhub@v0.2.0
feedhub hash-token < token-file        # the sha256 for the config; the token itself never goes in it
feedhub --config /etc/feedhub/config.yml check-config
feedhub --config /etc/feedhub/config.yml refresh        # fill the mirror now (else the first ticks do)
feedhub --config /etc/feedhub/config.yml serve --host 0.0.0.0 --port 8080 --proxy-headers
feedhub --config /etc/feedhub/config.yml backup /var/backups/feedhub.db
```

Configurations: [config.example.yml](config.example.yml) (internal, both lanes),
[contrib/config.public.yml](contrib/config.public.yml) (public mirror),
[contrib/config.offline.yml](contrib/config.offline.yml) (air-gapped site); the unit:
[contrib/feedhub.service](contrib/feedhub.service). One process, SQLite (WAL) plus the body files under
`<data_dir>/objects`; timers run in the same process every `tick` seconds.

## Upgrading from 0.1.0

The 0.1.0 configuration still loads (`check-config` lists how it was read): channel names in a token's read/write
become the `events`/`mirror` scopes, `runs.expected` becomes `events.expected` (runs that don't say `--every` get it
from there), `channels` and `collectors` are ignored. The writers (patch role, `feedhub-post`, timers) need no
change. Order: feedhub 0.2.0 first (its mirror must answer before NetBox reads advisories through it), then
netbox-patchmap 0.5.0 with `feedhub_url`/`feedhub_token` right after (it pulls the events that came in meanwhile
and opens the to-dos). The token that 0.1.0's patchmap collector used to read NetBox is no longer needed.

## Public mirror

A public feedhub serves the mirror lane only: `mirror.public: true`, `events: false`
([contrib/config.public.yml](contrib/config.public.yml)). Never publish an instance with the events lane on: its
events say what is broken where. With both lanes on one host, publish only `/v1/mirror`, `/v1/sources` and
`/healthz` at the reverse proxy.

Relaying means redistributing. Check each source's terms before publishing it; what we know (2026-12-21), not legal
advice:

| Source | Terms as we understand them | Public? |
|---|---|---|
| CISA KEV | US government work, catalog published for reuse | yes |
| FIRST EPSS | free to use; FIRST asks for attribution | yes, with attribution on the index page |
| GitHub Advisory Database | CC-BY 4.0 (attribution) | yes, with attribution |
| CERT-Bund WID CSAF | TLP:CLEAR (no limit on sharing); BSI's terms of use not checked | check first |
| CVE records (`cveawg.mitre.org`) | [CVE terms of use](https://www.cve.org/Legal/TermsOfUse): free to reproduce and distribute, provided MITRE's copyright designation and that licence go with every copy | yes, with that notice next to the mirror |
| OSV, Ubuntu CVE tracker | per-source licences, not checked | check first |
| Vendor feeds (Fortinet PSIRT, …) | vendor copyright | ask the vendor, or keep internal |

Put rate limits in the reverse proxy. A public instance refuses `github_token_env` (anyone could make it ask GitHub with that token); GitHub then allows 60 requests an hour, so keep GitHub lookups on internal instances.

## Development

```
pip install -e '.[test]' ansible-core
ruff check . && pytest
```

The design and its rules: [docs/design.md](docs/design.md). Licence: Apache-2.0.
