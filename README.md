# feedhub

A small internal service that turns operational events into **to-do feeds**: what to patch, what to check, which
automation run failed. Sources write with one HTTP call; people and tools read Atom, RSS, JSON or a plain HTML list;
Teams gets a card when something urgent opens.

One item per problem, not one per run: an item is upserted by `channel + site + key`, so a failing timer that
fails every 15 minutes is **one** open item, and it closes itself when the next run succeeds. A source that sends
its complete open set (`/v1/sync`) closes everything it no longer reports. The feed is a to-do list that cleans
itself up.

| Channel (example) | Written by | Opens | Closes |
|---|---|---|---|
| `advisories` | the built-in **patchmap** collector: open advisory matches from [netbox-patchmap](https://github.com/Packetflow-be/netbox-patchmap) | an advisory open (affected or check) on software we run, one item per advisory + software + version, with its hosts | the match is fixed, not affected or reviewed in NetBox |
| `patching` | the patch automation, through `/v1/sync` | unreachable host, reboot pending, held packages, failed upgrade | the next run no longer reports it |
| `runs` | `feedhub-post run` in a systemd unit's `ExecStopPost=` or around a cron command | a failed run; a unit that stopped reporting (`runs.expected`) | the next successful run |

Feedhub holds no matching logic of its own: matching advisories to software lives in netbox-patchmap.

## Reading

Every read needs a token with read access to the channel: `Authorization: Bearer <token>`, or `?token=<token>`
for RSS readers and NetBox's RSS widget (which cannot send headers). On an HTML page, `?token=` becomes a cookie.

| URL | |
|---|---|
| `/c/<channel>` | HTML to-do list: open items by priority, then done in the last `retention_days` |
| `/c/<channel>.atom`, `.rss` | the feed: an entry per item, updated when it changes; a closed item reads "Done: …" |
| `/c/<channel>.json`, `/v1/items` | JSON; filters `site=`, `status=open\|done`, `priority=p2` (p2 and more urgent) |
| `/v1/runs` | the last run of every unit |
| `/healthz` | no token; collector state |

Keep it internal: the feeds list what is unpatched in your environment.

## Writing

```
POST /v1/items  {"channel": "patching", "site": "pack00bel", "items": [{"key": "...", "title": "...", ...}]}
POST /v1/sync   {"channel": "patching", "site": "pack00bel", "source": "patch", "items": [...]}
POST /v1/runs   {"unit": "patch-site-pack.service", "site": "pack00bel", "host": "...", "result": "exit-code",
                 "exit_status": 2, "log_tail": "..."}
```

An item: `key` (≤ 200), `title` (≤ 300), `summary`, `priority` `p1`…`p4` (default `p3`), `status` `open|done`,
`host`, `link` (http/https), `action` (what to do, e.g. the command to run).

A `done` for a key that never opened is skipped, and a done item stays as it was closed: a source can send
"done" for everything that is fine on every run without filling the feed.

`feedhub-post` (one stdlib-only file, `feedhub/post.py`) does this from shell, systemd and cron:

```
ExecStopPost=-/usr/local/bin/feedhub-post run --unit %n --user            # systemd (user) service
feedhub-post run --unit zabbix-export -- /usr/local/bin/export.sh          # cron: wraps the command
feedhub-post item --channel patching --key nbx01/reboot --title "Reboot pending" --priority p3
```

It reads `FEEDHUB_URL`, `FEEDHUB_TOKEN` or `FEEDHUB_TOKEN_FILE`, `FEEDHUB_SITE`. A report that cannot be sent is a
warning on stderr, never a failure of the unit it reports on.

## Teams

Per channel, a Teams Workflow webhook ("When a Teams webhook request is received" → post a card), named by an
environment variable: `immediate` priority (one card as soon as items open), `digest` priority (one card a day at
`digest_at`, local time), `resolved` (a card when an announced item closes). Without the variable set, nothing is
sent. A failed post is retried on the next pass.

## Run

```
pip install git+https://github.com/Packetflow-be/feedhub@v0.1.0
feedhub hash-token < token-file        # the sha256 for the config; the token itself never goes in it
feedhub --config /etc/feedhub/config.yml check-config
feedhub --config /etc/feedhub/config.yml serve --host 0.0.0.0 --port 8080 --proxy-headers
feedhub --config /etc/feedhub/config.yml backup /var/backups/feedhub.db
```

See [config.example.yml](config.example.yml) and [contrib/feedhub.service](contrib/feedhub.service). One process,
SQLite (WAL); the collectors and notifications run in the same process every `tick` seconds.

## Development

```
pip install -e '.[test]'
ruff check . && pytest
```

Licence: Apache-2.0.
