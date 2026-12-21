# feedhub design

## Why two lanes

0.1.0 was a to-do list with feeds: it read netbox-patchmap's matches back out of NetBox, kept to-do state and sent
Teams cards. Two things pulled it apart:

1. **Offline NetBox.** OT plants (and careful customers) run NetBox without internet. NetBox's advisory import
   fetched seven kinds of URLs itself (WID, KEV, EPSS, GitHub, Ubuntu, OSV, vendor RSS). Something has to bring
   that data in, and it should be the same thing everywhere.
2. **One screen.** A failed run on nbx01 belongs on nbx01's page in NetBox, next to the advisories that hit it,
   not on a separate to-do site.

So feedhub became the intake and NetBox the brain and the screen:

| | feedhub | NetBox (netbox-patchmap) |
|---|---|---|
| advisory data | fetches, keeps, relays as published | parses, matches against inventory, judges |
| automation reports | receives, keeps (with whole logs), numbers | pulls, turns into to-dos, notifies |
| to-dos | none | one per problem, on the device or VM |

## Rules

- **Relay, don't interpret.** The mirror serves the origin's bytes; an event is the payload as received (plus
  the writer and, for runs, `every` and `log_url`). Parsing and judgement live in one place (NetBox), so a fix
  there fixes every site.
- **NetBox pulls.** feedhub never writes into NetBox and holds no NetBox token. The same code works when NetBox is
  on another network, behind NAT, or on an air-gapped site with its own feedhub; NetBox decides when to load and
  how much (it was OOM-killed by an import before).
- **Two lanes, one-way.** Public data flows down the tiers (internet → HQ → customer → plant). A site's events
  stay at that site's feedhub; they go up only for sites you manage, with a site-scoped token. Never one box that
  serves bundles to customers and holds another customer's events.
- **Public only the mirror.** The events lane says what is broken where. A public instance runs with `events:
  false`.
- **Not an open proxy.** Only allowed hosts; the path is passed as given, the host is not.
- **Old data says it is old.** Every mirror answer carries when the origin was read; NetBox shows "advisory data as
  of" and opens a to-do past `advisory_max_age_days`. An offline site with an old bundle is visible, not silently
  clean.
- **Writers never fail because of feedhub.** `feedhub-post`, the Ansible callback and the patch role warn and go on.

## Tiers

```
internet ──► HQ feedhub (mirror + HQ events) ──► customer feedhub (upstream: HQ; its own events) ──► its NetBox
                    │                                    ▲
                    └── signed bundle (tar) ─────────────┼──► plant feedhub (offline; its own events) ──► its NetBox
                                                         └── customer events go up only when managed by us
```

## Storage

SQLite (WAL) for metadata and events; mirror bodies as gzip files named by the SHA-256 of the body (dedup, cheap
integrity checks, bundles copy files as they are). Events are append-only with AUTOINCREMENT numbers, so a reader's
cursor stays valid across deletions and `gap` can be computed.

## Not done (yet)

- Rate limiting for a public instance (put it in the reverse proxy).
- Pushing to NetBox for sub-minute latency (the to-do job runs every 5 minutes; good enough for to-dos).
- Mirroring package repositories: that is Pulp's job, not feedhub's.
