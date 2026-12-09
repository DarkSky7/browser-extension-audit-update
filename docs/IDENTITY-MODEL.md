# Identity model — how `reconcile` decides two extensions are the same thing

Status: implemented 2026-12-08. Covered by `tests/test_identity.py` (12 tests) and `tests/test_risk.py` (22
tests, including false-positive guards); all passing.

## The rule

| install kind | identity used | why |
|---|---|---|
| `webstore`, `edge-addons`, `amo` | the store ID | within a family the ID is exact and authoritative |
| `unpacked`, `sideloaded`, `unknown`, `webstore-other` | normalised NAME | a Chromium id for a local install is derived from its path/manifest key, so the same extension has a different id in every browser |
| any row present in both families | ID pair from `cross-store-ids.json` | CWS ids and AMO ids are different namespaces; nothing links them deterministically |

**Families.** `chromium` = Chrome, Chromium, Brave, Edge (one shared CWS id space).
`gecko` = Firefox, Zen, LibreWolf (one shared AMO id space).

## What the report's cells mean

- `on` — installed and enabled
- `off` — installed and disabled
- `MISS` — this browser *should* have it (same family, or a curated cross-store link) and does not → drift
- `.` — different family and no curated link, so nothing says it belongs here → **not** drift

That last cell is the important one: a Firefox-only add-on must not be reported as
"missing from Brave", and a Chromium-only extension must not be reported as missing
from Zen.

## Adding a cross-store pair

One JSON object in `cross-store-ids.json`:

```json
{"product": "Dark Reader",
 "chromium_ids": ["eimadpbcbfnmbkopoojfekhnkhdbieeh"],
 "gecko_ids": ["addon@darkreader.org"],
 "verified": "2026-12-08 vendor site darkreader.org on both listings"}
```

`chromium_ids` accepts several ids because one product can have a store build, an
Edge build, and per-browser path-derived ids for a local build.

## Why not infer pairs automatically

`verify-pairs` compares published homepages (`manifest.homepage_url` vs AMO
`homepage`). Measured on this machine: only **9 of 99** Chromium extension records
publish a `homepage_url`, so that evidence is usually absent on the Chromium side
and a name-similarity fallback is exactly the heuristic that once merged ten
unrelated blockers into one row. So: candidates are listed, links are curated.

## Upstream bugs this replaced (2026-12-08)

1. Union keyed on the display name → unrelated same-named products merged.
2. Cross-family merges by token similarity → ten different blockers became one.
3. `path` in Secure Preferences is relative to `<profile>/Extensions`, not the
   profile root. Joining the root returned `{}` for every store extension, so
   `signed` was always false and `homepage_url` always absent.
4. Extension names came from the raw manifest (`__MSG_appName__`) → 20+ rows
   labelled literally `appName`, `extName`, `name`.
5. `vtuple("1.2.4.0") > vtuple("1.2.4")` → six Edge extensions reported OUTDATED
   while identical.
6. `NOT IN STORE` and `AHEAD of store` did not set the alert exit code, so a cloned
   extension exited 0.
