# browser-extension-audit-update

[![tests](https://github.com/DarkSky7/browser-extension-audit-update/actions/workflows/tests.yml/badge.svg)](https://github.com/DarkSky7/browser-extension-audit-update/actions/workflows/tests.yml)

Inventory, reconcile and update browser extensions across **every** browser on a
machine, on Windows, Linux and macOS — read-only by default.

Every browser keeps its own extension set, in its own format, with its own notion of
"installed", "enabled", "signed" and "updatable". The result is drift: the extension
you rely on is in three of your five browsers, disabled in one, unpacked in another
(so it never updates), and a stale copy sits in a fourth. Nothing on either platform
reports that. This does.

```
$ python browser_extension_audit.py reconcile
Extension suite reconciliation
7 browser product(s), 10 profile(s) surveyed; 4 curated cross-store link(s)

extension                            Brave    Chrome   Chromium Edge     Firefox  Zen      LibreWolf
----------------------------------------------------------------------------------------------------
uBlock Origin                        MISS     MISS     on       MISS     on       on       on      <- missing 3
SponsorBlock for YouTube             on       MISS     on       MISS     on       on       on      <- missing 2
Enhancer for YouTube™                on       off      on       MISS     .        .        .
```

## What it answers, per browser profile

- what is installed (name, id, version)
- **where it came from** — web store / Edge Add-ons / sideloaded file / unpacked source / policy / builtin
- whether it is signed, and whether it *can* update at all
- whether it is enabled, and why not when it is disabled
- when the browser was last actually used

and across browsers: the union of the suite, which members are missing or disabled in
each browser, which of those are even *available* for that browser, and which
extensions claim a store origin that the store has never heard of.

## Install

No third-party dependencies — Python 3.9+ and the standard library only.

```bash
git clone https://github.com/DarkSky7/browser-extension-audit-update
cd browser-extension-audit-update
python browser_extension_audit.py survey          # inventory
```

## Commands

| command | what it does | exit codes |
|---|---|---|
| `survey [--json PATH] [-v]` | full inventory, human or machine-readable | 0 |
| `reconcile [--quiet]` | cross-browser suite matrix + drift | 0 clean, 2 drift |
| `outdated [--all] [--json PATH]` | per-extension store version check | 0 ok, 2 anything that needs attention |
| `update --dry-run` / `update --yes` | run the vendors' own updaters (hidden console) | 0 |
| `verify-pairs [--write]` | prove cross-store identity pairs from published homepages | 0 |
| `risk [--json PATH] [--browser X] [--only STR] [--explain STR]` | capability + code surface + provenance per extension | 0 |

`outdated` exit 2 covers `OUTDATED`, `DELISTED`, `NOT IN STORE`, `WRONG STORE` and
`AHEAD of store` — the last three mean the bytes on disk did not come from where the
metadata claims, which is a louder signal than being behind.

## Suspicious-activity surface (`risk`)

Reports **evidence**, never a verdict: what the manifest lets an extension reach
(`cookies` + broad access, `nativeMessaging`, `proxy`/`debugger`, `management`…), what its
JavaScript actually references (`eval`, `WebSocket`, fingerprinting APIs, literal URL
destinations, at call-site counts), and who signed it / whether anything can update it.
No code is executed and nothing is scored — a privacy extension and a tracker are
identical in capability terms. Full reasoning, including the exemption for content
blockers and the refusal to ship a "bad id" list, is in `docs/RISK-MODEL.md`.

```bash
bea risk --browser Brave --only ublock --explain ublock
```

## How identity works (the part that is easy to get wrong)

A display **name** is a label, never an identity.

- **Within a browser family the store ID is exact.** `chromium` = Chrome, Chromium,
  Brave, Edge, Opera (one shared CWS id space). `gecko` = Firefox, Zen, LibreWolf
  (one shared AMO id space).
- **Across families nothing is merged automatically.** CWS ids and AMO ids are
  different namespaces; linkage comes only from `cross-store-ids.json`, a small
  curated table.
- **Local installs (unpacked/sideloaded) are keyed by name**, because a Chromium id
  for a local build is derived from its path or manifest key and therefore differs in
  every browser.

In the matrix, `.` means "different family, nothing says it belongs here" and is
**not** drift; `MISS` means this browser should have it and does not.

Adding a cross-store pair: one object in `cross-store-ids.json`.

```json
{"product": "Dark Reader",
 "chromium_ids": ["eimadpbcbfnmbkopoojfekhnkhdbieeh"],
 "gecko_ids": ["addon@darkreader.org"],
 "verified": "2026-12-08 vendor site darkreader.org on both listings"}
```

## Proving code integrity, not just channel identity

A store's answer is evidence about a **channel**, not about code. When an extension's
origin is in doubt ("the store never heard of this id"), compare it against the
project's own release artifact:

```bash
python scripts/compare-extension-to-upstream.py \
  --installed "<profile>/Extensions/<id>/<version>_0" \
  --zip /tmp/uBlock0_1.77.4.chromium.zip \
  --crx /tmp/uBlock0_1.77.4.chromium.crx
```

It reports the file-level match percentage and derives the extension id that the
release CRX's publisher key produces — which separates "this id is the project's own
key" from "a third party repackaged it". Documented traps and the CRX3 field layout
are in `docs/IDENTITY-MODEL.md`.

## Scope and honesty

- **Read-only by default.** Nothing is written to a browser profile. Chromium
  MAC-protects `Secure Preferences` and silently reverts hand edits, so enable/disable
  and install actions are *reported*, not performed.
- **It cannot make a delisted extension updatable.** If a store no longer serves an
  id, the honest report is "no update channel exists".
- **It does not audit extension behaviour.** It tells you an extension came from
  nowhere; whether its code is trustworthy needs the upstream comparison above.
- Naming and version quirks are documented in `docs/IDENTITY-MODEL.md`; findings from
  the first real run are in `docs/FINDINGS-2026-12-08.md`.

## Tests

```bash
python tests/test_identity.py              # identity model, offline, no browser needed
python scripts/compare-extension-to-upstream.py --help

python -m compileall -q .                  # what CI runs first
```

Tests are offline and hermetic — they run on CI without a browser installed.

## Platform notes

- **Chromium family**: parses `Secure Preferences` (not `Preferences` — that reads as
  zero entries), `_metadata/verified_contents.json` for the signed flag, and the
  extension's own `manifest.json` for the authoritative name.
- **Gecko**: parses `extensions.json`; builtin/system add-ons are excluded from the
  user's suite (they are not installed by the user and are not "missing" elsewhere).
- Linux paths are supported (`~/.config`, `~/.mozilla`); macOS is untested — reports
  and patches welcome.

## Licence

MIT. See `LICENSE`.
