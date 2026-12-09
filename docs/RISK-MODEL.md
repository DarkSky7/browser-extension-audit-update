# Risk model — what "suspicious" can honestly mean on disk

`bea risk` reports three kinds of **evidence** about an installed extension and stops
there. It never outputs a score, a rank or the word "spyware", because none of those are
derivable from static evidence — and a tool that pretends otherwise trains people to
trust it past the point where it is right.

## The three evidence kinds

**1. Capability** — from the manifest, what the extension is *allowed* to reach.

| signal | severity | why it matters |
|---|---|---|
| `cookies` **and** broad site access | 2 | can lift logged-in sessions for any granted site ("session theft") |
| `proxy`/`debugger` **and** broad access | 3 | can see or redirect traffic it does not own |
| `nativeMessaging` | 3 | can hand data to a local program, outside every browser sandbox |
| `management` **and** broad access | 3 | can disable the extensions that would police it |
| `identity`/`oauth2` **and** `cookies` | 3 | account tokens as well as sessions |
| `scripting` **and** broad access | 2 | can run code in any page, including forms |
| single grants (`history`, `downloads`, `clipboardRead`, ...) | 1–3 | reported once each, never aggregated into a score |

The combinations are the point: `cookies` alone is what a password manager needs;
`cookies` + `<all_urls>` is what a session stealer needs.

**2. Code surface** — call-site counts in the extension's own JavaScript.

| signal | severity | caveat stated in the output |
|---|---|---|
| `eval` / `new Function` | 3 | runtime-constructed code is how logic changes after review |
| `createElement('script')` | 2 | ordinary for loaders; also how a remote bundle is pulled in |
| `new WebSocket` | 2 | long-lived channels are how live telemetry ships |
| ≥3 of 8 fingerprinting-style APIs, ≥6 references | 2 | privacy tools do this defensively — capability, not use |
| >40 literal URL hosts, **not** a content blocker | 2 | the shape of an exfiltration/telemetry endpoint set |
| >40 hosts, content blocker | 0 (note) | exempt: a blocker's job is to name thousands of hosts |

**3. Provenance** — who signed it and whether anything can update it.

- install kind `unpacked`/`sideloaded`/`webstore-other` → no update channel exists; the
  bytes are whatever that folder holds (severity 2);
- the publisher key's derived id is printed when the manifest carries `key`, so the same
  product signed by two different keys in two browsers is visible (this is how the
  repackaged uBlock Origin was found);
- combined with `outdated`, a store the id is unknown to means no future updates at all.

## What this deliberately does not do

- **No execution.** No extension code is loaded or run. No page is visited.
- **No runtime attribution.** "Which extension opened this socket" is not answerable from
  disk on Chromium — all extension traffic shares the browser process. Dynamic detection
  needs a netlog capture plus a traffic baseline, and that is a separate consent-gated
  feature (`bea watch`), not a silent default.
- **No denylist of "bad" ids.** A hardcoded list is unmaintainable, unauditable, and
  invites the user to treat "not listed" as "safe".
- **No verdict.** Indistinguishable ≠ safe; capable ≠ malicious.

## Reading the output responsibly

1. Start with **provenance**: is this thing even updatable, and did the same product get
   signed by a different key in another browser?
2. Then **capability**: does it hold a permission that makes the harm you care about
   possible, at the reach it holds it?
3. Then **code surface**: are there destinations you cannot explain? Compare a host list
   against the same product's upstream source — a blocker's host list should be filter
   lists, not analytics.
4. Only then decide. Nothing in steps 1–3 justifies deleting an extension by itself; the
   justified action is a *question* addressed to the code (see
   `scripts/compare-extension-to-upstream.py`).

## Known false positives, stated up front

- Privacy/anti-fingerprinting extensions score high on fingerprinting APIs by design.
- Content blockers reference hundreds of hosts by design (exempted).
- Password managers hold `cookies` + broad access legitimately.
- Minified bundles have thousands of long lines; minification is not obfuscation, and the
  tool reports line statistics as a fact rather than as a smell.
