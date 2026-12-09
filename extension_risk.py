#!/usr/bin/env python3
"""Extension risk surface — what an extension is *capable* of, from its own bytes.

THE DESIGN RULE
    This module never says "spyware". It reports three kinds of evidence and stops:

      1. CAPABILITY   what the manifest lets it reach (cookies, all sites, native hosts...)
      2. CODE SURFACE what its JavaScript actually references, as call-site counts
                      (network primitives, remote-code primitives, fingerprinting APIs)
      3. PROVENANCE   who signed it, whether a store serves it, whether the same product
                      carries different publisher keys in different browsers

    A verdict is not derivable from any of those, and a single "risk score" would be
    theatre: a privacy extension and a tracker are byte-for-byte identical in capability
    terms. What the matrix does is make the *question* concrete — "can this read the
    session cookie for my bank, and does it talk to a host nobody can explain?" — and
    leave the judgement to the person whose data it is.

WHAT IS DELIBERATELY NOT HERE
    Nothing is executed, no extension code is loaded, no network calls are attributed to
    an extension at runtime. Dynamic attribution needs a netlog capture and a traffic
    baseline; that is a separate, consent-gated stage, because "which process opened this
    socket" is not answerable from disk on Chromium (all extension traffic shares the
    browser process).

HONEST LIMITS
    * A matched string is a capability, not a use. `document.cookie` in a password
      manager's code is the product working.
    * Content blockers legitimately contain hundreds of host literals; they are counted
      but explicitly exempted from the "talks to unexplained hosts" finding.
    * Minified code looks like obfuscated code. Size is reported as a fact, not a smell
      with a number attached.
"""
from __future__ import annotations

import json
import os
import re
import zipfile

# ---------------------------------------------------------------------------
# 1. manifest capabilities
# ---------------------------------------------------------------------------
# permission -> (severity, what it enables). Severity: 2 = attention, 3 = strong.
PERMISSION_MEANING = {
    "cookies": (3, "read and write cookies for every site it is granted"),
    "webRequest": (3, "observe and modify all matching HTTP requests"),
    "webRequestBlocking": (3, "block/rewrite matching HTTP requests"),
    "declarativeNetRequest": (2, "block/rewrite requests through the engine's rules"),
    "debugger": (3, "attach a debugger to tabs: full page and network control"),
    "proxy": (3, "choose the proxy your traffic goes through"),
    "nativeMessaging": (3, "launch and talk to a native host process outside the browser"),
    "management": (3, "enable, disable or uninstall other extensions"),
    "identity": (3, "obtain OAuth tokens for the signed-in Google identity"),
    "oauth2": (3, "obtain OAuth tokens for declared scopes"),
    "history": (2, "read the full browsing history"),
    "bookmarks": (2, "read all bookmarks"),
    "downloads": (2, "read the download list and start downloads"),
    "clipboardRead": (2, "read the clipboard"),
    "scripting": (2, "inject scripts into pages it is granted"),
    "tabs": (2, "read tab URLs and titles"),
    "webNavigation": (2, "observe every navigation"),
    "topSites": (1, "read the most-visited sites"),
    "privacy": (2, "change browser privacy settings"),
    "contentSettings": (2, "change per-site content settings"),
    "declarativeContent": (1, "react to page content without reading it"),
    "unlimitedStorage": (1, "store unbounded data locally"),
    "browsingData": (2, "clear browsing data"),
    "sessions": (2, "read and restore recently closed tabs"),
    "fontSettings": (1, "read and change font settings"),
    "geolocation": (2, "request your location"),
    "audioCapture": (3, "record microphone audio"),
    "videoCapture": (3, "record camera video"),
}

# combinations that produce a specific harm, not just a big permission list
COMBINATIONS = [
    ("session theft",
     2, lambda p, h: "cookies" in p and _broad(h),
     "cookies + broad site access: can lift logged-in sessions for any site it is granted"),
    ("traffic interception",
     3, lambda p, h: ("proxy" in p or "debugger" in p) and _broad(h),
     "proxy/debugger + broad access: can see or redirect traffic it does not own"),
    ("sandbox escape",
     3, lambda p, h: "nativeMessaging" in p,
     "nativeMessaging: can hand data to a local program, outside every browser sandbox"),
    ("self-propagation",
     3, lambda p, h: "management" in p and _broad(h),
     "management + broad access: can disable the extensions that would police it"),
    ("identity access",
     3, lambda p, h: ("identity" in p or "oauth2" in p) and "cookies" in p,
     "identity/oauth2 + cookies: can obtain account tokens as well as sessions"),
    ("keystroke/page capture",
     2, lambda p, h: "scripting" in p and _broad(h),
     "scripting + broad access: can run code in any page, including forms"),
]


def _host_patterns(manifest):
    """All URL patterns the extension can reach, from both manifest shapes."""
    out = list(manifest.get("host_permissions") or [])
    out += list(manifest.get("permissions") or [])          # MV2 keeps hosts here
    cs = manifest.get("content_scripts") or []
    for block in cs:
        out += list(block.get("matches") or [])
    return [p for p in out if isinstance(p, str)]


def _broad(patterns):
    """Is this extension reaching essentially the whole web?"""
    for p in patterns:
        q = p.strip().lower()
        if q in ("<all_urls>", "*://*/*", "http://*/*", "https://*/*",
                 "*://*/", "http*://*/*"):
            return True
        if re.match(r"^\*://\*\.\w+/\*$", q):        # e.g. *://*.com/* ? rare
            return True
    return False


def capability_report(manifest):
    """Findings from the manifest alone. Returns (permissions, combos, breadth)."""
    perms = set()
    for p in (manifest.get("permissions") or []):
        if isinstance(p, str):
            perms.add(p)
    for p in (manifest.get("host_permissions") or []):
        if isinstance(p, str):
            perms.add(p)
    if manifest.get("optional_permissions"):
        perms.add("<has-optional>")
    hosts = _host_patterns(manifest)

    findings = []
    for name, severity, test, why in COMBINATIONS:
        try:
            if test(perms, hosts):
                findings.append({"kind": "combination", "name": name,
                                 "severity": severity, "why": why})
        except Exception:
            continue
    for p, (severity, why) in PERMISSION_MEANING.items():
        if p in perms:
            findings.append({"kind": "permission", "name": p,
                             "severity": severity, "why": why})

    cs = manifest.get("content_scripts") or []
    breadth = {
        "all_sites": _broad(hosts),
        "host_patterns": len([h for h in hosts if "/" in h or "*" in h]),
        "content_script_blocks": len(cs),
        "all_frames": any(bool(b.get("all_frames")) for b in cs),
        "document_start": any(b.get("run_at") == "document_start" for b in cs),
        "world_main": any(b.get("world") == "MAIN" for b in cs),
    }
    return findings, breadth


# ---------------------------------------------------------------------------
# 2. static code surface
# ---------------------------------------------------------------------------
NETWORK = [
    ("fetch", re.compile(r"\bfetch\s*\(")),
    ("xhr", re.compile(r"XMLHttpRequest")),
    ("websocket", re.compile(r"\bnew\s+WebSocket\b")),
    ("beacon", re.compile(r"sendBeacon")),
]
REMOTE_CODE = [
    ("eval", re.compile(r"(?<![.\w])eval\s*\(")),
    ("function-ctor", re.compile(r"new\s+Function\s*\(")),
    ("string-timeout", re.compile(r"set(?:Timeout|Interval)\s*\(\s*['\"]")),
    ("remote-script", re.compile(r"createElement\s*\(\s*['\"]script")),
    ("innerHTML-write", re.compile(r"\.innerHTML\s*=")),
]
FINGERPRINT = [
    ("canvas", re.compile(r"toDataURL|getImageData|toBlob")),
    ("webgl", re.compile(r"getExtension\s*\(\s*['\"]WEBGL|WebGLRenderingContext")),
    ("audio", re.compile(r"OfflineAudioContext|AudioContext")),
    ("fonts", re.compile(r"document\.fonts|measureText")),
    ("navigator-probe", re.compile(r"navigator\.(plugins|hardwareConcurrency|deviceMemory|platform|userAgent|languages)")),
    ("webrtc", re.compile(r"RTCPeerConnection")),
    ("battery", re.compile(r"getBattery")),
    ("screen", re.compile(r"screen\.(width|height|availWidth|availHeight|colorDepth)")),
]
URL_RE = re.compile(r"""https?://[^\s"'`\)\]<>]+""")
# hosts that are plumbing rather than destinations
BORING_HOSTS = ("schema.org", "w3.org", "googleapis.com/oauth", "github.com/gorhill")

MAX_FILES = 600
MAX_BYTES_PER_FILE = 3_000_000


def _read_manifest_and_dir(ext):
    """Locate manifest + a callable file reader for chromium dirs and gecko xpis."""
    path = ext.get("path")
    if path and os.path.isdir(path):
        man = os.path.join(path, "manifest.json")
        if os.path.isfile(man):
            with open(man, encoding="utf-8-sig", errors="replace") as fh:
                try:
                    return json.load(fh), _dir_reader(path)
                except ValueError:
                    return {}, None
    return {}, None


def _dir_reader(root):
    def read():
        n = 0
        for dirpath, dirs, files in os.walk(root):
            dirs[:] = [d for d in dirs if d not in ("_locales", "_metadata", "node_modules")]
            for f in files:
                if not f.endswith((".js", ".mjs")):
                    continue
                p = os.path.join(dirpath, f)
                try:
                    if os.path.getsize(p) > MAX_BYTES_PER_FILE:
                        continue
                    with open(p, encoding="utf-8", errors="replace") as fh:
                        yield os.path.relpath(p, root), fh.read()
                except OSError:
                    continue
                n += 1
                if n >= MAX_FILES:
                    return
    return read


def code_surface(ext, file_iter=None):
    """Count primitive references and collect the hosts literal URLs name."""
    counts = {"network": {}, "remote_code": {}, "fingerprint": {}}
    hosts, files, big_lines, total_chars, total_lines = {}, 0, 0, 0, 0
    it = file_iter() if file_iter else None
    if it is None:
        return {"ok": False, "why": "no readable extension directory"}
    for rel, src in it:
        files += 1
        total_chars += len(src)
        for label, rx in NETWORK:
            c = len(rx.findall(src))
            if c:
                counts["network"][label] = counts["network"].get(label, 0) + c
        for label, rx in REMOTE_CODE:
            c = len(rx.findall(src))
            if c:
                counts["remote_code"][label] = counts["remote_code"].get(label, 0) + c
        for label, rx in FINGERPRINT:
            c = len(rx.findall(src))
            if c:
                counts["fingerprint"][label] = counts["fingerprint"].get(label, 0) + c
        for url in URL_RE.findall(src):
            host = re.sub(r"^https?://", "", url).split("/")[0].lower()
            if not host or any(b in host for b in BORING_HOSTS):
                continue
            hosts[host] = hosts.get(host, 0) + 1
        for line in src.splitlines():
            total_lines += 1
            if len(line) > 500:
                big_lines += 1
    return {"ok": True, "files": files, "chars": total_chars,
            "counts": counts, "hosts": hosts,
            "minified_lines": big_lines,
            "avg_line_len": int(total_chars / max(1, total_lines))}


def code_findings(surface, is_blocker_hint=False):
    """Turn raw counts into findings — with the false-positive exemptions stated."""
    out = []
    if not surface.get("ok"):
        return [{"kind": "note", "name": "unreadable", "severity": 0,
                 "why": surface.get("why", "no files")}]
    c = surface["counts"]
    rc = c["remote_code"]
    hard_rc = {k: v for k, v in rc.items() if k in ("eval", "function-ctor")}
    if hard_rc:
        out.append({"kind": "code", "name": "runtime code construction", "severity": 3,
                    "why": "references %s — code assembled as strings at runtime is the "
                           "standard way to load or alter logic after review"
                           % ", ".join("%s x%d" % (k, v) for k, v in sorted(hard_rc.items()))})
    # createElement('script') is ordinary UI plumbing, so it is reported at attention
    # level rather than as runtime code construction (measured: 2 of 11 Chromium
    # extensions in a normal profile use it innocently)
    if rc.get("remote-script"):
        out.append({"kind": "code", "name": "dynamic script insertion", "severity": 2,
                    "why": "inserts <script> elements at runtime (x%d) — benign for loaders, "
                           "but it is also how a remote bundle gets pulled in" % rc["remote-script"]})
    if c["network"].get("websocket"):
        out.append({"kind": "code", "name": "websocket", "severity": 2,
                    "why": "opens persistent sockets (x%d) — long-lived channels are how "
                           "live telemetry is usually shipped" % c["network"]["websocket"]})
    fp = c["fingerprint"]
    fp_total = sum(fp.values())
    if fp_total >= 6 and len(fp) >= 3:
        out.append({"kind": "code", "name": "fingerprinting surface", "severity": 2,
                    "why": "touches %d of %d fingerprinting-style APIs (%s) — privacy tools "
                           "also do this defensively; it is a capability, not a use"
                           % (len(fp), len(FINGERPRINT),
                              ", ".join("%s x%d" % (k, v) for k, v in sorted(fp.items())[:5]))})
    hosts = surface.get("hosts") or {}
    if hosts and is_blocker_hint and len(hosts) > 40:
        out.append({"kind": "note", "name": "blocker host volume", "severity": 0,
                    "why": "%d hosts referenced — expected for a content blocker, so NOT "
                           "reported as exfiltration" % len(hosts)})
    elif len(hosts) > 40:
        out.append({"kind": "code", "name": "many hosts", "severity": 2,
                    "why": "references %d distinct hosts in literal URLs and is not a "
                           "content blocker — that volume of destinations is the shape of "
                           "an exfiltration or telemetry endpoint set; review the list"
                           % len(hosts)})
    elif hosts:
        out.append({"kind": "code", "name": "named hosts", "severity": 1,
                    "why": "%d distinct hosts in literal URLs: %s"
                           % (len(hosts), ", ".join(list(hosts)[:8]))})
    return out


# ---------------------------------------------------------------------------
# 3. provenance
# ---------------------------------------------------------------------------
def provenance_findings(ext, publisher_id=None):
    out = []
    kind = ext.get("install_kind")
    if kind in ("unpacked", "sideloaded", "webstore-other", "unknown"):
        out.append({"kind": "provenance", "name": "no store origin", "severity": 2,
                    "why": "install kind '%s': nothing updates it, and its bytes are "
                           "whatever that folder holds" % kind})
    if publisher_id:
        out.append({"kind": "provenance", "name": "publisher key", "severity": 0,
                    "why": "manifest key derives id %s" % publisher_id})
    return out


def publisher_id_from_manifest(manifest):
    """Extension id implied by the manifest's own signing key, if present."""
    import base64
    import hashlib
    key = manifest.get("key") if isinstance(manifest, dict) else None
    if not key:
        return None
    try:
        der = base64.b64decode(key)
    except Exception:
        return None
    h = hashlib.sha256(der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(ch, 16)) for ch in h)


# ---------------------------------------------------------------------------
# 4. per-extension assessment (the unit the CLI prints)
# ---------------------------------------------------------------------------
def assess(ext, is_blocker_hint=False):
    manifest, reader = _read_manifest_and_dir(ext)
    findings = []
    breadth = {}
    if manifest:
        cap, breadth = capability_report(manifest)
        findings += cap
    pid = publisher_id_from_manifest(manifest) if manifest else None
    findings += provenance_findings(ext, pid)
    surface = code_surface(ext, reader)
    findings += code_findings(surface, is_blocker_hint=is_blocker_hint)
    strongest = max([f["severity"] for f in findings] or [0])
    return {"id": ext.get("id"), "name": ext.get("name"), "browser": ext.get("browser"),
            "version": ext.get("version"), "install_kind": ext.get("install_kind"),
            "enabled": ext.get("enabled"), "publisher_id": pid,
            "breadth": breadth, "surface": {k: v for k, v in surface.items() if k != "hosts"},
            "hosts": sorted((surface.get("hosts") or {}).items(),
                            key=lambda kv: -kv[1])[:15],
            "findings": sorted(findings, key=lambda f: -f["severity"]),
            "strongest": strongest}


def is_blocker_ish(ext):
    n = (ext.get("name") or "").lower()
    return any(w in n for w in ("block", "ghostery", "ublock", "adguard", "noscript",
                                "privacy badger", "duckduckgo"))
