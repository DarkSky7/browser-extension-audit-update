#!/usr/bin/env python3
"""browser_extension_audit -- inventory, reconcile and update browser extensions across
every browser on a machine, on Windows and Linux.

WHY
    Every browser keeps its own extension set, in its own format, with its own
    notion of "installed", "enabled", "signed" and "updatable". The result is drift:
    the extension you rely on is in three of your five browsers, disabled in one of
    them, unpacked in another (so it never updates), and a stale copy sits in a
    fourth. Nothing on either platform reports that. This does.

WHAT IT ANSWERS, per browser profile
    * what is installed  (name, id, version)
    * WHERE it came from (web store / sideloaded file / unpacked source dir / policy)
    * whether it is signed and whether it can update at all
    * whether it is enabled
    * when the browser was last actually used

    and across browsers: the union of the suite, which members are missing or
    disabled in each browser, and which of those are even available for that browser.

DESIGN
    Read-only by default. Nothing is written to a browser profile -- ever. Chromium
    MAC-protects `Secure Preferences` and silently reverts hand edits, so enable /
    disable is *reported with the exact user action*, not performed. The only
    writes this tool can make are to browsers' own updaters (`update` command) and
    to its own cache/state file.

USAGE
    browser_extension_audit.py survey                 # everything, human readable
    browser_extension_audit.py survey --json out.json # machine readable
    browser_extension_audit.py reconcile              # cross-browser suite matrix
    browser_extension_audit.py outdated               # extensions behind their store
    browser_extension_audit.py update --dry-run       # what would be updated
    browser_extension_audit.py update                 # run the browsers' own updaters

EXIT CODES
    0 ok        1 usage/parse error        2 something needs attention (drift found)
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import re
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timezone

IS_WIN = sys.platform.startswith("win")
IS_MAC = sys.platform == "darwin"
HOME = os.path.expanduser("~")

# Keep in step with pyproject.toml. `--version` reads this, so an installed console
# script and a source checkout never disagree about what they are.
VERSION = "0.10.0"

# ---------------------------------------------------------------------------
# identity
# ---------------------------------------------------------------------------

# Chromium Extension::Location -> human meaning. These decide "will it ever update".
CHROMIUM_LOCATIONS = {
    1: "internal (bundled with the browser)",
    2: "external (installed by a preferences file)",
    3: "external (installed by the OS registry)",
    4: "unpacked (loaded from a source directory -- NEVER updates)",
    5: "component (shipped by the browser)",
    6: "external (dropped-in .crx download -- NEVER auto-updates)",
    7: "external (policy download)",
    8: "command line (--load-extension -- NEVER updates)",
    9: "external (policy)",
    10: "external component",
}

# Mozilla AddonManager.SIGNEDSTATE_*
GECKO_SIGNED = {
    -1: "unknown",
    0: "missing (unsigned)",
    1: "broken",
    2: "signed (AMO verified)",
    3: "system",
    4: "privileged",
}

# Extensions a browser will never auto-update, given where they came from.
NO_UPDATE_LOCATIONS = {4, 6, 8}


def now_iso():
    return datetime.now().astimezone().isoformat(timespec="seconds")


def norm_name(name: str) -> str:
    """Collapse an extension name to a comparison key.

    Names differ across stores in case, spacing and vendor suffix, e.g.
    'uBlock Origin' vs 'uBlock Origin Lite', 'Enhancer for YouTube™'.
    """
    n = (name or "").lower()
    n = n.replace("\u2122", "").replace("\u00ae", "").replace("\u00a9", "")
    n = re.sub(r"\[[^\]]*\]|\([^)]*\)", " ", n)          # drop [brackets] and (parens)
    n = re.sub(r"[^a-z0-9]+", " ", n)
    return " ".join(n.split())


# ---------------------------------------------------------------------------
# small utilities
# ---------------------------------------------------------------------------

def read_json(path):
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            return json.loads(fh.read(), strict=False)
    except Exception:
        return None


def file_mtime(path):
    try:
        return datetime.fromtimestamp(os.path.getmtime(path)).astimezone()
    except OSError:
        return None


def copy_locked_db(path):
    """Copy a sqlite file that a running browser holds open.

    Chromium and Firefox keep History/places.sqlite open for the life of the
    process. A plain open() for read usually still works on Windows (the browser
    grants read sharing), but an exclusive lock or a WAL writer can fail it, so
    fall back to a byte copy and always query a private copy -- never the live file.
    """
    if not os.path.exists(path):
        return None
    tmp = os.path.join(tempfile.mkdtemp(prefix="bsa-"), os.path.basename(path))
    try:
        with open(path, "rb") as src, open(tmp, "wb") as dst:
            while True:
                chunk = src.read(1 << 20)
                if not chunk:
                    break
                dst.write(chunk)
        return tmp
    except Exception:
        return None


def sql_max(db_path, sql, epoch_unix=False):
    """Run one aggregate query against a COPY of a browser database."""
    copy = copy_locked_db(db_path)
    if not copy:
        return None
    try:
        con = sqlite3.connect("file:%s?mode=ro" % copy.replace("\\", "/"), uri=True)
        try:
            row = con.execute(sql).fetchone()
        finally:
            con.close()
        if not row or row[0] is None:
            return None
        v = int(row[0])
        if v <= 0:
            return None
        # Chromium timestamps are microseconds since 1601-01-01 UTC;
        # Gecko's are microseconds since the unix epoch.
        if epoch_unix:
            ts = v / 1_000_000
        else:
            ts = v / 1_000_000 - 11644473600
        if ts < 946684800:  # before 2000 -> garbage
            return None
        return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone()
    except Exception:
        return None
    finally:
        shutil.rmtree(os.path.dirname(copy), ignore_errors=True)


def win_file_version(path):
    """Product/File version straight out of the PE resource, no deps."""
    if not IS_WIN or not os.path.exists(path):
        return None
    try:
        import ctypes
        from ctypes import wintypes
        ver = ctypes.WinDLL("version")
        size = ver.GetFileVersionInfoSizeW(path, None)
        if not size:
            return None
        buf = ctypes.create_string_buffer(size)
        if not ver.GetFileVersionInfoW(path, 0, size, buf):
            return None
        r = ctypes.c_void_p()
        ln = wintypes.UINT()
        if not ver.VerQueryValueW(buf, "\\", ctypes.byref(r), ctypes.byref(ln)):
            return None

        class FixedFileInfo(ctypes.Structure):
            _fields_ = [("dwSignature", wintypes.DWORD), ("dwStrucVersion", wintypes.DWORD),
                        ("dwFileVersionMS", wintypes.DWORD), ("dwFileVersionLS", wintypes.DWORD),
                        ("dwProductVersionMS", wintypes.DWORD), ("dwProductVersionLS", wintypes.DWORD),
                        ("dwFileFlagsMask", wintypes.DWORD), ("dwFileFlags", wintypes.DWORD),
                        ("dwFileOS", wintypes.DWORD), ("dwFileType", wintypes.DWORD),
                        ("dwFileSubtype", wintypes.DWORD), ("dwFileDateMS", wintypes.DWORD),
                        ("dwFileDateLS", wintypes.DWORD)]

        ffi = ctypes.cast(r, ctypes.POINTER(FixedFileInfo)).contents
        ms, ls = ffi.dwProductVersionMS, ffi.dwProductVersionLS
        if ms == 0 and ls == 0:
            ms, ls = ffi.dwFileVersionMS, ffi.dwFileVersionLS
        return "%d.%d.%d.%d" % (ms >> 16, ms & 0xFFFF, ls >> 16, ls & 0xFFFF)
    except Exception:
        return None


def exe_version_output(exe):
    """Ask the binary itself (Linux, and fallback everywhere)."""
    for args in ([exe, "--version"], [exe, "-version"], [exe, "--product-version"]):
        try:
            r = subprocess.run(args, capture_output=True, text=True, timeout=25)
            out = (r.stdout or "") + (r.stderr or "")
            m = re.search(r"(\d+\.\d+(?:\.\d+){0,2})", out)
            if r.returncode == 0 and m and m.group(1) != "1.0":
                return m.group(1)
        except Exception:
            continue
    return None


# ---------------------------------------------------------------------------
# browser discovery
# ---------------------------------------------------------------------------

class Browser:
    """One installed browser product, wherever it lives."""

    def __init__(self, family, product, exe=None, root=None):
        self.family = family          # "chromium" | "gecko"
        self.product = product        # display name, e.g. "Brave"
        self.exe = exe
        self.root = root              # install root
        self.profiles = []
        self.version = None
        self.last_used = None
        self.notes = []

    def key(self):
        return self.product.lower().replace(" ", "-")

    def to_dict(self):
        return {
            "product": self.product,
            "family": self.family,
            "version": self.version,
            "exe": self.exe,
            "install_root": self.root,
            "last_used": self.last_used.isoformat() if self.last_used else None,
            "notes": self.notes,
            "profiles": [p.to_dict() for p in self.profiles],
        }


class Profile:
    def __init__(self, browser, name, path, kind):
        self.browser = browser
        self.name = name
        self.path = path
        self.kind = kind              # "chromium" | "gecko"
        self.extensions = []
        self.last_used = None

    def to_dict(self):
        return {
            "name": self.name,
            "path": self.path,
            "last_used": self.last_used.isoformat() if self.last_used else None,
            "extensions": self.extensions,
        }


def _first_existing(paths):
    for p in paths:
        if p and os.path.exists(p):
            return p
    return None


def chromium_products():
    """(product, [candidate exe paths], [candidate user-data dirs]) for this host."""
    la = os.environ.get("LOCALAPPDATA", "")
    prog = os.environ.get("PROGRAMFILES", r"C:\Program Files")
    prog86 = os.environ.get("PROGRAMFILES(X86)", r"C:\Program Files (x86)")
    if IS_WIN:
        return [
            ("Brave", ["%s\\BraveSoftware\\Brave-Browser\\Application\\brave.exe" % prog,
                       "%s\\Brave\\Application\\brave.exe" % prog86,
                       r"D:\Programs\Brave\Application\brave.exe", r"D:\Programs\Brave\brave.exe"],
             ["%s\\BraveSoftware\\Brave-Browser\\User Data" % la,
              "%s\\BraveSoftware\\Brave-Browser" % la, r"D:\Programs\Brave\User Data"]),
            ("Chrome", ["%s\\Google\\Chrome\\Application\\chrome.exe" % prog,
                        "%s\\Google\\Chrome\\Application\\chrome.exe" % prog86],
             ["%s\\Google\\Chrome\\User Data" % la, "%s\\Google\\Chrome" % la]),
            ("Chromium", ["%s\\Chromium\\Application\\chrome.exe" % prog,
                          r"D:\Programs\Chromium\Application\chrome.exe",
                          r"D:\Programs\Chromium\chrome.exe"],
             ["%s\\Chromium\\User Data" % la, "%s\\Chromium" % la,
              r"D:\Programs\Chromium\User Data"]),
            ("Edge", ["%s\\Microsoft\\Edge\\Application\\msedge.exe" % prog86,
                      "%s\\Microsoft\\Edge\\Application\\msedge.exe" % prog],
             ["%s\\Microsoft\\Edge\\User Data" % la, "%s\\Microsoft\\Edge" % la]),
            ("Opera", ["%s\\Opera\\opera.exe" % la, r"D:\Programs\Opera\opera.exe",
                       "%s\\Programs\\Opera\\opera.exe" % la],
             ["%s\\Opera Software\\Opera Stable" % (os.environ.get("APPDATA", "")),
              "%s\\Opera Software\\Opera Stable" % la]),
            ("Vivaldi", ["%s\\Vivaldi\\Application\\vivaldi.exe" % la],
             ["%s\\Vivaldi\\User Data" % la, "%s\\Vivaldi" % la]),
        ]
    # Linux (Fedora/RHEL and Debian): binaries + the per-user profile roots.
    cfg = os.environ.get("XDG_CONFIG_HOME", os.path.join(HOME, ".config"))
    return [
        ("Brave", ["brave-browser", "brave-browser-stable", "brave"], [os.path.join(cfg, "BraveSoftware", "Brave-Browser")]),
        ("Chrome", ["google-chrome", "google-chrome-stable"], [os.path.join(cfg, "google-chrome")]),
        ("Chromium", ["chromium", "chromium-browser"], [os.path.join(cfg, "chromium")]),
        ("Edge", ["microsoft-edge", "microsoft-edge-stable"], [os.path.join(cfg, "microsoft-edge")]),
        ("Opera", ["opera"], [os.path.join(cfg, "opera")]),
        ("Vivaldi", ["vivaldi", "vivaldi-stable"], [os.path.join(cfg, "vivaldi")]),
    ]


def gecko_products():
    appdata = os.environ.get("APPDATA", "")
    if IS_WIN:
        return [
            ("Firefox", ["%s\\Mozilla Firefox\\firefox.exe" % os.environ.get("PROGRAMFILES", r"C:\Program Files"),
                         r"D:\Programs\Firefox\Application\firefox.exe",
                         r"D:\Programs\Firefox\firefox.exe"],
             ["%s\\Mozilla\\Firefox" % appdata, r"D:\Programs\Firefox\User Data"]),
            ("Zen", ["%s\\Zen Browser\\zen.exe" % os.environ.get("PROGRAMFILES", r"C:\Program Files"),
                     r"D:\Programs\Zen Browser\zen.exe",
                     r"D:\Programs\Zen Browser\Application\zen.exe"],
             ["%s\\zen" % appdata, r"D:\Programs\Zen Browser\User Data"]),
            ("LibreWolf", [r"D:\Programs\LibreWolf\librewolf.exe"], ["%s\\librewolf" % appdata]),
        ]
    return [
        ("Firefox", ["firefox"], [os.path.join(HOME, ".mozilla", "firefox")]),
        ("Zen", ["zen", "zen-browser"], [os.path.join(HOME, ".zen")]),
        ("LibreWolf", ["librewolf"], [os.path.join(HOME, ".librewolf")]),
    ]


def resolve_exe(cands):
    if IS_WIN:
        return _first_existing([os.path.expandvars(p) for p in cands])
    for c in cands:
        p = shutil.which(c)
        if p:
            return p
    return None


def discover(include_unused=True):
    """Find installed browsers. A product with no exe is reported, not invented."""
    found = []
    for family, table in (("chromium", chromium_products), ("gecko", gecko_products)):
        for product, exes, datadirs in table():
            exe = resolve_exe(exes)
            roots = [os.path.expandvars(d) for d in datadirs]
            roots = [r for r in roots if chromus_data_root_ok(r, family)]
            if not exe and not roots:
                continue
            b = Browser(family, product, exe, roots[0] if roots else None)
            if exe:
                b.version = win_file_version(exe) if IS_WIN else exe_version_output(exe)
                if not b.version:
                    b.version = exe_version_output(exe)
            else:
                b.notes.append("no executable found (profile data only)")
            for r in roots:
                load_profiles(b, r)
            dedupe_profiles(b)
            keep_live_root(b)
            found.append(b)
    for b in found:
        b.last_used = max((p.last_used for p in b.profiles if p.last_used), default=None)
    return found


def chromus_data_root_ok(root, family):
    """A candidate profile root must actually hold profile data.

    Chromium: `Local State` is the marker -- a bare `Brave-Browser` wrapper dir has
    none, and scanning every child for `Preferences` instead invents profiles.
    Gecko: `profiles.ini` (the vendor root) or `installs.ini` (an install root).
    """
    if not os.path.isdir(root):
        return False
    if family == "chromium":
        return os.path.exists(os.path.join(root, "Local State"))
    return any(os.path.exists(os.path.join(root, f)) for f in ("profiles.ini", "installs.ini"))


def dedupe_profiles(browser):
    """Two profile roots on one host often resolve to the SAME profile directory
    (a vendor root plus an install-root `User Data` copy). Keep one."""
    seen = {}
    kept = []
    for p in browser.profiles:
        try:
            real = os.path.realpath(p.path).lower()
        except OSError:
            real = p.path.lower()
        if real in seen:
            continue
        seen[real] = True
        kept.append(p)
    browser.profiles = kept


def profile_freshness(profile):
    """Newest write to the profile's history DB -- the cheapest honest liveness signal."""
    for name in ("History", "places.sqlite", "Preferences", "prefs.js"):
        f = os.path.join(profile.path, name)
        try:
            return os.path.getmtime(f)
        except OSError:
            continue
    return 0.0


def keep_live_root(browser):
    """A product can expose SEVERAL plausible profile roots: a vendor root, an
    install-root `User Data`, and the leftovers of a home-directory migration.
    Only one is live, and merging them invents a second browser.

    Measured on this host: Brave had two roots. The stale one (`D:\\Programs\\Brave\\
    User Data`) held a 56 MB History last written 2026-10-17; the live root's profile
    was written today. Keep the freshest root and say what was dropped.
    """
    if len(browser.profiles) < 2:
        return
    groups = {}
    for p in browser.profiles:
        parent = os.path.dirname(p.path)
        # Gecko profiles sit one level down inside a `Profiles/` dir.
        if os.path.basename(parent).lower() == "profiles":
            parent = os.path.dirname(parent)
        groups.setdefault(parent.lower(), (parent, []))[1].append(p)
    if len(groups) < 2:
        return
    ranked = sorted(groups.values(),
                    key=lambda g: max(profile_freshness(p) for p in g[1]), reverse=True)
    live_root, live = ranked[0]
    browser.profiles = live
    for root, profs in ranked[1:]:
        stamp = max(profile_freshness(p) for p in profs)
        browser.notes.append(
            "ignored stale profile root %s (last written %s)"
            % (root, datetime.fromtimestamp(stamp).strftime("%Y-%m-%d") if stamp else "unknown"))


# ---------------------------------------------------------------------------
# profile enumeration
# ---------------------------------------------------------------------------

def load_profiles(browser, root):
    if browser.family == "chromium":
        if not os.path.isdir(root):
            return
        state = read_json(os.path.join(root, "Local State")) or {}
        cache = (state.get("profile") or {}).get("info_cache") or {}
        if cache:
            for dirname, info in cache.items():
                p = os.path.join(root, dirname)
                if os.path.isdir(p):
                    browser.profiles.append(Profile(browser, info.get("name") or dirname, p, "chromium"))
        else:
            for dirname in sorted(os.listdir(root)):
                p = os.path.join(root, dirname)
                if os.path.isdir(p) and os.path.exists(os.path.join(p, "Preferences")):
                    browser.profiles.append(Profile(browser, dirname, p, "chromium"))
        for p in browser.profiles:
            # `visits` holds visit_time; `urls` holds last_visit_time. Asking visits for
            # last_visit_time raises "no such column" and silently reports "never used".
            p.last_used = (sql_max(os.path.join(p.path, "History"),
                                   "SELECT MAX(visit_time) FROM visits")
                           or sql_max(os.path.join(p.path, "History"),
                                      "SELECT MAX(last_visit_time) FROM urls"))
    else:
        # Gecko: profiles.ini may live in the vendor root, and a `User Data`
        # install-root copy holds its own profiles (IsRelative=1).
        ini = os.path.join(root, "profiles.ini")
        installs = os.path.join(root, "installs.ini")
        seen = set()
        for cfg in (ini, installs):
            if not os.path.exists(cfg):
                continue
            try:
                with open(cfg, "r", encoding="utf-8", errors="replace") as fh:
                    txt = fh.read()
            except OSError:
                continue
            section = None
            for line in txt.splitlines():
                line = line.strip()
                if line.startswith("["):
                    section = line.strip("[]")
                    continue
                if "=" not in line or section is None:
                    continue
                k, _, v = line.partition("=")
                k, v = k.strip(), v.strip()
                if section.startswith("Profile") and k == "Path":
                    base = root
                    if v.startswith("Profiles/") or v.startswith("Profiles\\"):
                        p = os.path.join(root, *re.split(r"[\\/]", v))
                    else:
                        p = os.path.join(base, v)
                    # A `Profile0 Path=<vendor root>` is legal in a profiles.ini written
                    # by Zen; it names the root, not a profile, and yields 0 extensions.
                    if os.path.realpath(p) == os.path.realpath(root):
                        continue
                    if os.path.isdir(p) and p not in seen:
                        seen.add(p)
                        browser.profiles.append(Profile(browser, os.path.basename(p), p, "gecko"))
                elif section.startswith("Install") and k == "Default":
                    p = os.path.join(root, *re.split(r"[\\/]", v))
                    if os.path.isdir(p) and p not in seen:
                        seen.add(p)
                        browser.profiles.append(Profile(browser, os.path.basename(p), p, "gecko"))
        for p in browser.profiles:
            p.last_used = sql_max(os.path.join(p.path, "places.sqlite"),
                                  "SELECT MAX(visit_date) FROM moz_historyvisits", epoch_unix=True)


# ---------------------------------------------------------------------------
# extension enumeration
# ---------------------------------------------------------------------------

def _ext_dir(profile_path, rel_path):
    """Absolute extension directory. The recorded `path` is relative to the profile's
    Extensions folder, not the profile root -- joining the root silently yields ''
    for every store extension (fixed 2026-12-08)."""
    if not rel_path:
        return ""
    if os.path.isabs(rel_path):
        return os.path.normpath(rel_path)
    for cand in (os.path.join(profile_path, "Extensions", rel_path),
                 os.path.join(profile_path, rel_path)):
        if os.path.exists(cand):
            return os.path.normpath(cand)
    return os.path.normpath(os.path.join(profile_path, "Extensions", rel_path))


def _ext_manifest(profile_path, rel_path):
    """Chromium's Secure Preferences stores only a PARTIAL manifest (often no `name`).
    The authoritative manifest.json sits in the extension directory itself."""
    return read_json(os.path.join(_ext_dir(profile_path, rel_path), "manifest.json")) or {}


def chromium_extensions(profile):
    """Parse Secure Preferences (NOT Preferences -- that reads as zero entries).

    Two traps this encodes:
      * `state` is written ONLY when non-default: absent means ENABLED. Testing
        `state == 1` reports every Chrome/Edge extension as disabled.
      * `disable_reasons` (1 = user action) is the real disable signal.
    """
    settings = {}
    for fname in ("Secure Preferences", "Preferences"):
        d = read_json(os.path.join(profile.path, fname))
        if not d:
            continue
        got = ((d.get("extensions") or {}).get("settings")) or {}
        if got:
            settings = got
            break
    out = []
    for ext_id, meta in sorted(settings.items()):
        if not isinstance(meta, dict):
            continue
        man = meta.get("manifest") or {}
        full = _ext_manifest(profile.path, meta.get("path"))
        if full:
            man = dict(man)
            for k in ("name", "version", "update_url"):
                if full.get(k):
                    man[k] = full[k]
        loc = meta.get("location")
        reasons = meta.get("disable_reasons") or []
        # Name: Secure Preferences usually holds a RESOLVED name; the extension's own
        # manifest frequently holds "__MSG_appName__" instead. Taking the raw manifest
        # name unconditionally regressed 20+ rows to literal "appName"/"extName"
        # (measured 2026-12-08). Prefer a resolved name, and resolve placeholders
        # against the extension's OWN _locales via its absolute directory.
        name = man.get("name") or ""
        if name.startswith("__MSG_"):
            name = _resolve_msg_name(meta, name, profile.path, _ext_dir(profile.path, meta.get("path")))
        if not name or name.startswith("__MSG_"):
            alt = (full or {}).get("name") or ""
            if alt and not alt.startswith("__MSG_"):
                name = alt
        upd = man.get("update_url") or meta.get("update_url") or ""
        path = meta.get("path") or ""
        abspath = _ext_dir(profile.path, path)
        # Phantom records: no manifest, no update URL, no directory on disk. Edge's
        # Secure Preferences carries ~36 of these; listing them as extensions with no
        # name or version is noise, and they can never be actioned.
        if not man and not upd and not (path and os.path.exists(abspath)):
            continue
        verified = bool(path and os.path.exists(os.path.join(abspath, "_metadata", "verified_contents.json")))
        enabled = (meta.get("state") != 0) and not reasons
        if loc in (5, 10) or meta.get("was_installed_by_default"):
            kind = "component"
        elif loc == 4:
            kind = "unpacked"
        elif "edge.microsoft.com" in upd:
            kind = "edge-addons"
        elif "clients2.google.com" in upd or "clients2.google" in upd or meta.get("from_webstore"):
            kind = "webstore"
        elif upd:
            kind = "webstore-other"
        else:
            kind = "sideloaded"
        out.append({
            "id": ext_id,
            "name": name,
            "version": man.get("version"),
            "enabled": enabled,
            "disable_reasons": reasons,
            "location_code": loc,
            "location": CHROMIUM_LOCATIONS.get(loc, "unknown (%r)" % (loc,)),
            "install_kind": kind,
            "from_webstore": bool(meta.get("from_webstore")),
            "update_url": upd,
            "signed": verified,
            "updatable": (kind in ("webstore", "edge-addons")) and loc not in NO_UPDATE_LOCATIONS,
            "path": abspath or None,
            "install_time": _chromium_time(meta.get("install_time")),
            # homepage_url is the ONLY field that can be compared with the AMO
            # listing's homepage to PROVE a cross-store pair is one product.
            # Added 2026-12-08 for `verify-pairs`. It lives in the extension's own
            # manifest.json -- the merge above only copies name/version/update_url,
            # so read it from `full` directly.
            "homepage": full.get("homepage_url") or man.get("homepage_url") or None,
            "browser": profile.browser.product,
            "profile": profile.name,
        })
    return out


def _resolve_msg_name(meta, raw, profile_path=None, ext_dir=None):
    path = ext_dir or meta.get("path")
    if path and not os.path.isabs(path) and profile_path:
        path = os.path.join(profile_path, path)
    key = raw[len("__MSG_"):-2] if raw.endswith("__") else raw[len("__MSG_"):]
    for loc in ("en", "en_US"):
        cand = os.path.join(path or "", "_locales", loc, "messages.json")
        d = read_json(cand)
        if d:
            for k, v in d.items():
                if k.lower() == key.lower():
                    return v.get("message") or key
    return key


def _chromium_time(v):
    try:
        if not v or int(v) <= 0:
            return None
        ts = int(v) / 1_000_000 - 11644473600
        if ts < 946684800:
            return None
        return datetime.fromtimestamp(ts, tz=timezone.utc).astimezone().isoformat(timespec="seconds")
    except Exception:
        return None


def gecko_extensions(profile):
    """extensions.json is the authoritative Gecko inventory (extensions.ini is not)."""
    d = read_json(os.path.join(profile.path, "extensions.json"))
    if not d:
        return []
    out = []
    for a in d.get("addons") or []:
        if a.get("type") != "extension":
            continue
        src = a.get("sourceURI") or ""
        loc = a.get("location") or ""
        signed_state = a.get("signedState")
        user_disabled = bool(a.get("userDisabled"))
        app_disabled = bool(a.get("appDisabled"))
        active = bool(a.get("active"))
        if loc != "app-profile":
            # app-builtin / app-builtin-addons / app-system-share are shipped with the
            # browser. They are not part of the user's suite and must not be reported
            # as "missing from every other browser".
            kind = "builtin"
        elif signed_state == 3 or "archive.mozilla.org" in src:
            # Firefox system add-ons (New Tab, Form Autofill, ...) live in the PROFILE
            # as signedState=3 / archive.mozilla.org XPIs. They are browser components
            # that update themselves, so keep them out of the user's suite too.
            kind = "builtin"
        elif "addons.mozilla.org" in src:
            kind = "amo"
        elif src.startswith("file:") or "file:///" in src:
            kind = "sideloaded"
        elif signed_state == 2:
            # AMO-installed add-ons often carry no sourceURI; a verified AMO signature
            # plus an app-profile location is the honest inference.
            kind = "amo"
        else:
            kind = "unknown"
        out.append({
            "id": a.get("id"),
            "name": a.get("defaultLocale", {}).get("name") or a.get("id"),
            "version": a.get("version"),
            "enabled": active and not user_disabled and not app_disabled,
            "user_disabled": user_disabled,
            "app_disabled": app_disabled,
            "active": active,
            "location": loc,
            "source_uri": src or None,
            "install_kind": kind,
            "signed_state": signed_state,
            "signed": GECKO_SIGNED.get(signed_state if isinstance(signed_state, int) else -1, "unknown"),
            "updatable": kind == "amo" and not app_disabled,
            "install_date": _ms_date(a.get("installDate")),
            "update_date": _ms_date(a.get("updateDate")),
            "browser": profile.browser.product,
            "profile": profile.name,
        })
    return out


def _ms_date(v):
    try:
        if not v:
            return None
        return datetime.fromtimestamp(int(v) / 1000, tz=timezone.utc).astimezone().isoformat(timespec="seconds")
    except Exception:
        return None


def survey():
    browsers = discover()
    ext_count = 0
    for b in browsers:
        for p in b.profiles:
            p.extensions = (chromium_extensions(p) if p.kind == "chromium"
                            else gecko_extensions(p))
            ext_count += len(p.extensions)
    return browsers, ext_count


# ---------------------------------------------------------------------------
# reporting
# ---------------------------------------------------------------------------

def fmt_age(dt):
    if not dt:
        return "never"
    if isinstance(dt, str):
        try:
            dt = datetime.fromisoformat(dt)
        except ValueError:
            return "?"
    delta = datetime.now().astimezone() - dt.astimezone()
    s = delta.total_seconds()
    if s < 3600:
        return "%d min ago" % (s // 60)
    if s < 86400:
        return "%d h ago" % (s // 3600)
    return "%d d ago" % (s // 86400)


def cmd_survey(args):
    browsers, ext_count = survey()
    if args.json:
        payload = {"generated": now_iso(), "tool": "browser-extension-audit-update",
                   "version": VERSION, "schema": 1,
                   "host": platform.node(),
                   "os": platform.platform(), "browsers": [b.to_dict() for b in browsers]}
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump(payload, fh, indent=2)
        print("wrote %s (%d browsers, %d extensions)" % (args.json, len(browsers), ext_count))
    print("host: %s  os: %s" % (platform.node(), platform.platform()))
    print("%d browser product(s), %d extension record(s)\n" % (len(browsers), ext_count))
    ranked = sorted(browsers, key=lambda b: (b.last_used is None,
                                             -(b.last_used.timestamp() if b.last_used else 0)))
    for b in ranked:
        print("=" * 78)
        print("%-10s %-14s used %s" % (b.product, b.version or "(unknown version)", fmt_age(b.last_used)))
        if b.exe:
            print("  exe      %s" % b.exe)
        for n in b.notes:
            print("  note     %s" % n)
        for p in b.profiles:
            print("  profile  %-28s %-2d ext  last used %s"
                  % (p.name, len(p.extensions), fmt_age(p.last_used)))
            if args.verbose:
                for e in sorted(p.extensions, key=lambda x: norm_name(x["name"])):
                    flags = []
                    if not e["enabled"]:
                        flags.append("DISABLED")
                    if not e["signed"] or e["signed"] in ("missing (unsigned)", "unknown"):
                        flags.append("UNSIGNED")
                    if not e["updatable"]:
                        flags.append("NO-UPDATE")
                    print("      %-38s %-12s %-14s %s"
                          % ((e["name"] or e["id"])[:38], e["version"], e["install_kind"],
                             ",".join(flags)))
    return 0


# ---------------------------------------------------------------------------
# IDENTITY (2026-12-08). A display NAME is a label, never an identity.
#
# The first cut keyed the union on norm_name(). It therefore merged unrelated
# products that share a name ("Easy Ad Blocker" absorbed ten different blockers)
# and split one product into two rows when two stores spell it differently.
#
# The rule now:
#   * WITHIN a family the store ID is exact and authoritative.
#       chromium: the 32-char CWS extension id (Chrome/Chromium/Brave/Edge/Opera
#                 all draw from the same id space)
#       gecko:    the AMO addon id (Firefox/Zen/LibreWolf share it)
#   * ACROSS families there is NO deterministic link -- CWS ids and AMO ids are
#     different namespaces. Linkage comes ONLY from the curated table
#     cross-store-ids.json, which a human (or a verified store-metadata check)
#     populates one confirmed pair at a time.
#   * An extension found in only one family is reported as such, not as "missing
#     from the other browsers", because the other family may simply not have it.
# ---------------------------------------------------------------------------
CROSS_STORE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "cross-store-ids.json")

# words that describe a CATEGORY, not a product -- they can never establish identity
GENERIC_WORDS = {
    "ad", "ads", "adblock", "adblocker", "adblocking", "block", "blocker", "blocking",
    "dark", "mode", "theme", "night", "light", "youtube", "chrome", "firefox", "edge",
    "brave", "chromium", "zen", "privacy", "tracker", "trackers", "extension",
    "extensions", "free", "plus", "pro", "web", "page", "browser", "app", "new", "tab",
}


def load_cross_store():
    """Curated chromium<->gecko id pairs. Never inferred at runtime."""
    d = read_json(CROSS_STORE_PATH) or {}
    by_chromium, by_gecko, meta = {}, {}, {}
    for p in d.get("pairs") or []:
        cids = _as_ids(p.get("chromium_ids"), p.get("chromium_id"))
        gids = _as_ids(p.get("gecko_ids"), p.get("gecko_id"))
        if not (cids or gids):
            continue
        name = (p.get("product") or (cids or gids)[0]).strip()
        for cid in cids:
            by_chromium[cid] = name
        for gid in gids:
            by_gecko[gid] = name
        meta[name] = p
    return {"chromium": by_chromium, "gecko": by_gecko, "meta": meta,
            "count": len(meta)}


def _as_ids(many, one):
    out = [str(x).strip() for x in (many or []) if str(x).strip()]
    if one and str(one).strip():
        out.append(str(one).strip())
    return out


def _token_set(name):
    return set(norm_name(name).split()) - {"for", "the", "and", "a", "an", "of", "with", "free"}


def _specific_tokens(name):
    return _token_set(name) - GENERIC_WORDS


def likely_same_product(a, b):
    """A DISCOVERY hint for cross-store candidates -- never a merge decision.

    Requires at least one SPECIFIC (non-category) word in common AND the specific
    sets to be all-but-identical (Jaccard >= 0.5). Category overlap alone is what
    made the first cut equate `Easy Ad Blocker` with ten unrelated blockers, and a
    flat "two words in common" test would still miss genuinely short product names
    (`SponsorBlock` vs `SponsorBlock for YouTube`). Confirmed pairs belong in
    cross-store-ids.json instead.
    """
    sa, sb = _specific_tokens(a), _specific_tokens(b)
    inter = sa & sb
    if not inter or not sa or not sb:
        return False
    return len(inter) / len(sa | sb) >= 0.5


def _identity(ext, family, xs):
    """(union key, canonical label, is_cross_store_linked)."""
    eid = ext.get("id") or ""
    kind = ext.get("install_kind") or ""
    # A store install's id IS its identity. A local install (unpacked / sideloaded)
    # gets a Chromium id DERIVED FROM ITS PATH or manifest key, so the same unpacked
    # extension carries a different id in every browser -- measured 2026-12-08 on
    # DarkMode (two ids across Brave/Chromium/Edge). For those, the name is the only
    # cross-browser identity there is, and saying so beats pretending the ids match.
    if kind in ("unpacked", "sideloaded", "unknown", "webstore-other"):
        return ("local", family, norm_name(ext.get("name")) or eid), \
               (ext.get("name") or eid or "?"), False
    linked = None
    if family == "chromium":
        linked = xs["chromium"].get(eid)
    elif family == "gecko":
        linked = xs["gecko"].get(eid)
    if linked:
        return ("linked", linked), linked, True
    return (family, eid), (ext.get("name") or eid or "?"), False


def cmd_reconcile(args):
    """The point of the tool: which extensions does each browser have, and where do they differ."""
    browsers, _ = survey()
    per_profile = []
    for b in browsers:
        for p in b.profiles:
            if p.extensions:
                per_profile.append((b, p))
    if not per_profile:
        print("no extensions found in any profile")
        return 0

    xs = load_cross_store()
    SKIP = {"component", "builtin"}
    # one column per browser PRODUCT (the primary profile of each), so that a
    # second profile does not masquerade as a second browser
    columns, product_family = {}, {}
    for b, p in per_profile:
        columns.setdefault(b.product, []).append((b, p))
        product_family[b.product] = b.family
    products = list(columns)
    fams_present = set(product_family.values())

    union = {}
    for prod in products:
        for b, p in columns[prod]:
            for e in p.extensions:
                if e.get("install_kind") in SKIP:
                    continue
                key, label, is_linked = _identity(e, b.family, xs)
                slot = union.setdefault(key, {"name": label, "hits": {},
                                              "linked": is_linked, "families": set()})
                slot["families"].add(b.family)
                # keep the first (primary profile) hit per product
                slot["hits"].setdefault(prod, e)

    print("Extension suite reconciliation")
    print("%d browser product(s), %d profile(s) surveyed; %d curated cross-store link(s)\n"
          % (len(products), len(per_profile), xs["count"]))
    width = max(9, min(12, 90 // max(1, len(products))))
    print("%-36s %s" % ("extension", " ".join("%-*s" % (width, p[:width - 1]) for p in products)))
    print("-" * (37 + (width + 1) * len(products)))

    def cell(row_info, prod):
        """on | off | MISS | . (unknown: other family, nothing says it should be here)"""
        e = row_info["hits"].get(prod)
        if e:
            return "on" if e["enabled"] else "off"
        if row_info["linked"] or product_family[prod] in row_info["families"]:
            return "MISS"
        return "."

    def row(name, info):
        return "%-36s %s" % ((name or "?")[:36],
                             " ".join("%-*s" % (width, cell(info, p)) for p in products))

    core, singles = [], []
    for key, info in union.items():
        (core if len(info["hits"]) >= 2 else singles).append((key, info))
    core.sort(key=lambda kv: (-len(kv[1]["hits"]), norm_name(kv[1]["name"])))

    drift = []
    for key, info in core:
        missing = sum(1 for p in products if cell(info, p) == "MISS")
        disabled = sum(1 for p in products if cell(info, p) == "off")
        print(row(info["name"], info) + ("" if not (missing or disabled) else
              "  <- " + ", ".join(filter(None, [("missing %d" % missing) if missing else "",
                                                ("disabled %d" % disabled) if disabled else ""]))))
        if missing or disabled:
            drift.append((key, info, missing, disabled))

    print("\ncore suite: %d extension(s) present in 2+ browsers; %d fully consistent; %d with drift"
          % (len(core), len(core) - len(drift), len(drift)))
    print("%d extension(s) exist in only ONE browser (see `survey -v`)" % len(singles))

    if drift:
        print("\n== drift detail (what to fix, and what it will cost) ==")
        for key, info, missing, disabled in drift:
            print("\n%s%s" % (info["name"] or key,
                              "" if info["linked"] else "   [%s family only]" % "/".join(sorted(info["families"]))))
            for prod in products:
                e = info["hits"].get(prod)
                flag = cell(info, prod)
                if flag == ".":
                    continue
                if not e:
                    print("   %-10s MISSING %s" % (prod, "(add it)" if info["linked"] else "(same family)"))
                else:
                    print("   %-10s %-14s %-24s %s%s"
                          % (prod, e.get("version"), e.get("install_kind"),
                             "disabled" if not e["enabled"] else "enabled",
                             "" if e["updatable"] else "   [cannot auto-update]"))

    # cross-store candidates: a family-scoped row that has a name-similar row in the
    # OTHER family. Reported for confirmation, and the fix is one line of JSON.
    hints = []
    if len(fams_present) > 1:
        for i, (ka, a) in enumerate(union.items()):
            fa = "".join(sorted(a["families"]))
            if a["linked"] or len(a["families"]) != 1:
                continue
            for kb, b_ in list(union.items())[i + 1:]:
                if b_["linked"] or len(b_["families"]) != 1 or b_["families"] == a["families"]:
                    continue
                if likely_same_product(a["name"], b_["name"]):
                    hints.append((a["name"], ka[1], "/".join(sorted(a["families"])),
                                  b_["name"], kb[1], "/".join(sorted(b_["families"]))))
    if hints and not getattr(args, "quiet", False):
        print("\n== possible cross-store pairs (UNCONFIRMED -- add to cross-store-ids.json) ==")
        for an, aid_, af, bn, bid, bf in hints:
            print("   %-30s %-12s %-34s" % (an[:30], af, aid_))
            print("   %-30s %-12s %-34s" % (bn[:30], bf, bid))
            print()
        print("   %d candidate pair(s); nothing was merged." % len(hints))
    return 2 if drift else 0


CACHE_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), ".store-cache.json")
CACHE_TTL = 12 * 3600


def _http(url, timeout=20):
    import urllib.request
    req = urllib.request.Request(url, headers={
        "User-Agent": "Mozilla/5.0 (compatible; browser-extension-audit-update/1.0)",
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "replace")


CWS_BASE = "https://clients2.google.com/service/update2/crx"
EDGE_BASE = "https://edge.microsoft.com/extensionwebstorebase/v1/crx"


def store_latest_crx(base, ext_id, product_version):
    """Ask a Chromium-protocol update service what it would hand out.

    Google's and Microsoft's extension stores both speak the Omaha update2 protocol,
    so one parser covers both. `v=0.0.0` forces an update response, so `status="ok"`
    + `version=` is the store's current release. `status="noupdate"` at v=0.0.0 means
    the store has NO release to offer -- which for MV2-era extensions means DELISTED,
    not "you are up to date". That distinction is the point: uBlock Origin returns
    noupdate because it was removed from the Chrome Web Store, and reporting that as
    "up to date" would hide a security-relevant fact.
    """
    import urllib.parse
    x = urllib.parse.quote("id=%s&v=0.0.0&uc" % ext_id)
    url = "%s?response=updatecheck&acceptformat=crx2,crx3&prodversion=%s&x=%s" % (
        base, product_version, x)
    txt = _http(url)
    m = re.search(r'status="ok"[^>]*?version="([\d.]+)"', txt) or \
        re.search(r'version="([\d.]+)"[^>]*?status="ok"', txt)
    if m:
        return {"latest": m.group(1), "verdict": "ok"}
    if 'status="noupdate"' in txt:
        # Edge's add-on service ALWAYS answers noupdate through this endpoint, even
        # for the extension's own current version -- measured with v=1.1.0, v=0.0.0,
        # v=0.0.0.1 and with/without prodversion. So for Edge this is not evidence
        # of anything, and saying "delisted" would be a fabricated conclusion.
        if base == EDGE_BASE:
            return {"latest": None, "verdict": "unverifiable"}
        return {"latest": None, "verdict": "delisted"}
    if "error-unknownApplication" in txt:
        # The store has never heard of this id. On a profile where the extension
        # claims a store update_url, that means it did NOT come from this store:
        # a clone, a repack, or a developer-mode sideload. Worth flagging loudly.
        return {"latest": None, "verdict": "not-in-store"}
    return {"latest": None, "verdict": "unknown"}


def store_live_check(base_host, ext_id):
    """Confirm a 'delisted' verdict against the store's own public detail page.

    An update service that answers noupdate is strong evidence but still an
    inference. A live listing renders the extension's NAME in the page title; a
    removed one renders the generic store title. Measured: SponsorBlock -> named
    title, uBlock Origin (MV2, removed) -> generic, Microsoft Editor -> generic.
    """
    import urllib.request
    url = "https://%s/detail/%s" % (base_host, ext_id)
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
        with urllib.request.urlopen(req, timeout=20) as r:
            html = r.read(3_000_000).decode("utf-8", "replace")
    except Exception:
        return None
    # The listing's <title> is NOT in the first chunk of Google's page -- reading a
    # capped prefix and giving up reads as "cannot verify" for every extension.
    m = re.search(r"<title[^>]*>(.*?)</title>", html, re.S)
    if not m:
        return None
    title = m.group(1).strip()
    generic = re.fullmatch(r"(Chrome Web Store|Microsoft Edge Addons)", title)
    return {"live": not bool(generic), "title": title}


def store_latest_amo(guid):
    """AMO's current released version for an add-on GUID."""
    import urllib.parse
    url = "https://addons.mozilla.org/api/v5/addons/addon/%s/" % urllib.parse.quote(guid)
    d = json.loads(_http(url))
    cur = d.get("current_version") or {}
    name = d.get("name")
    if isinstance(name, dict):
        name = name.get("en-US") or next(iter(name.values()), None)
    return {"latest": cur.get("version"), "verdict": "ok" if cur.get("version") else "unknown",
            "store_name": name}


def _loc(v):
    """AMO localised URL field -> one URL. AMO returns {'url': {'en-US': ..., 'de': ...}}."""
    if isinstance(v, dict):
        u = v.get("url")
        if isinstance(u, dict):
            for k in ("en-US", "en-GB", "en", "en-CA", "en-AU"):
                if u.get(k):
                    return u[k]
            return next((x for x in u.values() if x), None)
        return u if isinstance(u, str) else None
    return v if isinstance(v, str) else None


def amo_meta(guid):
    """AMO listing metadata: name, homepage and source/support URL.

    Those URLs are the cross-store equivalence evidence `verify-pairs` compares with
    the Chromium manifest's homepage_url -- the same field a human would check by
    hand. NOTE the AMO field is `homepage` (a localized {'url': {locale: ...}} dict);
    `homepage_url` does not exist in API v5 and silently reads as None (measured
    2026-12-08, which made all 12 candidates look unverifiable).
    """
    import urllib.parse
    url = "https://addons.mozilla.org/api/v5/addons/addon/%s/" % urllib.parse.quote(guid)
    d = json.loads(_http(url))
    name = d.get("name")
    if isinstance(name, dict):
        name = name.get("en-US") or next(iter(name.values()), None)
    return {"name": name,
            "homepage": _loc(d.get("homepage")),
            "support": _loc(d.get("support_url")),
            "authors": [a.get("name") for a in (d.get("authors") or [])][:3]}


def vtuple(v):
    parts = re.findall(r"\d+", str(v or ""))
    t = tuple(int(p) for p in parts[:4]) if parts else ()
    # Trim trailing zeros: Edge's add-on service reports "1.2.4.0" for a build the
    # profile records as "1.2.4", and comparing those raw reports 6 extensions as
    # OUTDATED when they are identical (measured 2026-12-08).
    while len(t) > 1 and t[-1] == 0:
        t = t[:-1]
    return t


def load_cache():
    d = read_json(CACHE_PATH) or {}
    cutoff = time.time() - CACHE_TTL
    return {k: v for k, v in d.items() if isinstance(v, dict) and v.get("_at", 0) > cutoff}


def save_cache(cache):
    try:
        with open(CACHE_PATH, "w", encoding="utf-8") as fh:
            json.dump(cache, fh)
    except OSError:
        pass


def audit_rows(args):
    """Collect every non-builtin extension with its store comparison. Shared by
    `outdated` and `update --dry-run`."""
    browsers, _ = survey()
    cache = load_cache()
    rows = []
    for b in browsers:
        for p in b.profiles:
            for e in p.extensions:
                kind = e.get("install_kind")
                if kind in ("component", "builtin"):
                    continue
                rec = {"browser": b.product, "profile": p.name, "name": e["name"],
                       "id": e["id"], "installed": e.get("version"), "kind": kind,
                       "enabled": e["enabled"]}
                if kind in ("webstore", "edge-addons"):
                    base = CWS_BASE if kind == "webstore" else EDGE_BASE
                    key = "%s:" % kind + e["id"]
                    if key not in cache:
                        try:
                            cache[key] = dict(store_latest_crx(base, e["id"],
                                                               b.version or "140.0.0.0"),
                                              _at=time.time())
                        except Exception as ex:
                            cache[key] = {"latest": None, "verdict": "error:%s" % type(ex).__name__,
                                          "_at": time.time()}
                        if not args.no_sleep:
                            time.sleep(0.25)
                    rec.update({k: v for k, v in cache[key].items() if k != "_at"})
                    if rec.get("verdict") == "not-in-store":
                        # An id the own store disavows may legitimately belong to the
                        # OTHER store, so ask it before crying clone. Measured
                        # 2026-12-08: this is also how a repackaged uBlock Origin was
                        # caught -- an id neither Google nor Microsoft has ever issued,
                        # carrying a store-shaped verified_contents.json.
                        other = EDGE_BASE if kind == "webstore" else CWS_BASE
                        okey = "xcheck:" + e["id"]
                        if okey not in cache:
                            try:
                                cache[okey] = dict(store_latest_crx(other, e["id"],
                                                                    b.version or "140.0.0.0"),
                                                   _at=time.time())
                            except Exception as ex:
                                cache[okey] = {"latest": None, "verdict": "error:%s" % type(ex).__name__,
                                               "_at": time.time()}
                            if not args.no_sleep:
                                time.sleep(0.25)
                        rec["other_store"] = cache[okey].get("verdict")
                        rec["other_store_name"] = ("Edge Add-ons" if other == EDGE_BASE
                                                   else "Chrome Web Store")
                elif kind == "amo":
                    key = "amo:" + str(e["id"])
                    if key not in cache:
                        try:
                            cache[key] = dict(store_latest_amo(e["id"]), _at=time.time())
                        except Exception as ex:
                            cache[key] = {"latest": None, "verdict": "error:%s" % type(ex).__name__,
                                          "_at": time.time()}
                        if not args.no_sleep:
                            time.sleep(0.25)
                    rec.update({k: v for k, v in cache[key].items() if k != "_at"})
                else:
                    rec.update({"latest": None, "verdict": "never-updates"})
                rows.append(rec)
    save_cache(cache)
    return rows


def classify_rows(rows, args):
    """Turn raw store answers into a verdict per row. Shared with `update`."""
    counts = {}
    for r in rows:
        latest, installed = r.get("latest"), r.get("installed")
        if r["kind"] in ("unpacked", "sideloaded", "unknown"):
            verdict = "NEVER UPDATES (not from a store)"
        elif r.get("verdict") == "unverifiable":
            verdict = "cannot verify (Edge Add-ons does not expose latest version)"
        elif r.get("verdict") == "not-in-store":
            other = r.get("other_store")
            if other == "not-in-store":
                verdict = ("NOT IN STORE (id unknown to BOTH %s and %s -- repack?)"
                           % ("Chrome Web Store" if r["kind"] == "webstore" else "Edge Add-ons",
                              r.get("other_store_name") or "the other store"))
            elif other == "ok":
                verdict = ("WRONG STORE FIELD (id belongs to %s, not the one its metadata claims)"
                           % (r.get("other_store_name") or "the other store"))
            else:
                verdict = "NOT IN STORE (store never heard of this id -- clone or sideload)"
        elif r.get("verdict") == "delisted":
            confirm = store_live_check("chromewebstore.google.com"
                                      if r["kind"] == "webstore"
                                      else "microsoftedge.microsoft.com/addons", r["id"])
            if confirm is None:
                verdict = "DELISTED (inferred: update service offers no release)"
            elif confirm["live"]:
                verdict = "store listing live, no update offered (cannot verify)"
            else:
                verdict = "DELISTED (confirmed: store listing removed)"
            if not args.no_sleep:
                time.sleep(0.3)
        elif r.get("verdict") == "ok" and latest:
            verdict = "OUTDATED" if vtuple(installed) < vtuple(latest) else "up to date"
            if vtuple(installed) > vtuple(latest):
                verdict = "AHEAD of store"
        elif r.get("verdict") == "ok" and not latest:
            verdict = "up to date"
        else:
            verdict = "unknown (%s)" % (r.get("verdict") or "?")
        r["verdict_text"] = verdict
        bucket = verdict.split(" (")[0].split(" --")[0]
        counts[bucket] = counts.get(bucket, 0) + 1
    return rows, counts


def cmd_outdated(args):
    rows = audit_rows(args)
    rows, counts = classify_rows(rows, args)
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"generated": now_iso(), "tool": "browser-extension-audit-update",
                       "version": VERSION, "schema": 1,
                       "summary": counts, "rows": rows}, fh, indent=2)
        print("wrote %s" % args.json)
        return 0

    order = {"OUTDATED": 0, "DELISTED": 1, "NOT IN STORE": 2, "NEVER UPDATES": 3,
             "unknown": 4, "AHEAD": 5, "store listing live": 6, "up to date": 9}
    rows.sort(key=lambda r: (order.get(r["verdict_text"].split(" ")[0], 5),
                             r["name"].lower()))
    print("%-38s %-9s %-11s %-11s %s" % ("extension", "browser", "installed", "store", "verdict"))
    print("-" * 96)
    for r in rows:
        if r["verdict_text"].startswith("up to date") and not args.all:
            continue
        print("%-38s %-9s %-11s %-11s %s"
              % ((r["name"] or r["id"])[:38], r["browser"][:9], (r["installed"] or "?")[:11],
                 (r.get("latest") or "-")[:11], r["verdict_text"]))
    print("\n" + ", ".join("%s: %d" % (k, v) for k, v in sorted(counts.items(), key=lambda x: -x[1])))
    if not args.all:
        print("(up-to-date rows hidden; pass --all)")
    # An extension the store has never issued, or one running AHEAD of the store's own
    # release, is a louder signal than "outdated" -- both mean the bytes on disk did not
    # come from where the metadata claims. They must set the alert exit code.
    return 2 if any(r["verdict_text"].startswith(("OUTDATED", "DELISTED", "NOT IN STORE",
                                                 "WRONG STORE", "AHEAD")) for r in rows) else 0


def _run_hidden(argv, timeout=180):
    """Run a console command WITHOUT letting it flash a window.

    CREATE_NO_WINDOW gives the child a console that has no window at all (verified:
    GetConsoleWindow() returns NULL through it), so a scheduled `update` tick cannot
    put a black rectangle on the user's desktop.
    """
    flags = 0x08000000 if IS_WIN else 0
    try:
        r = subprocess.run(argv, capture_output=True, text=True, timeout=timeout,
                           creationflags=flags)
        return {"argv": argv, "rc": r.returncode,
                "out": ((r.stdout or "") + (r.stderr or ""))[-800:]}
    except Exception as e:
        return {"argv": argv, "rc": None, "out": repr(e)}


def windows_updaters():
    """Vendor update CLIs that accept `/ua /installsource scheduler` (silent, no admin)."""
    out = []
    for label, path in (
        ("Chrome", r"C:\Program Files (x86)\Google\Update\GoogleUpdate.exe"),
        ("Brave", r"C:\Program Files (x86)\BraveSoftware\Update\BraveUpdate.exe"),
        ("Edge", r"C:\Program Files (x86)\Microsoft\EdgeUpdate\MicrosoftEdgeUpdate.exe"),
    ):
        if os.path.exists(path):
            out.append((label, [path, "/ua", "/installsource", "scheduler"]))
    return out


def gecko_autoupdate_state(profile):
    """Gecko has no supported silent-update CLI; it updates on restart. Report the
    pref that governs it instead of pretending to run an updater."""
    prefs = os.path.join(profile.path, "prefs.js")
    try:
        with open(prefs, "r", encoding="utf-8", errors="replace") as fh:
            txt = fh.read()
    except OSError:
        return None
    m = re.search(r'user_pref\("app\.update\.auto",\s*(true|false)\)', txt)
    return None if m is None else (m.group(1) == "true")


def cmd_update(args):
    actions = []
    if IS_WIN:
        for label, argv in windows_updaters():
            actions.append((label, argv))
    else:
        for label, argv in (
            ("dnf packages", ["dnf", "--assumeyes", "check-update"]),
            ("flatpak", ["flatpak", "update", "--noninteractive"]),
        ):
            if shutil.which(argv[0]):
                actions.append((label, argv))

    if args.dry_run:
        print("would run (browsers' own updaters):")
        for label, argv in actions:
            print("  %-14s %s" % (label, " ".join(argv)))
        if not actions:
            print("  (no vendor updater found on this platform)")
        print("\nwould report as un-updatable (needs manual action):")
        ns = argparse.Namespace(no_sleep=args.no_sleep, all=False, json=None)
        drows, _ = classify_rows(audit_rows(ns), ns)
        for r in drows:
            if r["verdict_text"].startswith(("NEVER UPDATES", "NOT IN STORE", "DELISTED")):
                print("  %-34s %-9s %s" % ((r["name"] or r["id"])[:34], r["browser"][:9],
                                            r["verdict_text"][:52]))
        return 0

    if not args.yes:
        print("refusing to update without --yes (cron should pass --yes)")
        return 1

    results = []
    for label, argv in actions:
        results.append((label, _run_hidden(argv, timeout=args.timeout)))
    for label, res in results:
        print("%-14s rc=%s %s" % (label, res["rc"],
                                  (res["out"] or "").strip().splitlines()[-1][:90]
                                  if (res["out"] or "").strip() else ""))

    # Gecko: no CLI, so report the pref state honestly rather than claiming a run.
    browsers, _ = survey()
    for b in browsers:
        if b.family != "gecko":
            continue
        for p in b.profiles:
            st = gecko_autoupdate_state(p)
            if st is None:
                print("%-14s app.update.auto not set (browser default: enabled)" % b.product)
            elif st:
                print("%-14s auto-update enabled -- updates on next restart" % b.product)
            else:
                print("%-14s AUTO-UPDATE DISABLED in %s (set app.update.auto=true)"
                      % (b.product, p.name))
    return 0


def _domain(url):
    """Registrable-ish host from a homepage URL, for equality comparison only."""
    import urllib.parse
    if not url:
        return None
    try:
        net = urllib.parse.urlparse(url if "//" in url else "http://" + url).netloc.lower()
    except Exception:
        return None
    if not net:
        return None
    return net[4:] if net.startswith("www.") else net


def _unlinked_rows(browsers, xs):
    """Family-scoped rows only (no curated link), one representative ext each."""
    SKIP = {"component", "builtin"}
    out = {}
    for b in browsers:
        for p in b.profiles:
            for e in p.extensions:
                if e.get("install_kind") in SKIP:
                    continue
                key, label, linked = _identity(e, b.family, xs)
                if linked:
                    continue
                slot = out.setdefault(key, {"name": label, "families": set(),
                                            "ext": e, "family": b.family})
                slot["families"].add(b.family)
    return out


def cmd_verify_pairs(args):
    """Turn cross-store CANDIDATES into PROVEN pairs, using published homepages.

    A name is not evidence. The evidence is that the Chromium manifest's
    `homepage_url` and the AMO listing's `homepage_url` name the same site -- which
    is exactly the check a human does by hand before adding a pair. Anything the
    stores do not publish stays UNVERIFIED and is NOT written to the curated table.
    """
    browsers, _ = survey()
    xs = load_cross_store()
    rows = _unlinked_rows(browsers, xs)
    keys = list(rows)

    cache = load_cache()
    cands = []
    for i, ka in enumerate(keys):
        a = rows[ka]
        if len(a["families"]) != 1:
            continue
        for kb in keys[i + 1:]:
            b_ = rows[kb]
            if len(b_["families"]) != 1 or b_["families"] == a["families"]:
                continue
            if likely_same_product(a["name"], b_["name"]):
                cands.append((a, ka[1], b_, kb[1]))

    if not cands:
        print("no cross-store candidates (nothing to verify)")
        return 0

    verified, mismatch, unknown = [], [], []
    for a, aid, b_, bid in cands:
        chrome_side, gecko_side = (a, b_) if "chromium" in a["families"] else (b_, a)
        cd = _domain((chrome_side["ext"].get("homepage") or ""))
        ckey = "amometa:" + gecko_side["ext"]["id"]
        if ckey not in cache:
            try:
                cache[ckey] = dict(amo_meta(gecko_side["ext"]["id"]), _at=time.time())
            except Exception as ex:
                cache[ckey] = {"homepage": None, "support": None,
                               "error": type(ex).__name__, "_at": time.time()}
            if not args.no_sleep:
                time.sleep(0.3)
        meta = cache[ckey]
        gd = _domain(meta.get("homepage") or "")
        # secondary evidence: the source/support URL both listings publish. For an
        # open-source extension a shared GitHub repo is at least as good as a shared
        # marketing domain, so record WHICH evidence matched.
        csup = _domain((chrome_side["ext"].get("support") or
                        chrome_side["ext"].get("homepage") or ""))
        gsup = _domain(meta.get("support") or "")
        rec = (chrome_side["name"], chrome_side["ext"]["id"], gecko_side["ext"]["id"], cd, gd)
        if cd and gd and cd == gd:
            verified.append(rec + ("homepage %s" % cd,))
        elif csup and gsup and csup == gsup:
            verified.append(rec + ("source/support %s" % csup,))
        elif cd and gd:
            mismatch.append(rec + ("%s vs %s" % (cd, gd),))
        else:
            unknown.append(rec + ("-",))

    def show(title, rows_):
        if not rows_:
            return
        print("\n== %s (%d) ==" % (title, len(rows_)))
        for name, cid, gid, cd, gd, ev in rows_:
            print("  %-30s %-28s %s" % (name[:30], ("%s / %s" % (cd or "-", gd or "-"))[:28], ev))
            print("     chromium %s\n     gecko    %s" % (cid, gid))

    show("VERIFIED by matching homepage", verified)
    show("MISMATCH -- same name, different vendor site (do NOT link)", mismatch)
    show("UNVERIFIED -- a store publishes no homepage (needs a human)", unknown)
    print("\n%d candidate(s): %d verified, %d mismatch, %d unverified"
          % (len(cands), len(verified), len(mismatch), len(unknown)))

    save_cache(cache)

    if args.write and verified:
        path = CROSS_STORE_PATH
        d = read_json(path) or {"pairs": []}
        have = {p.get("product") for p in d.get("pairs") or []}
        added = 0
        for name, cid, gid, cd, gd, ev in verified:
            if name in have:
                continue
            d.setdefault("pairs", []).append({
                "product": name,
                "chromium_ids": [cid],
                "gecko_ids": [gid],
                "verified": "%s %s match on both listings" % (datetime.now().date().isoformat(), ev),
            })
            added += 1
        if added:
            with open(path, "w", encoding="utf-8") as fh:
                json.dump(d, fh, indent=2)
            print("wrote %d verified pair(s) -> %s" % (added, path))
        else:
            print("nothing new to write")
    return 0


def cmd_risk(args):
    """Report what each extension is CAPABLE of. Deliberately not a score, not a verdict.

    See extension_risk.py's module docstring: capability, code surface and provenance are
    evidence. A privacy extension and a tracker are indistinguishable in all three, so the
    output is designed to be read by the person whose data is at stake.
    """
    import extension_risk as xr

    browsers, _ = survey()
    rows = []
    for b in browsers:
        if args.browser and b.product.lower() != args.browser.lower():
            continue
        for p in b.profiles:
            for e in p.extensions:
                if e.get("install_kind") in ("component", "builtin"):
                    continue
                if args.only and args.only.lower() not in ((e.get("name") or "") + " " + (e.get("id") or "")).lower():
                    continue
                rec = xr.assess(e, is_blocker_hint=xr.is_blocker_ish(e))
                rec["profile"] = p.name
                rows.append(rec)

    rows.sort(key=lambda r: (-r["strongest"], (r["name"] or "").lower()))
    if args.json:
        with open(args.json, "w", encoding="utf-8") as fh:
            json.dump({"generated": now_iso(), "tool": "browser-extension-audit-update",
                       "version": VERSION, "schema": 1,
                       "note": "evidence only: capability + code surface + provenance. "
                               "No score, no verdict.",
                       "extensions": rows}, fh, indent=2)
        print("wrote %s (%d extensions)" % (args.json, len(rows)))
        return 0

    print("%-34s %-9s %-12s %-6s %-5s %s" %
          ("extension", "browser", "install", "caps", "code", "strongest finding"))
    print("-" * 108)
    for r in rows:
        caps = len([f for f in r["findings"] if f["kind"] in ("combination", "permission")])
        code = len([f for f in r["findings"] if f["kind"] == "code"])
        top = next((f for f in r["findings"] if f["severity"] >= 2), None)
        print("%-34s %-9s %-12s %-6s %-5s %s" %
              ((r["name"] or r["id"])[:34], (r["browser"] or "")[:9],
               (r["install_kind"] or "")[:12], caps, code,
               (top["name"] + ": " + top["why"][:52]) if top else "-"))

    if args.explain:
        wanted = args.explain.lower()
        for r in rows:
            if wanted not in ((r["name"] or "") + " " + (r["id"] or "")).lower():
                continue
            print("\n=== %s  [%s / %s]  %s" % (r["name"], r["browser"], r["profile"], r["id"]))
            if r["breadth"]:
                print("  reach: all_sites=%s host_patterns=%s content_scripts=%s "
                      "all_frames=%s document_start=%s" %
                      (r["breadth"].get("all_sites"), r["breadth"].get("host_patterns"),
                       r["breadth"].get("content_script_blocks"),
                       r["breadth"].get("all_frames"), r["breadth"].get("document_start")))
            if r["surface"].get("ok"):
                print("  code: %s files, %s chars, minified-lines=%s" %
                      (r["surface"].get("files"), r["surface"].get("chars"),
                       r["surface"].get("minified_lines")))
            for f in r["findings"]:
                if f["severity"]:
                    print("  [%d] %-24s %s" % (f["severity"], f["name"], f["why"]))
            if r["hosts"]:
                print("  hosts: %s" % ", ".join("%s(x%d)" % (h, c) for h, c in r["hosts"][:10]))

    strong = [r for r in rows if r["strongest"] >= 3]
    print("\n%d extension(s) assessed; %d with a strong finding, %d with attention-level."
          % (len(rows), len(strong),
             len([r for r in rows if r["strongest"] == 2])))
    print("This is EVIDENCE, not a verdict: capability + code references + provenance. "
          "Nothing here executes extension code.")
    return 0


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__,
                                 formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--version", action="version",
                    version="browser-extension-audit-update %s" % VERSION)
    sub = ap.add_subparsers(dest="cmd")
    s = sub.add_parser("survey", help="full inventory, human or JSON")
    s.add_argument("--json", metavar="PATH")
    s.add_argument("-v", "--verbose", action="store_true")
    s.set_defaults(func=cmd_survey)

    r = sub.add_parser("reconcile", help="cross-browser suite matrix")
    r.add_argument("--quiet", action="store_true", help="omit the cross-store identity hints")
    r.set_defaults(func=cmd_reconcile)

    o = sub.add_parser("outdated", help="extensions behind their store")
    o.add_argument("--all", action="store_true", help="include up-to-date rows")
    o.add_argument("--no-sleep", action="store_true", help="no politeness delay between store calls")
    o.add_argument("--json", metavar="PATH", help="write machine-readable rows")
    o.set_defaults(func=cmd_outdated)

    u = sub.add_parser("update", help="run the browsers' own updaters")
    u.add_argument("--dry-run", action="store_true")
    u.add_argument("--yes", action="store_true", help="required: actually run the updaters")
    u.add_argument("--no-sleep", action="store_true")
    u.add_argument("--timeout", type=int, default=180)
    u.set_defaults(func=cmd_update)

    v = sub.add_parser("verify-pairs", help="prove cross-store pairs by matching store homepages")
    v.add_argument("--write", action="store_true",
                   help="append the VERIFIED pairs to cross-store-ids.json")
    v.add_argument("--no-sleep", action="store_true")
    v.set_defaults(func=cmd_verify_pairs)

    k = sub.add_parser("risk", help="capability + code surface + provenance per extension")
    k.add_argument("--json", metavar="PATH")
    k.add_argument("--browser", help="limit to one browser product, e.g. Chromium")
    k.add_argument("--only", help="substring match on name or id")
    k.add_argument("--explain", metavar="NAME_OR_ID",
                   help="print the full finding list for matching extensions")
    k.set_defaults(func=cmd_risk)

    args = ap.parse_args(argv)
    if not getattr(args, "func", None):
        ap.print_help()
        return 1
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
