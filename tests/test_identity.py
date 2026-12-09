#!/usr/bin/env python3
"""Tests for the identity model in reconcile. Offline, synthetic records.

WHY these exist
   2026-12-08: the first cut keyed the suite union on the display NAME and then
   used name-token similarity both to merge and to suggest pairs. On the real
   install that merged ten unrelated blockers into one row called
   "Easy Ad Blocker", and proposed a dozen nonsense installs.

   The rule now: a store ID is identity within a family; across families nothing
   is merged without an entry in cross-store-ids.json; a local (unpacked /
   sideloaded) install is identified by name because its Chromium id is derived
   from the path and differs in every browser.

   Every test below is a regression against a specific observed failure.

Run:  python tests/test_identity.py      (exit 0 = all pass)
"""
import importlib.util
import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
spec = importlib.util.spec_from_file_location("bsa", os.path.join(ROOT, "browser_extension_audit.py"))
bsa = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bsa)

XS = {"chromium": {"cjpalhdlnbpafiamejdnhcphjbkeiagm": "uBlock Origin"},
      "gecko": {"uBlock0@raymondhill.net": "uBlock Origin"},
      "meta": {}, "count": 1}


def E(eid, name, kind="webstore", enabled=True):
    return {"id": eid, "name": name, "version": "1.0", "enabled": enabled,
            "install_kind": kind, "updatable": kind in ("webstore", "amo")}


def key(ext, family):
    return bsa._identity(ext, family, XS)[0]


# --- the exact failure: two unrelated products sharing a name must NOT merge -----
def test_same_name_different_store_ids_do_not_merge():
    a = E("aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Easy Ad Blocker")
    b = E("bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Easy Ad Blocker")
    assert key(a, "chromium") != key(b, "chromium"), "same NAME, different ids -> two rows"


# --- same store id across chromium browsers IS one product ----------------------
def test_same_id_across_chromium_browsers_merges():
    a = E("cjpalhdlnbpafiamejdnhcphjbkeiagm", "uBlock Origin")
    b = E("cjpalhdlnbpafiamejdnhcphjbkeiagm", "uBlock Origin™ (whatever label)")
    assert key(a, "chromium") == key(b, "chromium")


# --- curated cross-store link unifies the two families --------------------------
def test_curated_pair_links_families():
    assert (key(E("cjpalhdlnbpafiamejdnhcphjbkeiagm", "uBlock Origin"), "chromium")
            == key(E("uBlock0@raymondhill.net", "uBlock Origin"), "gecko"))


# --- unlinked cross-family rows stay separate ----------------------------------
def test_unlinked_cross_family_stays_separate():
    a = E("dddddddddddddddddddddddddddddddd", "Something")
    b = E("something@example.com", "Something", kind="amo")
    assert key(a, "chromium") != key(b, "gecko")


# --- local installs: path-derived ids differ, name is the identity --------------
def test_unpacked_same_name_merges_despite_different_ids():
    a = E("engkmokfinknofjifodnakjedibbbahe", "DarkMode — resistant-site dark mode", "unpacked")
    b = E("lpelmfedjclfjoflgohgghbcmpfhabcl", "DarkMode — resistant-site dark mode", "unpacked")
    assert key(a, "chromium") == key(b, "chromium")
    assert key(a, "chromium")[0] == "local", "must be keyed as a local install, not a store id"


# --- sibling families of the same local extension do not merge by accident ------
def test_local_does_not_cross_family_merge():
    a = E("engkmokfinknofjifodnakjedibbbahe", "DarkMode", "unpacked")
    b = E("darkmode@landis.cc", "DarkMode", "amo")
    assert key(a, "chromium") != key(b, "gecko"), "uncurated cross-family must not merge"


# --- the hint function must not fire on category words -------------------------
def test_hint_rejects_category_overlap():
    assert not bsa.likely_same_product("Easy Ad Blocker", "Ad Blocker Turbo")
    assert not bsa.likely_same_product("Dark Mode", "Dark Mode Chrome")
    assert not bsa.likely_same_product("Adblock for Youtube", "YouTube Adblock")


def test_hint_accepts_two_specific_words():
    assert bsa.likely_same_product("Enhancer for YouTube", "YouTube Enhancer")
    assert bsa.likely_same_product("SponsorBlock for YouTube", "SponsorBlock")


# --- cross-store loader accepts list and singular forms ------------------------
def test_cross_store_accepts_lists():
    d = bsa.load_cross_store()
    assert d["chromium"].get("cjpalhdlnbpafiamejdnhcphjbkeiagm") == "uBlock Origin"
    assert d["gecko"].get("uBlock0@raymondhill.net") == "uBlock Origin"
    # a product with several chromium ids (local installs) resolves all of them
    assert "engkmokfinknofjifodnakjedibbbahe" in d["chromium"]


# --- the clone is deliberately NOT in the curated table ------------------------
def test_clone_id_not_curated():
    d = bsa.load_cross_store()
    assert "jcokkipkhhgiakinbnnplhkdbjbgcgpe" not in d["chromium"], (
        "an id unknown to both stores must never be presented as uBlock Origin")


# --- Edge reports 4-part versions; trailing zeros are not a difference ----------
def test_vtuple_ignores_trailing_zeros():
    assert bsa.vtuple("1.2.4.0") == bsa.vtuple("1.2.4")
    assert bsa.vtuple("1.2.4") == bsa.vtuple("1.2.4")
    assert bsa.vtuple("4.9.135.0") == bsa.vtuple("4.9.135")
    assert bsa.vtuple("1.2.0") < bsa.vtuple("1.2.2.0")
    assert bsa.vtuple("1.0") == bsa.vtuple("1")


# --- the Extensions/ root trap: path is relative to Extensions, not the profile --
def test_ext_dir_tries_extensions_root(tmp_path=None):
    import tempfile
    root = tempfile.mkdtemp()
    ext = os.path.join(root, "Extensions", "abcdef", "1.0_0")
    os.makedirs(ext)
    assert bsa._ext_dir(root, "abcdef/1.0_0") == ext
    # an absolute path (unpacked extension living in a repo) is returned unchanged
    assert bsa._ext_dir(root, ext) == ext


if __name__ == "__main__":
    fails = 0
    for name, fn in sorted(globals().items()):
        if not name.startswith("test_") or not callable(fn):
            continue
        try:
            fn()
            print("PASS %s" % name)
        except AssertionError as e:
            fails += 1
            print("FAIL %s: %s" % (name, e))
    print("\n%d failed" % fails)
    sys.exit(1 if fails else 0)
