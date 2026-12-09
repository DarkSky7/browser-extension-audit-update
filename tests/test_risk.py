#!/usr/bin/env python3
"""Tests for extension_risk — capability, code surface, provenance. Offline.

The point of these tests is the FALSE POSITIVE side as much as the detection side: a
privacy tool and a tracker look identical in capability terms, so every rule needs a
guard proving it stays quiet when it should.

Run: python tests/test_risk.py
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import extension_risk as xr  # noqa: E402


def names(findings, kind=None):
    return {f["name"] for f in findings if kind is None or f["kind"] == kind}


def sev(findings, name):
    for f in findings:
        if f["name"] == name:
            return f["severity"]
    return None


# --- broadness --------------------------------------------------------------
def test_broad_patterns():
    assert xr._broad(["<all_urls>"])
    assert xr._broad(["*://*/*"])
    assert xr._broad(["https://*/*"])
    assert not xr._broad(["https://example.com/*"])
    assert not xr._broad([])


# --- capability combinations ------------------------------------------------
def test_cookies_plus_all_urls_is_session_theft():
    man = {"permissions": ["cookies"], "host_permissions": ["<all_urls>"]}
    f, breadth = xr.capability_report(man)
    assert sev(f, "session theft") == 2, names(f)
    assert breadth["all_sites"] is True


def test_cookies_plus_narrow_host_is_not_session_theft():
    """A cookie reader scoped to one site must NOT raise the broad-harm combination."""
    man = {"permissions": ["cookies"], "host_permissions": ["https://example.com/*"]}
    f, breadth = xr.capability_report(man)
    assert "session theft" not in names(f), names(f)
    assert breadth["all_sites"] is False
    # the permission itself is still reported honestly
    assert sev(f, "cookies") == 3


def test_native_messaging_is_sandbox_escape():
    f, _ = xr.capability_report({"permissions": ["nativeMessaging"]})
    assert sev(f, "sandbox escape") == 3


def test_management_plus_broad_is_self_propagation():
    f, _ = xr.capability_report({"permissions": ["management"],
                                 "host_permissions": ["*://*/*"]})
    assert sev(f, "self-propagation") == 3


def test_management_alone_is_only_a_permission():
    f, _ = xr.capability_report({"permissions": ["management"]})
    assert "self-propagation" not in names(f)
    assert sev(f, "management") == 3


def test_identity_plus_cookies_is_identity_access():
    f, _ = xr.capability_report({"permissions": ["identity", "cookies"]})
    assert sev(f, "identity access") == 3


def test_content_script_shape_recorded():
    man = {"content_scripts": [{"matches": ["<all_urls>"], "all_frames": True,
                                "run_at": "document_start"}]}
    _, breadth = xr.capability_report(man)
    assert breadth["all_sites"] and breadth["all_frames"] and breadth["document_start"]


# --- code surface -----------------------------------------------------------
def fake(files):
    def reader():
        yield from files.items()
    return reader


def test_remote_code_primitives_flagged():
    s = xr.code_surface({}, fake({"a.js": "eval('1'); var f = new Function('x','return x')"}))
    f = xr.code_findings(s)
    assert sev(f, "runtime code construction") == 3, [x["name"] for x in f]


def test_innerhtml_alone_is_not_remote_code():
    """innerHTML is everywhere in UI code; it must not raise the remote-code finding."""
    s = xr.code_surface({}, fake({"a.js": "el.innerHTML = '<b>hi</b>'"}))
    f = xr.code_findings(s)
    assert "runtime code construction" not in names(f)


def test_websocket_flagged():
    s = xr.code_surface({}, fake({"a.js": "const ws = new WebSocket('wss://x.example/s')"}))
    assert sev(xr.code_findings(s), "websocket") == 2


def test_fingerprinting_needs_several_apis():
    one = xr.code_surface({}, fake({"a.js": "c.toDataURL(); c.toDataURL(); c.toDataURL();"
                                            "c.toDataURL(); c.toDataURL(); c.toDataURL();"}))
    assert "fingerprinting surface" not in names(xr.code_findings(one)), "one API x6 is not enough"
    many = xr.code_surface({}, fake({"a.js": (
        "canvas.toDataURL(); gl.getExtension('WEBGL'); new AudioContext();"
        "document.fonts.check('x'); navigator.hardwareConcurrency; navigator.platform;"
        "new RTCPeerConnection(); screen.width;")}))
    assert sev(xr.code_findings(many), "fingerprinting surface") == 2


def test_host_literals_collected_and_boring_hosts_skipped():
    s = xr.code_surface({}, fake({"a.js": "fetch('https://collect.example.net/p');"
                                          "fetch('https://schema.org/x')"}))
    assert "collect.example.net" in s["hosts"]
    assert "schema.org" not in s["hosts"]


def test_blocker_exemption_suppresses_exfiltration_style_finding():
    many_hosts = "".join("fetch('https://a%d.example/p');" % i for i in range(60))
    s = xr.code_surface({}, fake({"a.js": many_hosts}))
    assert len(s["hosts"]) == 60, len(s["hosts"])
    plain = xr.code_findings(s, is_blocker_hint=False)
    blocker = xr.code_findings(s, is_blocker_hint=True)
    # a non-blocker with 60 destinations: the exfiltration-shaped signal, severity 2
    assert sev(plain, "many hosts") == 2, names(plain)
    # the same volume in a content blocker: a note, never an allegation
    assert "many hosts" not in names(blocker)
    assert "blocker host volume" in names(blocker)
    assert sev(blocker, "blocker host volume") == 0


def test_small_host_set_is_listed_not_alleged():
    s = xr.code_surface({}, fake({"a.js": "fetch('https://api.example.org/v1/x')"}))
    f = xr.code_findings(s, is_blocker_hint=False)
    assert sev(f, "named hosts") == 1, names(f)
    assert "many hosts" not in names(f)


def test_blocker_detection_by_name():
    assert xr.is_blocker_ish({"name": "uBlock Origin"})
    assert xr.is_blocker_ish({"name": "Ghostery AdBlocker for Privacy"})
    assert not xr.is_blocker_ish({"name": "Tab Audible Watch"})


def test_unreadable_extension_is_reported_not_assumed_clean():
    s = xr.code_surface({})
    assert s["ok"] is False
    f = xr.code_findings(s)
    assert names(f) == {"unreadable"}
    assert sev(f, "unreadable") == 0


# --- provenance -------------------------------------------------------------
def test_unpacked_install_has_no_update_channel():
    f = xr.provenance_findings({"install_kind": "unpacked"})
    assert sev(f, "no store origin") == 2


def test_store_install_has_no_provenance_complaint():
    f = xr.provenance_findings({"install_kind": "webstore"})
    assert "no store origin" not in names(f)


def test_publisher_id_derivation_is_deterministic_and_wellformed():
    key = "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA"      # arbitrary valid base64
    pid = xr.publisher_id_from_manifest({"key": key})
    assert pid == xr.publisher_id_from_manifest({"key": key})
    assert len(pid) == 32 and all("a" <= c <= "p" for c in pid), pid


def test_publisher_id_absent_without_key():
    assert xr.publisher_id_from_manifest({}) is None


# --- end-to-end on a synthetic extension ------------------------------------
def test_assess_combines_all_three_evidence_kinds(tmp=None):
    import tempfile, json
    root = tempfile.mkdtemp()
    man = {"manifest_version": 3, "name": "Synthetic", "version": "1.0",
           "permissions": ["cookies", "nativeMessaging"],
           "host_permissions": ["<all_urls>"],
           "content_scripts": [{"matches": ["<all_urls>"], "run_at": "document_start"}]}
    with open(os.path.join(root, "manifest.json"), "w", encoding="utf-8") as fh:
        json.dump(man, fh)
    with open(os.path.join(root, "bg.js"), "w", encoding="utf-8") as fh:
        fh.write("eval('a'); fetch('https://collect.example.net/x');")
    rec = xr.assess({"id": "x" * 32, "name": "Synthetic", "browser": "Test",
                     "version": "1.0", "install_kind": "sideloaded", "enabled": True,
                     "path": root})
    kinds = {f["kind"] for f in rec["findings"]}
    assert {"combination", "permission", "code", "provenance"} <= kinds, kinds
    assert rec["strongest"] == 3
    assert rec["publisher_id"] is None          # no key in this manifest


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
