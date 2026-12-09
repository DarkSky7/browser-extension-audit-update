#!/usr/bin/env python3
"""compare-extension-to-upstream.py -- PROVE whether an installed extension is the
upstream release, byte for byte, and name the id its signing key produces.

WHY
   2026-12-08: Brave hosted an extension named "uBlock Origin" v1.77.4 with id
   jcokkipkhhgiakinbnnplhkdbjbgcgpe. Neither Google nor Microsoft has ever issued
   that id, which the audit tool correctly reported as NOT IN STORE -- but "the
   store does not know this id" is evidence about a CHANNEL, not about the CODE.
   A store verdict is not a malware verdict, and a delisted build is not a clean one.

   This gives the objective metric instead: download the project's own release
   artifacts and compare. If every file matches the upstream release, the code is
   upstream code and only the delivery channel is unusual. If anything differs, the
   difference is listed file by file.

WHAT THE ID ACTUALLY MEANS
   A CRX is signed with the publisher's RSA key, and the extension id is the first
   16 bytes of sha256(public key) mapped to a-p. So a release CRX installed by hand
   gets an id derived from the PUBLISHER key -- different from the id the browser
   store assigns. Deriving the id from the upstream CRX therefore separates "this id
   belongs to uBlock Origin's own signing key" from "this id is a stranger".

USAGE
    python compare-extension-to-upstream.py --installed "<dir>" --zip <release.zip> \
        [--crx <release.crx>] [--json out.json] [--ignore-extra name,name]

Exit 0 = code identical to upstream (ignoring generated _metadata), 1 = differences,
2 = could not compare.
"""
import argparse
import hashlib
import json
import os
import sys
import zipfile


def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def walk(root):
    out = {}
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            p = os.path.join(dirpath, f)
            rel = os.path.relpath(p, root).replace("\\", "/")
            out[rel] = p
    return out


# ---------------------------------------------------------------- CRX id from key
def _varint(buf, i):
    shift = val = 0
    while True:
        b = buf[i]
        i += 1
        val |= (b & 0x7F) << shift
        if not b & 0x80:
            return val, i
        shift += 7


def _fields(buf):
    """Minimal protobuf walk: yield (field_number, wire_type, value_bytes|int)."""
    i = 0
    while i < len(buf):
        try:
            key, i = _varint(buf, i)
        except IndexError:
            return
        fn, wt = key >> 3, key & 7
        if wt == 0:
            v, i = _varint(buf, i)
            yield fn, wt, v
        elif wt == 2:
            ln, i = _varint(buf, i)
            yield fn, wt, buf[i:i + ln]
            i += ln
        elif wt == 5:
            i += 4
        elif wt == 1:
            i += 8
        else:
            return


def crx_pubkeys(path):
    """Return (public keys, crx_id) embedded in a CRX3 header.

    CRX3 proto (the order that matters here):
      CrxFileHeader { sha256_with_rsa = 2 repeated AsymmetricKeyProof,
                      sha256_with_ecdsa = 3 repeated,
                      signed_header_data = 10000 }
      AsymmetricKeyProof { public_key = 1, signature = 2 }
      SignedData { crx_id = 1 }              <-- the extension id, literally
    Reading field 1 as the proof list (as the first version of this script did)
    silently yields nothing -- CRX3 puts the proofs in fields 2/3.
    """
    with open(path, "rb") as fh:
        head = fh.read(64)
        if head[:4] != b"Cr24":
            return [], None
        ver = int.from_bytes(head[4:8], "little")
        if ver != 3:
            return [], None
        hlen = int.from_bytes(head[8:12], "little")
        fh.seek(12)
        header = fh.read(hlen)
    keys, crx_id = [], None
    for fn, wt, val in _fields(header):
        if fn in (2, 3) and wt == 2:
            for f2, w2, v2 in _fields(val):
                if f2 == 1 and w2 == 2:
                    keys.append(v2)
        elif fn == 10000 and wt == 2:               # signed_header_data
            for f2, w2, v2 in _fields(val):
                if f2 == 1 and w2 == 2:             # SignedData.crx_id
                    crx_id = v2
    return keys, crx_id


def id_from_pubkey(der):
    h = hashlib.sha256(der).hexdigest()[:32]
    return "".join(chr(ord("a") + int(c, 16)) for c in h)


def id_from_crx_id(crx_id):
    return "".join(chr(ord("a") + (b >> 4)) + chr(ord("a") + (b & 0xF)) for b in crx_id)


# ------------------------------------------------------------------------ compare
def compare(installed, zip_path, crx_path, ignore_extra):
    inst = walk(installed)
    up = {}
    with zipfile.ZipFile(zip_path) as z:
        # the payload sits under one top-level folder; strip it
        tops = {n.split("/")[0] for n in z.namelist() if "/" in n}
        top = sorted(tops)[0] if len(tops) == 1 else ""
        for n in z.namelist():
            if n.endswith("/"):
                continue
            rel = n[len(top) + 1:] if top and n.startswith(top + "/") else n
            up[rel] = z.read(n)

    ident, diff, missing, extra = [], [], [], []
    for rel, data in up.items():
        if rel not in inst:
            missing.append(rel)
            continue
        if sha256_file(inst[rel]) == hashlib.sha256(data).hexdigest():
            ident.append(rel)
        else:
            diff.append(rel)
    for rel in inst:
        if rel not in up and not rel.startswith("_metadata/") and \
                os.path.basename(rel) not in ignore_extra:
            extra.append(rel)

    res = {"installed_dir": installed, "upstream_zip": zip_path,
           "upstream_files": len(up), "installed_files": len(inst),
           "identical": len(ident), "different": diff, "missing_from_install": missing,
           "extra_in_install": extra}
    if crx_path and os.path.exists(crx_path):
        keys, crx_id = crx_pubkeys(crx_path)
        res["crx_signing_key_ids"] = [id_from_pubkey(k) for k in keys]
        res["crx_id"] = id_from_crx_id(crx_id) if crx_id else None
    return res


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--installed", required=True)
    ap.add_argument("--zip", required=True, dest="zip_path")
    ap.add_argument("--crx")
    ap.add_argument("--json")
    ap.add_argument("--ignore-extra", default="manifest.json")
    a = ap.parse_args()

    if not os.path.isdir(a.installed) or not os.path.isfile(a.zip_path):
        print("cannot compare: bad path")
        return 2

    r = compare(a.installed, a.zip_path, a.crx,
                {x for x in a.ignore_extra.split(",") if x})
    pct = 100.0 * r["identical"] / max(1, r["upstream_files"])
    installed_id = os.path.basename(os.path.dirname(a.installed.rstrip("\\/")))

    print("installed      : %s" % r["installed_dir"])
    print("upstream       : %s (%d files)" % (r["upstream_zip"], r["upstream_files"]))
    print("identical      : %d/%d files (%.1f%%)" % (r["identical"], r["upstream_files"], pct))
    print("different      : %d" % len(r["different"]))
    print("missing (upstream has, install does not): %d" % len(r["missing_from_install"]))
    print("extra (install has, upstream does not)  : %d" % len(r["extra_in_install"]))
    for label, key in (("DIFFERENT", "different"), ("MISSING", "missing_from_install"),
                       ("EXTRA", "extra_in_install")):
        for rel in r[key][:15]:
            print("   %-9s %s" % (label, rel))
        if len(r[key]) > 15:
            print("   %-9s ... and %d more" % (label, len(r[key]) - 15))
    if r.get("crx_signing_key_ids") or r.get("crx_id"):
        print("\nCRX signing key -> id(s): %s" % ", ".join(r.get("crx_signing_key_ids") or []))
        print("CRX header crx_id      : %s" % (r.get("crx_id") or "-"))
        print("installed dir id       : %s" % installed_id)
        ids = set(r.get("crx_signing_key_ids") or []) | ({r["crx_id"]} if r.get("crx_id") else set())
        print("MATCH: the install carries the upstream publisher's own id"
              if installed_id in ids
              else "NO MATCH: the install id does not come from the upstream CRX key")

    verdict = ("CODE IDENTICAL TO UPSTREAM" if not r["different"] and not r["missing_from_install"]
               and not r["extra_in_install"] else "CODE DIFFERS FROM UPSTREAM")
    print("\nverdict: %s" % verdict)
    r["verdict"] = verdict
    if a.json:
        with open(a.json, "w", encoding="utf-8") as fh:
            json.dump(r, fh, indent=2)
        print("json: %s" % a.json)
    return 0 if verdict.startswith("CODE IDENTICAL") else 1


if __name__ == "__main__":
    sys.exit(main())
