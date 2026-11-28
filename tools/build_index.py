#!/usr/bin/env python3
"""Construit et signe l'index du catalogue de paquets LiXee-Box.

    python tools/build_index.py --key <cle_privee.pem>

Lit packages/*.json, verifie chaque paquet, ecrit index.json (description,
reglages, permissions et SHA-256 de chaque paquet) puis index.json.sig :
signature ECDSA P-256 / SHA-256 (DER) d'index.json par la cle privee LiXee,
avec openssl. La box verifie cette signature avec la cle publique de son
firmware, puis l'empreinte de chaque paquet telecharge.

La cle privee ne doit jamais etre dans ce depot.
"""
import argparse
import hashlib
import json
import pathlib
import re
import subprocess
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
META = ("id", "name", "version", "author", "category", "icon", "description", "minFirmware", "page",
        "requires", "permissions", "settings")


def check(p, path):
    errs = []
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,22}", p.get("id", "")):
        errs.append("id : minuscules, chiffres, tirets, 23 caracteres au plus")
    if path.stem != p.get("id"):
        errs.append("le nom du fichier doit etre <id>.json")
    for k in ("name", "version", "author", "description"):
        if not isinstance(p.get(k), str) or not p[k]:
            errs.append(k + " manquant")
    hosts = set(p.get("permissions", {}).get("internet", []))
    for key, m in (p.get("models") or {}).items():
        h = (m[0] if isinstance(m, list) else m).get("http", {})
        base = h.get("base")
        if base:
            host = re.sub(r"^https://", "", base).split("/")[0].split(":")[0]
            if not base.startswith("https://") or host not in hosts:
                errs.append("%s : %s absent de permissions.internet (HTTPS attendu)" % (key, base))
        for u in h.get("poll", []):
            if len(u) >= 320:
                errs.append("%s : URL de releve trop longue (319 au plus)" % key)
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", required=True, help="cle privee ECDSA P-256 (PEM), hors du depot")
    a = ap.parse_args()
    entries, bad = [], False
    for f in sorted((ROOT / "packages").glob("*.json")):
        raw = f.read_bytes()
        p = json.loads(raw)
        errs = check(p, f)
        if errs:
            bad = True
            print("%s :\n  - %s" % (f.name, "\n  - ".join(errs)))
            continue
        e = {k: p[k] for k in META if k in p}
        e["file"] = "packages/" + f.name
        e["sha256"] = hashlib.sha256(raw).hexdigest()
        e["size"] = len(raw)
        entries.append(e)
        print("%-12s %-8s %6d octets" % (p["id"], p["version"], len(raw)))
    if bad:
        sys.exit("Index non ecrit : corriger les paquets ci-dessus")
    idx = ROOT / "index.json"
    # Octets exacts (LF) : ce qui est signe doit etre ce que GitHub sert (.gitattributes : -text)
    idx.write_bytes((json.dumps({"format": 1, "packages": entries}, ensure_ascii=False, indent=1) + "\n").encode("utf-8"))
    subprocess.run(["openssl", "dgst", "-sha256", "-sign", a.key, "-out", str(ROOT / "index.json.sig"), str(idx)], check=True)
    print("index.json et index.json.sig ecrits (%d paquets)" % len(entries))


if __name__ == "__main__":
    main()
