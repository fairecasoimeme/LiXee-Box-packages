#!/usr/bin/env python3
"""Construit et signe le catalogue de paquets LiXee-Box.

    python tools/build_index.py --key <cle_privee.pem>

Lit packages/*.json (sources), verifie chaque paquet et ecrit :
  - dist/<id>-<version>.json : copie figee du paquet (une nouvelle version a
    une nouvelle adresse : jamais de copie perimee en cache) ;
  - catalog.json : {"format":2, "index":"<texte de l'index>", "sig":"<base64>"},
    un seul fichier pour que l'index et sa signature ne se desaccordent jamais
    dans le cache du CDN. La signature (ECDSA P-256 / SHA-256, DER) porte sur
    les octets UTF-8 du texte de l'index ; l'index donne le SHA-256 de chaque
    paquet de dist/.

La box verifie la signature avec la cle publique de son firmware, puis
l'empreinte de chaque paquet telecharge. La cle privee ne doit jamais etre
dans ce depot.
"""
import argparse
import base64
import hashlib
import json
import pathlib
import re
import subprocess
import sys
import tempfile

ROOT = pathlib.Path(__file__).resolve().parent.parent
META = ("id", "name", "version", "author", "category", "icon", "description", "minFirmware", "page",
        "requires", "permissions", "settings")


def check(p, path):
    errs = []
    if not re.fullmatch(r"[a-z][a-z0-9-]{0,22}", p.get("id", "")):
        errs.append("id : minuscules, chiffres, tirets, 23 caracteres au plus")
    if path.stem != p.get("id"):
        errs.append("le nom du fichier doit etre <id>.json")
    if not re.fullmatch(r"\d+(\.\d+){0,2}", p.get("version", "")):
        errs.append("version : 1.2.3 attendu")
    for k in ("name", "author", "description"):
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
    if len(path.read_bytes()) > 48 * 1024:
        errs.append("paquet de plus de 48 Ko")
    return errs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--key", required=True, help="cle privee ECDSA P-256 (PEM), hors du depot")
    a = ap.parse_args()
    dist = ROOT / "dist"
    dist.mkdir(exist_ok=True)
    entries, bad = [], False
    for f in sorted((ROOT / "packages").glob("*.json")):
        raw = f.read_bytes().replace(b"\r\n", b"\n")
        p = json.loads(raw)
        errs = check(p, f)
        if errs:
            bad = True
            print("%s :\n  - %s" % (f.name, "\n  - ".join(errs)))
            continue
        out = dist / ("%s-%s.json" % (p["id"], p["version"]))
        if out.exists() and out.read_bytes() != raw:
            bad = True
            print("%s : la version %s est deja publiee avec un autre contenu : augmenter la version" % (f.name, p["version"]))
            continue
        out.write_bytes(raw)
        e = {k: p[k] for k in META if k in p}
        e["file"] = "dist/" + out.name
        e["sha256"] = hashlib.sha256(raw).hexdigest()
        e["size"] = len(raw)
        entries.append(e)
        print("%-12s %-8s %6d octets" % (p["id"], p["version"], len(raw)))
    if bad:
        sys.exit("Catalogue non ecrit : corriger les paquets ci-dessus")
    index = json.dumps({"format": 2, "packages": entries}, ensure_ascii=False, indent=1)
    with tempfile.TemporaryDirectory() as td:
        src = pathlib.Path(td) / "index"
        src.write_bytes(index.encode("utf-8"))
        sig = pathlib.Path(td) / "sig"
        subprocess.run(["openssl", "dgst", "-sha256", "-sign", a.key, "-out", str(sig), str(src)], check=True)
        sig64 = base64.b64encode(sig.read_bytes()).decode()
    cat = {"format": 2, "index": index, "sig": sig64}
    (ROOT / "catalog.json").write_bytes((json.dumps(cat, ensure_ascii=False) + "\n").encode("utf-8"))
    for old in ("index.json", "index.json.sig"):
        (ROOT / old).unlink(missing_ok=True)
    print("catalog.json ecrit (%d paquets)" % len(entries))


if __name__ == "__main__":
    main()
