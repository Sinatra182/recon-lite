#!/usr/bin/env python3
"""
recon_lite — Passive Bug-Bounty Recon Helper (READ-ONLY)
=======================================================

Alat bantu recon PASIF & LEGAL untuk program bug bounty resmi.
HANYA melakukan enumerasi aset lewat Certificate Transparency log (crt.sh)
+ resolusi DNS. TIDAK melakukan exploit, TIDAK melakukan port-scan,
TIDAK memukul target secara aktif.

Cocok buat:
  - membuat inventaris aset (subdomain) sebelum triage manual
  - melihat aset BARU antar run (diff)
  - belajar struktur target secara transparan

PRINSIP KEAMANAN (jangan dilanggar):
  - Hanya masukkan domain yang SUDAH punya program bug bounty resmi &
    kamu punya izin (scope). Jangan recon domain sembarangan.
  - Ini BUKAN tool exploit. Tidak ada payload, tidak ada mutasi.
  - Rate-limit sudah dibuat longgar. Jangan di-spam ke crt.sh.
  - Cek terms of service program sebelum lanjut ke testing aktif.

Usage:
  python3 recon_lite.py --targets targets.txt --out data/
  python3 recon_lite.py --domain example.com            # satu domain
  python3 recon_lite.py --domain aave.com --diff data/aave.state.json

Author: Sylvia Bank (divisi income non-trading, riset)
License: MIT — bebas dipakai & dimodifikasi, tanggung jawab ada di pengguna.
"""

import argparse
import csv
import json
import os
import ssl
import subprocess
import sys
import time
import urllib.parse
import urllib.request
from collections import defaultdict

HTTP_TIMEOUT = 60          # crt.sh lambat (~14s) — jangan di bawah 30
RETRY = 4
RETRY_BACKOFF = 8
RATE_LIMIT_SLEEP = 4       # kasih napas ke crt.sh

SSL_CTX = ssl.create_default_context()
SSL_CTX.check_hostname = False
SSL_CTX.verify_mode = ssl.CERT_NONE


def banner():
    print("=" * 64)
    print(" recon_lite — PASSIVE recon ONLY (CT log + DNS). No exploit.")
    print(" Domain = scope program resmi yg KAMU punya izin. Bukan sembarangan.")
    print("=" * 64)


def fetch_crt_domains(domain):
    """Ambil daftar subdomain dari crt.sh (Certificate Transparency)."""
    q = urllib.parse.quote("%." + domain)
    url = f"https://crt.sh/?q={q}&output=json"
    last_err = None
    for attempt in range(1, RETRY + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "recon_lite/1.0"})
            with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT, context=SSL_CTX) as r:
                data = json.loads(r.read().decode("utf-8", "replace"))
            out = set()
            for row in data:
                name = (row.get("name_value") or "").lower()
                for part in name.split("\n"):
                    part = part.strip().strip("*.")
                    # buang email SAN (mengandung @) & entry kosong
                    if part and "@" not in part and "." in part:
                        out.add(part)
            return sorted(out)
        except Exception as e:  # noqa: BLE001
            last_err = e
            if attempt < RETRY:
                time.sleep(RETRY_BACKOFF * attempt)
    print(f"  ! crt.sh gagal untuk {domain}: {last_err}", file=sys.stderr)
    return []


def resolve(host):
    """DNS A/AAAA resolve ringan (read-only, tidak memukul target)."""
    try:
        out = subprocess.run(
            ["getent", "hosts", host], capture_output=True, text=True, timeout=10
        )
        if out.returncode == 0 and out.stdout.strip():
            return out.stdout.split()[0]
    except Exception:  # noqa: BLE001
        pass
    return None


def load_targets_file(path):
    targets = []
    with open(path, "r", encoding="utf-8") as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#"):
                targets.append(line)
    return targets


def run(targets, out_dir, diff_state=None):
    os.makedirs(out_dir, exist_ok=True)
    summary = {}
    all_prev = set()
    if diff_state and os.path.exists(diff_state):
        with open(diff_state, "r", encoding="utf-8") as f:
            all_prev = set(json.load(f).get("_all", []))

    for dom in targets:
        print(f"[*] {dom} ...")
        subs = fetch_crt_domains(dom)
        resolved = {}
        for s in subs:
            ip = resolve(s)
            if ip:
                resolved[s] = ip
        new_ones = sorted(set(subs) - all_prev)
        summary[dom] = {
            "total": len(subs),
            "resolved": len(resolved),
            "new": new_ones,
            "resolved_map": resolved,
        }
        print(f"    subdomain={len(subs)} resolved={len(resolved)} new={len(new_ones)}")
        time.sleep(RATE_LIMIT_SLEEP)

    # tulis state + csv + json ringkas
    flat = {dom: set(v["resolved_map"].keys()) for dom, v in summary.items()}
    all_now = set().union(*flat.values()) if flat else set()
    state = {"_all": sorted(all_now)}
    state_path = os.path.join(out_dir, "recon.state.json")
    with open(state_path, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2)

    csv_path = os.path.join(out_dir, "recon.csv")
    with open(csv_path, "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["domain", "subdomain", "resolved_ip"])
        for dom, v in summary.items():
            for sub, ip in v["resolved_map"].items():
                w.writerow([dom, sub, ip])

    # ringkas tanpa IP (aman dipublish)
    public = {dom: {"total": v["total"], "resolved": v["resolved"], "new": v["new"]}
              for dom, v in summary.items()}
    with open(os.path.join(out_dir, "recon_summary.json"), "w", encoding="utf-8") as f:
        json.dump(public, f, indent=2)

    print(f"\n[+] State  : {state_path}")
    print(f"[+] CSV    : {csv_path}")
    print(f"[+] Summary: {os.path.join(out_dir, 'recon_summary.json')}")
    return public


def main():
    ap = argparse.ArgumentParser(description="Passive bug-bounty recon helper (CT log + DNS).")
    ap.add_argument("--targets", help="file berisi daftar domain (1 per baris)")
    ap.add_argument("--domain", help="satu domain")
    ap.add_argument("--out", default="data/recon_lite", help="folder output")
    ap.add_argument("--diff", help="path state sebelumnya utk lihat aset baru")
    args = ap.parse_args()

    banner()
    if not args.targets and not args.domain:
        ap.error("kasih --targets <file> atau --domain <domain>")
    targets = []
    if args.domain:
        targets.append(args.domain)
    if args.targets:
        targets += load_targets_file(args.targets)

    run(targets, args.out, args.diff)


if __name__ == "__main__":
    main()
