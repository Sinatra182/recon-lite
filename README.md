# recon_lite — Passive Bug-Bounty Recon Helper

Alat bantu **recon pasif & legal** untuk program bug bounty resmi.
Hanya enumerasi aset lewat **Certificate Transparency log (crt.sh)** + resolusi
DNS. **Tidak ada exploit, tidak ada port-scan, tidak ada traffic aktif ke target.**

## Kenapa ini aman & etis
- Hanya domain yang **kamu punya izin** (scope program resmi) yang boleh dimasukkan.
- Read-only: tidak mengirim payload, tidak memodifikasi apa pun di target.
- Rate-limit longgar ke crt.sh (jasmani, bukan spam).
- Banner peringatan muncul tiap jalan — mengingatkan batas etis.

## Instalasi
Tidak butuh pip. Cukup Python 3 + `getent` (standar di Linux/macOS).
```bash
python3 recon_lite.py --help
```

## Pakai
```bash
# satu domain
python3 recon_lite.py --domain aave.com --out data/

# banyak domain (1 per baris, baris # = komentar)
python3 recon_lite.py --targets targets.txt --out data/

# lihat aset BARU vs run sebelumnya
python3 recon_lite.py --domain aave.com --out data/ --diff data/recon.state.json
```

Output:
- `recon.state.json` — semua aset (buat diff antar run)
- `recon.csv` — domain, subdomain, IP (buat inventaris)
- `recon_summary.json` — ringkas tanpa IP (aman dipublish)

## Pipeline yang disarankan
1. Recon pasif (tool ini) → dapat daftar aset.
2. Triage manual (mana yang menarik, false-positive?).
3. **Testing aktif / exploit = tangan manusia**, sesuai izin program. Tool ini
   berhenti di tahap (1).

## Disclaimer
Pengguna bertanggung jawab mematuhi **Terms of Service** tiap program bug bounty
dan hanya menguji aset dalam scope resmi. Tool ini disediakan "as-is" tanpa
jaminan; penyalahgunaan di luar wewenang adalah di luar tanggung jawab penulis.

## License
MIT — bebas dipakai & dimodifikasi.
