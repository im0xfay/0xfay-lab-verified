      ___     __            
     / _ \   / _|_ _ _   _  
    | | | | |  _| | | | | |
    | |_| | | | | |_| |_| |
     \___/  |_|  \__, |\__, |
                  |___/ |___/

# 0xfay — Lab-Verified CVE PoC Audit

Audit jujur terhadap 164 PoC CVE pihak ketiga: mana yang benar-benar mencapai
outcome terkontrol di lab, mana yang tidak, dan kenapa.

**Tidak ada klaim tanpa bukti.** Setiap verdict punya jejak di `work/LAB-VERIFIED-ADDITIONS.jsonl`:
`uid=33(www-data)`, perubahan state DB (`roles`/`user_pass`/option), atau file kendali-penuh
yang terbaca. Status HTTP 200 tidak pernah dipakai sebagai bukti.

## Angka akhir (2026-12-11)

| Kategori | Jumlah |
|---|---|
| **LAB-VERIFIED** | **32** |
| BLOCKED-PRECONDITION | 1 |
| BLOCKED-POC-MISMATCH | 1 |
| BLOCKED-NO-PATH | 1 |
| ENGINE-CORRECT-NOT-VULN | 4 |
| REVIEW menggantung | **0** |

Dari 164 CVE, 40 bisa di-lab; 124 tidak (plugin premium / tanpa slug / non-WordPress).
Itu batas struktural, bukan kegagalan alat.

## Mulai dari sini: satu folder per CVE

👉 **[`cves/`](cves/README.md)** — daftar semua CVE, tiap CVE punya README sendiri
berisi status, kelas bug, bukti, prasyarat, dan cara reproduksi.

Regenerate halaman: `python3 tools/gen_cve_pages.py`

## Isi repo

```
cves/<CVE>/README.md               satu halaman per CVE (39 entri)
REPORT.md                          laporan penuh (angka + bukti + bug harness)
RESUME.md                          ringkasan status + catatan lab pass-4
INDEX.json                         164 entri (cve, tier, lab_verified)
MASTER-INDEX.json                  agregat per-sumber
CLASSES.json                       klasifikasi per kelas bug
work/LAB-VERIFIED-ADDITIONS.jsonl  sumber kebenaran (40 baris)
work/LAB-EVIDENCE*.json(l)         bukti mentah per pass
work/TOOL-BUGS.md                  bug harness yang ditemukan & dipatch (#37-#50)
tools/                             harness lab (verify_cve, engine_runner, probe per-CVE)
```

## Cara pakai harness

```bash
cd tools
python3 - <<'EOF'
import sys; sys.path.insert(0, '.')
import verify_cve as V
V.down()
# rebuild lab untuk satu CVE (plugin harus ada di work/labs/plugins/<CVE>/<slug>)
# V.up(8095, "<slug>"); V.wait_ready(8095); V.seed(8095, "<slug>")
EOF
```

Signature penting: `up(port, slug)`, `wait_ready(port)`, `seed(port, slug)` — semuanya
butuh argumen eksplisit. `down()` membersihkan compose project.

## Aturan verifikasi yang dipakai

1. **Outcome, bukan trigger.** RCE harus menghasilkan `uid=`; privesc harus mengubah role
   di DB; LFI harus membaca file yang kita buat sendiri.
2. **Kontrol negatif.** Setiap klaim butuh request non-trigger yang memberi hasil berbeda
   (404/401/invariant), plus marker unik.
3. **Bukti sistem.** `wp_check_password()`, `WP_User->roles`, `find` di disk, cookie yang
   divalidasi server-side — bukan pesan "success" dari engine.
4. **Verdict bukan-vuln juga hasil.** Kalau engine jalan tapi tidak ada bukti, tag-nya
   `REVIEW`/`ENGINE-CORRECT-NOT-VULN`, bukan "verified".

## Kredit & asal data

Repo ini **audit**, bukan klaim authorship atas PoC orang lain. Data yang diaudit berasal
dari dua repo PoC publik pihak ketiga (167 direktori CVE 2020–2026, dan 8.777 CVE berformat
ported harness). Identitas pemilik sumber tidak dicantumkan di sini atas permintaan;
karya mereka tetap milik mereka masing-masing.

File sumber pihak ketiga **tidak** disertakan di repo ini. Yang ada hanya hasil audit,
evidence, dan harness milik 0xfay. Semua nama/banner pihak ketiga di evidence sudah
dinetralkan menjadi `[engine banner stripped]`.

## Lisensi

Hasil audit & harness: lihat `LICENSE`. Karya pihak ketiga tetap milik pemiliknya
masing-masing dan tidak didistribusikan ulang di sini.
