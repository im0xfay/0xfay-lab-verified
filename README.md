<!-- muzan:head -->
<div align="center">

<a href="https://github.com/im0xfay/0xfay-lab-verified">
<img src="https://capsule-render.vercel.app/api?type=waving&color=0:0a0007,50:6A0572,100:2b0a3e&height=160&width=1200&section=header&text=0xfay-lab-verified&fontSize=44&fontColor=C084FC&fontAlignY=38&desc=0xfay%20lab-verified%20CVE%20PoC%20audit%20%C2%B7%2032%20verified%2C%20evidence-backed%2C%20no%20false%20claims&descAlignY=62&descSize=16" alt="0xfay-lab-verified"/>
</a>

[![type](https://readme-typing-svg.demolab.com?font=JetBrains+Mono&weight=500&size=15&duration=2400&pause=1200&color=B48EAD&center=true&vCenter=true&width=920&height=38&lines=root%20cause%20first%20%C2%B7%20prove%20it%20in%20the%20lab%20%C2%B7%20report%20the%20negative%20honestly)](#)

[![status](https://img.shields.io/badge/status-lab--verified-A855F7?style=flat-square&labelColor=0a0007)](#) [![author](https://img.shields.io/badge/author-im0xfay-0a0007?style=flat-square&labelColor=6A0572)](https://github.com/im0xfay)

<img src="https://capsule-render.vercel.app/api?type=rect&color=0:0a0007,50:6A0572,100:0a0007&height=3&width=1000"/>

</div>
<!-- /muzan:head -->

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

---

---

<!-- muzan:foot -->
<div align="center">

<a href="https://github.com/im0xfay"><img src="https://capsule-render.vercel.app/api?type=waving&color=0:2b0a3e,50:6A0572,100:0a0007&height=105&width=1200&section=footer&text=%F0%9F%8E%B4%20%E2%80%A2%20im0xfay&fontSize=25&fontColor=C084FC&fontAlignY=62" alt="footer"/></a>

<sub>All research is conducted under authorisation — own systems, isolated labs, or written engagement scope. Published tooling is for authorised security testing only.</sub>

</div>
<!-- /muzan:foot -->
