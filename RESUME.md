# 0xfay-lab-verified — RESUME (pass-4 selesai 2026-12-11)

Baca file ini dulu saat melanjutkan. Tidak perlu baca ulang history.

## Status saat dibekukan

| Kategori | Jumlah |
|---|---|
| **LAB-VERIFIED** | **32** (8 RCE `uid=33` + 12 privesc/takeover/install + 9 file-read/LFI/info-disclosure + 3 lain) |
| BLOCKED-POC-MISMATCH | 1 (CVE-2025-1639) |
| BLOCKED-NO-PATH | 1 (CVE-2025-5961) |
| BLOCKED-PRECONDITION | 1 (CVE-2026-15981 — butuh SP/IdP lengkap) |
| ENGINE-CORRECT-NOT-VULN | 4 (11972, 10124, 54262, 10818) |
| **REVIEW sisa** | **0** — 33/33 diputuskan 2026-12-11 |

- Sumber kebenaran: `work/LAB-VERIFIED-ADDITIONS.jsonl` (39 entri) + `REPORT.md`.
- Semua 33 CVE REVIEW (pass-2/3/4) **sudah diputuskan** — 0 menggantung (2026-12-11).
- Lab dibersihkan: 0 container `active`, 0 volume, `work/labs/active/plugin` + `theme` dihapus
  (mencegah bug #41: sisa plugin CVE lama ikut ter-seed sebagai plugin aktif).

## Lingkungan (wajib dipakai lagi)

- Docker: `SUDO_ASKPASS=/home/fayrieren/.config/sudo-askpass` + `sudo -A`. Jangan hardcode password.
- Lab serial: satu compose project `active`, port **8095**, helper `work/labs/verify_cve.py`
  (`up(port, slug, theme=None)` → `wait_ready()` → `seed()` (otomatis `fix_perms()`)).
- Rebuild lab per CVE: `down()` → `sudo rm -rf active` → `mkdir` → `copytree plugins/<CVE>/<slug> active/plugin` → `up` → `wait_ready` → `seed`.
- Verifikasi SELALU cek string `ACTIVATED <slug>/<main>.php` di output seed milik CVE yang diuji.
- Path absolut `/home/fayrieren/...` (jangan `~`, jangan simpan aset di `/tmp`).
- Permalink lab = plain → REST wajib `?rest_route=/<ns>/<path>`, bukan `/wp-json/`.
- Admin lab: `admin` / `adminpass`.

## Yang belum dikerjakan (residual — urut dari paling bernilai)

1. **8.751 dump CVE belum dibaca** — pool CVE terbesar yang belum disentuh sama sekali.
2. **REVIEW pass-2 yang belum naik ke pass-3** — cek `work/LAB-EVIDENCE-PASS2.jsonl` vs
   `LAB-VERIFIED-ADDITIONS.jsonl`; yang belum ada entri = belum diverifikasi objektif.
3. **84 no_slug** — plugin tanpa slug di WP.org (premium/closed). Jalur: cari zip di sumber lain
   (vendor, mirror, arsip trunk) lalu copytree manual seperti pola 6460/0235/36842.
4. **2 entri emulasi** (CVE-2025-3604, CVE-2024-10924) — jika nanti menemukan rilis asli yang rentan,
   ulangi tanpa emulasi supaya naik ke bukti penuh.
5. **Varian hostile** (WAF/hostile lab) belum dibuat untuk CVE yang sudah LAB-VERIFIED.
6. `disk_shell_proof` di `verify_cve.py` belum diperluas ke seluruh `wp-content/` (bug #47 baru dicatat, belum dipatch).
7. 9 stub `[STUB-NO-SOURCE]` (1306, 23922, 25101, 31033, 32682, 39601, 47646, 49029, 5287) menunggu source.

## Pola verifikasi (jangan dilanggar)

- Admin takeover = Set-Cookie `wordpress_logged_in_*` valid + `wp-admin/index.php` 200 "Dashboard" + user baru di DB.
- LFI = file kendali-penuh buatan sendiri terbaca. Upload = file di disk + GET `uid=`.
- Privesc/restore = state DB berubah. String "success" dari engine TIDAK pernah jadi bukti.
- WP.org sering menghapus rilis rentan → emulasi patch-off boleh, wajib ditandai di jsonl.

## Log pelajaran

- `REPORT.md` (§ angka akhir + tabel entri baru + tabel bug harness #42–#47)
- `/home/fayrieren/.omp/knowledge/2026-12-09-lab-pass34.md`
- `brain.md` entri 0xfay-lab-verified (paling atas) + §bug harness pass-3/4

## Pass-4 (2026-12-11) — REVIEW tuntas

Tiga CVE yang tadinya REVIEW diputuskan dengan bukti objektif:

1. **CVE-2026-18366** (events-manager < 7.4.1) — LAB-VERIFIED. Unauth
   `POST /?rest_route=/wp/v2/users/{id}` `{"password","roles":["administrator"]}` bila `{id}`
   = ID post CPT `event` → `roles=["administrator"]` di DB, 3/3. Kontrol negatif:
   user tanpa event post → 401 `rest_cannot_edit_roles`, role tetap subscriber.
   Lab: user dibuat lewat `$wpdb->insert` dengan ID = ID event post (guest-booking collision).
2. **CVE-2026-96451** (ultimate-member 2.13.1) — LAB-VERIFIED. Sesi subscriber →
   `POST /um-download/4/lab_file/3/<nonce>/` + `_um_account_tab=general` → email author
   berubah → reset password ke mailbox attacker → `wp_check_password(author)=yes`.
   **Catatan lab wajib:** `redirect_canonical` harus dimatikan; `permalink_base='user_id'`;
   `account_status='approved'`; `banned_capabilities=[]` (kalau tidak, modul secure UM
   mem-ban admin); halaman `/account/` harus dibuka sekali agar `um_account_secure_fields`
   terisi; nonce harus dibuat dalam sesi sub1.
3. **CVE-2024-9698** (crafthemes-demo-import ≤3.3) — LAB-VERIFIED (post-auth, cap `import`).
   `admin-ajax action=CT_CTDI_import_demo_data` + `$_FILES[...].php` → `uploads/<Y>/<M>/x*.php`
   → `uid=33(www-data)`. **Catatan lab:** `uploads/` harus milik `www-data` dan transient
   `CT_CTDI_importer_data` harus dihapus antar run (kalau tidak, upload dilewati).

Dua yang **tidak** bisa jadi VULN di lab (dan itu verdict yang benar):
- `CVE-2026-10818` — butuh WPForms **Pro**; lab punya Lite → `finalize rejected (400)`.
- `CVE-2026-15981` — butuh alur SP/IdP penuh (metadata upload, RelayState binding, cert
  per-tenant). Tiga varian (forged/empty/garbage) memberi 302 **identik** → tak ada
  diferensial. Status: BLOCKED-PRECONDITION, **bukan** klaim PATCHED.
