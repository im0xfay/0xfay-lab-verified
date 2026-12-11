# TRIAGE — sisa CVE REVIEW (pass-4, 2026-12-10)

Sumber: `work/LAB-EVIDENCE-PASS2.jsonl` + `work/LAB-EVIDENCE-PASS3.jsonl` vs
`work/LAB-VERIFIED-ADDITIONS.jsonl`. Yang belum punya keputusan = 12 CVE.

## A. Sudah diputuskan sebelum sesi ini (tidak butuh lab)

| CVE | Verdict | Alasan terukur |
|---|---|---|
| CVE-2024-11972-PoC | ENGINE-CORRECT-NOT-VULN | Plugin repo = 1.9.0 > 1.8.8; endpoint ada tapi patched |
| CVE-2025-1639 | BLOCKED-POC-MISMATCH | handler `install_elementor_plugin_handler()` tidak ada di 1.6.0 |
| CVE-2025-5961 | BLOCKED-NO-PATH | audit 0.9.115: semua handler dijaga capability |
| CVE-2026-3891 | BLOCKED-NO-SOURCE | `pix-for-woocommerce` 404 di WP.org API, 404 trunk, 404 zip; tidak ada di repo lokal. Bukan kegagalan lab. |

## B. Aset berhasil dilengkapi sesi ini (versi rentan)

| CVE | Plugin | Versi dipasang | Rentan menurut |
|---|---|---|---|
| CVE-2024-10124-Poc | vayu-blocks | **1.1.1** | `tp_install()` tanpa capability ≤1.1.1 |
| CVE-2024-54262 | import-export-for-woocommerce | **1.6.2** | NVD: `through <= 1.6.2` (engine cek `<=1.5` = BUG) |
| CVE-2024-6366-PoC | profile-builder | **3.11.7** | `before 3.11.8` |
| CVE-2024-9047-Exploit | wp-file-upload | **4.24.11** | `≤4.24.11` (prasyarat PHP ≤7.4 — lab PHP 8.2) |
| CVE-2024-9593-Exploit | time-clock | **1.2.2** | `≤1.2.2` |
| CVE-2025-9286 | appy-pie-connect-for-woocommerce | **1.1.2** | `≤1.1.2` |
| CVE-2026-15981 | miniorange-saml-20-single-sign-on | 5.4.4 | `≤5.4.4` |
| CVE-2026-18366 | events-manager | **7.4.0.1** | `<7.4.1` (stub 1.0 lama = plugin salah, diganti) |
| CVE-2026-96451 | ultimate-member | 2.13.1 | `through 2.13.1` |
| CVE-2026-10818 | wpforms-lite | 1.10.1.1 | CVE menunjuk **WPForms Pro** — lite ≠ pro |

## C. Hasil pass-4 (engine + state-diff + disk scan)

| CVE | Verdict pass-4 | Catatan |
|---|---|---|
| CVE-2024-10124-Poc | REVIEW2 | engine cetak "successfully uploaded and activated" + JSON error; state TIDAK berubah → false positive |
| CVE-2024-54262 | ENGINE-NOT-VULN | **engine bug**: `float("1.6.2") <= 1.5` → versi rentan dinyatakan aman |
| CVE-2024-6366-PoC | REVIEW2 | upload .php ditolak (ekstensi), .png gagal `move_uploaded_file` (artefak perms lab) |
| CVE-2024-9047-Exploit | NO_MAIN_FILE → **fixed** | BUG #51: header `/*Plugin Name:` tidak match regex lama |
| CVE-2024-9593-Exploit | REVIEW2 | engine klaim vulnerable+200; perlu bukti `call_user_func` nyata |
| CVE-2025-9286 | REVIEW2 | engine dapat homepage HTML; route `?rest_route=/wc/v3/customer/reset_password` belum diuji langsung |
| CVE-2026-10818 | ENGINE-NOT-VULN | lite menolak .php (HTTP 400) — varian Pro tak tersedia |
| CVE-2026-15981 | ENGINE-NOT-VULN | versi 5.4.4 terdeteksi, metode aktif `bypass_based`/`auth_check` gagal konfirmasi |
| CVE-2026-18366 | REVIEW2 | engine jalan; `PE fail no colliding user/post id` (butuh ID collision) |
| CVE-2026-96451 | ENGINE-NOT-VULN | versi 2.13.1 terdeteksi; `id_manipulation`/`access_check` tanpa sinyal |

## D. Sink yang sudah dibaca di source (untuk probe manual)

- **CVE-2024-9593**: `includes/admin/ajax_functions_admin.php:58` `etimeclockwp_load_function_callback()`
  → `call_user_func(sanitize_text_field($_POST['function']))`, terdaftar
  `wp_ajax_nopriv_etimeclockwp_load_function` (baris 70). Unauthenticated.
- **CVE-2024-6366**: `front-end/default-fields/upload/upload_helper_functions.php:23`
  membuat `WP_User(0,'frontend_uploader')` dengan `upload_files`+`edit_posts` saat
  `action=upload-attachment & wppb_upload=true` → melewati capability async-upload.
  Prefilter tipe di `wppb_upload_file_type()` hanya membatasi bila `meta_name` cocok
  dengan field terdaftar; tanpa itu `.php` tetap ditolak oleh mime-check WP.
- **CVE-2025-9286**: `connect-woocommerce-rest-api.php:179` route `wc/v3/customer/reset_password`
  `permission_callback => __return_true`, handler `reset_user_password()` → `wp_set_password()`.
