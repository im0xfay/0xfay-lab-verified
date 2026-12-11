# TOOL-BUGS — harness lab 0xfay-lab-verified

## BUG #37 — `wp_install()` di CLI menyimpan siteurl dengan suffix `/var/www/html` (FATAL, 2026-12-09)

Gejala: login admin sukses (cookie ada), tapi setiap GET ke `wp-admin/admin.php?page=X` me-redirect ke
`http://host:PORT/var/www/html/wp-login.php/...` dan berakhir di homepage (`<title>Blog</title>`).
Akibat: halaman admin plugin tidak pernah dirender → nonce tidak tercetak → semua CVE yang butuh
"ambil nonce dari halaman admin, lalu POST AJAX" terlihat GAGAL padahal tidak dicoba.

Akar: `wp_install()` memakai `$_SERVER['REQUEST_URI']` untuk menghitung `siteurl`. Di PHP CLI,
`REQUEST_URI` kosong, jadi fallback menempelkan path script → `http://host/var/www/html`.
Setelah itu `wp_login_url()` dan redirect admin memakai base itu.

Perbaikan (WAJIB di setiap seed script):
```php
$_SERVER['HTTP_HOST']   = '127.0.0.1:PORT';
$_SERVER['REQUEST_URI'] = '/';        // <-- ini yang hilang
$_SERVER['SCRIPT_NAME'] = '/index.php';
```
Atau sesudah `wp_install()`: `update_option('siteurl','http://host:PORT'); update_option('home','...')`.

Dampak ke CVE yang SUDAH diverifikasi: tidak ada yang salah — 56249/9698/6058/10041 menulis file langsung
(tak lewat redirect), 30911/30485 memakai alur yang tak tersentuh siteurl. Tapi semua REVIEW yang
bergantung pada halaman admin patut diulang dengan fix ini.

## BUG #38 — WP soft-404 membalas homepage 200 untuk path file yang belum ada (2026-12-09)

`GET /wp-content/tnc-toolbox-config/cpanel-api-key` saat file belum ada → Apache meneruskan ke
`index.php` → **200 + HTML homepage**. Engine yang menilai "status 200 = file ada" akan false-positive;
engine yang menilai "HTML = gagal" akan false-negative. Orakel yang benar: bandingkan body dengan
baseline path mustahil (`/wp-content/tnc-toolbox-config/__nope__`), dan cek `Content-Type`/panjang.

## BUG #48 - lab rebuild tanpa `rm -rf active` menyisakan plugin CVE lama (FATAL, 2026-12-11)
Gejala: setelah `V.up(8095,"events-manager")` lalu `V.seed(8095,"events-manager")`, output seed
`ACTIVATED events-manager/ultimate-member.php` — file `ultimate-member.php` dari CVE sebelumnya.
Akibat: plugin yang diuji tidak pernah aktif; setiap verdict lab salah.
Akar: `up()` hanya menulis compose + `docker compose up`, tidak membersihkan `active/plugin`.
Perbaikan (wajib): `down()` -> `rm -rf active` -> `mkdir` -> `copytree(plugins/<CVE>/<slug>, active/plugin)`
-> `up()` -> `wait_ready(port)` -> `seed(port,slug)`.

## BUG #49 - `verify_cve.sudo()` tidak menerima `input=` (2026-12-11)
`sudo(*a, cwd=ACTIVE, timeout=180)` — tidak ada parameter `input`, jadi PHP heredoc harus lewat
`subprocess.run([...], input=code)`. Kalau tidak: `TypeError: sudo() got an unexpected keyword argument 'input'`.

## BUG #50 - signature helper berubah: `wait_ready(port)`, `seed(port,slug)` (2026-12-11)
Memanggil tanpa argumen crash. Ini benar (port/slug eksplisit), tapi RESUME lama tidak mencatatnya.
