#!/usr/bin/env python3
"""Lab generik: satu plugin + deps opsional, seed WP, jalankan callback.
Dipakai untuk membuktikan CVE tipe "install/activate plugin" dan "write file".

Pakai:
  python3 lab.py --plugin <dir> --slug <slug> [--dep <dir> --dep-slug <slug>]
                 --prove <mode> [--admin]
mode prove: install:<slug>   -> uji action yang meng-install plugin
            file:<path>      -> cek file di disk setelah aksi
"""
import argparse, http.cookiejar, json, os, re, shutil, subprocess, sys, time
import urllib.error, urllib.parse, urllib.request

LABS = os.path.dirname(os.path.abspath(__file__))
ACTIVE = os.path.join(LABS, "active")
PORT = 8095
BASE = f"http://127.0.0.1:{PORT}"
SUDO_ENV = dict(os.environ, SUDO_ASKPASS="/home/fayrieren/.config/sudo-askpass")

COMPOSE = """services:
  db:
    image: mariadb:11
    environment: {{MARIADB_ROOT_PASSWORD: rootpw, MARIADB_DATABASE: wordpress}}
    volumes: [db:/var/lib/mysql]
  wp:
    image: wordpress:6.7-php8.2-apache
    depends_on: [db]
    ports: ["{port}:80"]
    environment:
      WORDPRESS_CONFIG_EXTRA: |
        ini_set('display_errors', 0);
        define('WP_DEBUG_DISPLAY', false);
      WORDPRESS_DB_HOST: db
      WORDPRESS_DB_USER: root
      WORDPRESS_DB_PASSWORD: rootpw
      WORDPRESS_DB_NAME: wordpress
    volumes:
{vols}
  cli:
    image: wordpress:cli-php8.2
    depends_on: [wp]
    user: "33:33"
    environment: {{WORDPRESS_DB_HOST: db, WORDPRESS_DB_USER: root, WORDPRESS_DB_PASSWORD: rootpw, WORDPRESS_DB_NAME: wordpress}}
    volumes:
{vols}
    entrypoint: ["sleep","infinity"]
volumes:
  db: {{}}
"""


def sh(*a, cwd=ACTIVE, timeout=300, inp=None):
    return subprocess.run(["sudo", "-A", *a], env=SUDO_ENV, cwd=cwd,
                          input=inp, capture_output=True, text=True, timeout=timeout)


def down():
    sh("docker", "compose", "down", "-v", timeout=120)


def build(plugin_dir, slug, dep_dir=None, dep_slug=None):
    down()
    if os.path.isdir(ACTIVE):
        subprocess.run(["sudo", "-A", "rm", "-rf", ACTIVE], env=SUDO_ENV, timeout=120)
    os.makedirs(ACTIVE)
    shutil.copytree(plugin_dir, os.path.join(ACTIVE, "plugin"))
    vols = [f"      - ./plugin:/var/www/html/wp-content/plugins/{slug}"]
    if dep_dir:
        shutil.copytree(dep_dir, os.path.join(ACTIVE, "dep"))
        vols.append(f"      - ./dep:/var/www/html/wp-content/plugins/{dep_slug}")
    open(os.path.join(ACTIVE, "docker-compose.yml"), "w").write(
        COMPOSE.format(port=PORT, vols="\n".join(vols)))
    r = sh("docker", "compose", "up", "-d", timeout=420)
    print("up:", r.returncode, (r.stderr or "")[-200:])
    time.sleep(16)


def php(code, timeout=240):
    open("/tmp/_lab.php", "w").write(code)
    sh("docker", "cp", "/tmp/_lab.php", "active-wp-1:/var/www/html/_lab.php", timeout=60)
    r = sh("docker", "compose", "exec", "-T", "-u", "root", "wp", "php",
           "/var/www/html/_lab.php", timeout=timeout)
    return r.stdout


SEED = """<?php
$_SERVER['HTTP_HOST']='127.0.0.1:__PORT__';
$_SERVER['REQUEST_URI']='/';
$_SERVER['SCRIPT_NAME']='/index.php';
define('WP_INSTALLING', true);
require '/var/www/html/wp-load.php';
require_once ABSPATH.'wp-admin/includes/upgrade.php';
require_once ABSPATH.'wp-admin/includes/plugin.php';
if ((int)$GLOBALS['wpdb']->get_var("SELECT COUNT(*) FROM wp_users")==0) {
    wp_install('Lab','admin','admin@lab.local',true,'','adminpass');
}
update_option('siteurl','http://127.0.0.1:__PORT__');
update_option('home','http://127.0.0.1:__PORT__');
foreach (__PLUGINS__ as $p) {
    $r = activate_plugin($p);
    echo "ACT $p: ".(is_wp_error($r)?$r->get_error_message():'OK')."\\n";
}
echo "ACTIVE=".json_encode(get_option('active_plugins'))."\\n";
"""


def seed(plugins):
    lst = ", ".join(f"'{p}'" for p in plugins)
    code = SEED.replace("__PLUGINS__", f"[{lst}]").replace("__PORT__", str(PORT))
    return php(code)


def login():
    cj = http.cookiejar.CookieJar()
    op = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj))
    op.addheaders = [("User-Agent", "Mozilla/5.0")]
    op.open(BASE + "/wp-login.php", data=urllib.parse.urlencode({
        "log": "admin", "pwd": "adminpass", "wp-submit": "Log In",
        "redirect_to": f"{BASE}/wp-admin/", "testcookie": "1"}).encode())
    return op, cj


def post_ajax(op, cj, data, referer=None):
    req = urllib.request.Request(BASE + "/wp-admin/admin-ajax.php",
                                data=urllib.parse.urlencode(data).encode(), method="POST")
    req.add_header("Cookie", "; ".join(f"{c.name}={c.value}" for c in cj))
    req.add_header("Referer", referer or BASE + "/wp-admin/")
    req.add_header("Origin", BASE)
    try:
        r = op.open(req, timeout=240)
        return r.status, r.read().decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        return e.code, e.read().decode("utf-8", "replace")[:400]


PROOF = """<?php
$_SERVER['HTTP_HOST']='127.0.0.1:{port}';
require '/var/www/html/wp-load.php';
$want={want!r};
echo "ACTIVE=".json_encode(get_option('active_plugins'))."\\n";
echo "EXISTS=".(file_exists(WP_PLUGIN_DIR.'/'.$want)?'1':'0')."\\n";
echo "ON_DISK=".json_encode(array_values(array_filter(scandir(WP_PLUGIN_DIR), function($d){{return $d[0]!='.';}})))."\\n";
"""


def proof(slug_path):
    return php(PROOF.format(port=PORT, want=slug_path))
