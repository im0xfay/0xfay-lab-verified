#!/usr/bin/env python3
"""Quick WordPress lab: satu lab dipakai banyak CVE.
  - 1 WP + MariaDB (Docker)
  - Plugin di-mount bind (bisa swap rentan↔patched)
  - Seed via PHP (tanpa wp-cli hang)
  - Hanya 1 lab aktif; swap plugin lalu reseed
"""
import os, sys, subprocess, time, json

SUDO_ASKPASS = "/home/fayrieren/.config/sudo-askpass"
ENVS = dict(os.environ, SUDO_ASKPASS=SUDO_ASKPASS)

COMPOSE = """services:
  db:
    image: mariadb:11
    environment: {MARIADB_ROOT_PASSWORD: rootpw, MARIADB_DATABASE: wordpress}
    volumes: [db:/var/lib/mysql]
  wp:
    image: wordpress:6.7-php8.2-apache
    depends_on: [db]
    ports: ["{PORT}:80"]
    environment:
      WORDPRESS_DB_HOST: db
      WORDPRESS_DB_USER: root
      WORDPRESS_DB_PASSWORD: rootpw
      WORDPRESS_DB_NAME: wordpress
      WORDPRESS_DEBUG: 1
    volumes:
      - ./plugin:/var/www/html/wp-content/plugins/{SLUG}
  cli:
    image: wordpress:cli-php8.2
    depends_on: [wp]
    user: "33:33"
    environment: {WORDPRESS_DB_HOST: db, WORDPRESS_DB_USER: root, WORDPRESS_DB_PASSWORD: rootpw, WORDPRESS_DB_NAME: wordpress}
    volumes: [./plugin:/var/www/html/wp-content/plugins/{SLUG}]
    entrypoint: ["sleep","infinity"]
volumes: {db: {}}
"""

SEED_PHP = """<?php
define('WP_INSTALLING', true);
$_SERVER['HTTP_HOST']='127.0.0.1:{PORT}';
require '/var/www/html/wp-load.php';
require_once ABSPATH.'wp-admin/includes/upgrade.php';
global $wpdb;
if (!$wpdb->get_var("SHOW TABLES LIKE 'wp_users'") || $wpdb->get_var("SELECT COUNT(*) FROM wp_users")==0) {
    wp_install('Lab','admin','admin@lab.local',true,'','adminpass');
    echo "INSTALLED\\n";
} else { echo "EXISTS\\n"; }
require_once ABSPATH.'wp-admin/includes/plugin.php';
$main = glob('/var/www/html/wp-content/plugins/{SLUG}/*.php');
foreach ($main as $f) {
    $info = get_plugin_data($f, false, false);
    if (!empty($info['Name'])) {
        $r = activate_plugin(plugin_basename($f));
        if (is_wp_error($r)) echo "ACT_ERR:".$r->get_error_message()."\\n";
        else echo "ACTIVATED ".plugin_basename($f)."\\n";
        break;
    }
}
"""

class Lab:
    def __init__(self, slug, port=8095, workdir="/home/fayrieren/0xfay-lab-verified/work/labs/active"):
        self.slug=slug; self.port=port; self.workdir=workdir
        os.makedirs(workdir, exist_ok=True)
        open(os.path.join(workdir,"docker-compose.yml"),"w").write(COMPOSE.format(PORT=port,SLUG=slug))
    def _sudo(self, *a):
        return subprocess.run(["sudo","-A",*a],env=ENVS,cwd=self.workdir,capture_output=True,text=True,timeout=a[-1] if a and isinstance(a[-1],int) else 180)
    def up(self):
        r=self._sudo("docker","compose","up","-d",180)
        return r.returncode==0
    def down(self):
        self._sudo("docker","compose","down","-v",60)
    def seed(self):
        php=SEED_PHP.format(PORT=self.port,SLUG=self.slug)
        open("/tmp/seed.php","w").write(php)
        self._sudo("docker","cp","/tmp/seed.php","wp:/tmp/seed.py")
        self._sudo("docker","compose","exec","-T","wp","sh","-c","cd /var/www/html && php /tmp/seed.py 2>&1")
    def get(self, path, params=None):
        import urllib.request, urllib.parse
        url=f"http://127.0.0.1:{self.port}{path}"
        if params: url+="?"+urllib.parse.urlencode(params)
        try:
            r=urllib.request.urlopen(url,timeout=15)
            return r.getcode(), r.read().decode("utf-8","replace")
        except urllib.error.HTTPError as e: return e.code, e.read().decode("utf-8","replace")[:2000]
        except Exception as e: return 0, str(e)
    def post(self, path, data, files=None):
        import urllib.request, urllib.parse, mimetypes, uuid
        body=b""; ctype="application/x-www-form-urlencoded"
        if files:
            boundary="----lab"+uuid.uuid4().hex
            parts=[]
            for k,v in (data or {}).items():
                parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"\r\n\r\n{v}\r\n".encode())
            for k,v in files.items():
                fn,content,mt = (v if isinstance(v,tuple) else (k,v,"application/octet-stream"))
                if isinstance(content,str): content=content.encode()
                parts.append(f"--{boundary}\r\nContent-Disposition: form-data; name=\"{k}\"; filename=\"{fn}\"\r\nContent-Type: {mt}\r\n\r\n".encode()+content+b"\r\n")
            parts.append(f"--{boundary}--\r\n".encode())
            body=b"".join(parts); ctype=f"multipart/form-data; boundary={boundary}"
        else:
            body=urllib.parse.urlencode(data or {}).encode()
        req=urllib.request.Request(f"http://127.0.0.1:{self.port}{path}", data=body, method="POST")
        req.add_header("Content-Type",ctype)
        try:
            r=urllib.request.urlopen(req,timeout=20)
            return r.getcode(), r.read().decode("utf-8","replace")
        except urllib.error.HTTPError as e: return e.code, e.read().decode("utf-8","replace")[:2000]
        except Exception as e: return 0, str(e)

if __name__=="__main__":
    slug=sys.argv[1] if len(sys.argv)>1 else "web-directory-free"
    lab=Lab(slug)
    print("up:",lab.up()); time.sleep(8); lab.seed()
    print("home:",lab.get("/")[0])
