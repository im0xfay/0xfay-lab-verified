#!/usr/bin/env python3
"""pass4 — sapu ulang CVE REVIEW dengan runner baru + bukti objektif.

Perbaikan dibanding pass-3:
  * engine_runner v2 (usage-parsing, lihat TOOL-BUGS #48/#49/#50)
  * disk_shell_proof memindai SELURUH wp-content (BUG #47)
  * STATE SNAPSHOT sebelum & sesudah engine: active_plugins, admin list,
    default_role, users_can_register, jumlah user. Diff = bukti objektif untuk
    kelas privesc / plugin-install / options-update / ATO yang TIDAK menulis
    berkas shell.
  * verdict hanya LAB-VERIFIED bila ada bukti sistem nyata (uid=, file baru
    dieksekusi, atau diff state yang berarti).

Output: work/LAB-EVIDENCE-PASS4.jsonl (append, resume-able).
"""
import json
import os
import re
import shutil
import subprocess
import sys
import time

LABS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, LABS)
import verify_cve as V  # noqa: E402

WORK = os.path.dirname(LABS)
PLUG = os.path.join(LABS, "plugins")
OUT = os.path.join(WORK, "LAB-EVIDENCE-PASS4.jsonl")
PORT = 8095

STATE_PHP = """<?php
$_SERVER['HTTP_HOST']='127.0.0.1:%d';
$_SERVER['REQUEST_URI']='/';
require '/var/www/html/wp-load.php';
$admins = get_users(array('role'=>'administrator','fields'=>array('ID','user_login')));
$all = (int)$GLOBALS['wpdb']->get_var("SELECT COUNT(*) FROM wp_users");
$pl = (array)get_option('active_plugins');
sort($pl);
$dirs = array_values(array_diff(scandir(WP_PLUGIN_DIR), array('.','..')));
sort($dirs);
echo json_encode(array(
  'active_plugins'=>$pl,
  'admins'=>array_map(function($u){return $u->user_login;},$admins),
  'user_count'=>$all,
  'default_role'=>get_option('default_role'),
  'users_can_register'=>(int)get_option('users_can_register'),
  'plugin_dirs'=>$dirs,
  'blogname'=>get_option('blogname'),
)), "\\n";
"""


def state(port=PORT):
    code = STATE_PHP % port
    r = subprocess.run(
        ["sudo", "-A", "docker", "compose", "exec", "-T", "-u", "root", "wp",
         "sh", "-c", "cat > /var/www/html/_st.php && php /var/www/html/_st.php 2>&1"],
        env=V.SUDO_ENV, cwd=V.ACTIVE, input=code, capture_output=True, text=True, timeout=90)
    txt = (r.stdout or "") + (r.stderr or "")
    for line in txt.splitlines():
        line = line.strip()
        if line.startswith("{") and "active_plugins" in line:
            try:
                return json.loads(line)
            except Exception:
                pass
    return {"_raw": txt[-400:]}


def diff_state(a, b):
    """Kembalikan daftar perubahan yang BERARTI (bukti dampak)."""
    if not a or not b or "_raw" in a or "_raw" in b:
        return []
    out = []
    na = set(a.get("active_plugins") or [])
    nb = set(b.get("active_plugins") or [])
    for p in sorted(nb - na):
        out.append(f"plugin_activated:{p}")
    for p in sorted(na - nb):
        out.append(f"plugin_deactivated:{p}")
    aa = set(a.get("admins") or [])
    ab = set(b.get("admins") or [])
    for u in sorted(ab - aa):
        out.append(f"admin_added:{u}")
    for u in sorted(aa - ab):
        out.append(f"admin_removed:{u}")
    da = set(a.get("plugin_dirs") or [])
    db = set(b.get("plugin_dirs") or [])
    for d in sorted(db - da):
        out.append(f"plugin_installed:{d}")
    if (a.get("user_count") or 0) < (b.get("user_count") or 0):
        out.append(f"user_count:{a.get('user_count')}->{b.get('user_count')}")
    for k in ("default_role", "users_can_register", "blogname"):
        if a.get(k) != b.get(k):
            out.append(f"option:{k}:{a.get(k)!r}->{b.get(k)!r}")
    return out


# CVE -> (slug, theme_opt). Slug = nama direktori plugin di dalam active/plugin.
TARGETS = [
    ("CVE-2024-10124-Poc", "vayu-blocks"),
    ("CVE-2024-54262", "import-export-for-woocommerce"),
    ("CVE-2024-6366-PoC", "profile-builder"),
    ("CVE-2024-9047-Exploit", "wp-file-upload"),
    ("CVE-2024-9593-Exploit", "time-clock"),
    ("CVE-2025-9286", "appy-pie-connect-for-woocommerce"),
    ("CVE-2026-10818", "wpforms-lite"),
    ("CVE-2026-15981", "miniorange-saml-20-single-sign-on"),
    ("CVE-2026-18366", "events-manager"),
    ("CVE-2026-96451", "ultimate-member"),
]


def run_one(cve, slug, engine_args=None):
    pdir = os.path.join(PLUG, cve)
    if not os.path.isdir(pdir):
        return {"cve": cve, "verdict": "NO_PLUGIN_DIR"}
    # Struktur bisa dua bentuk:
    #   plugins/<CVE>/<slug>/<main>.php   (paling umum)
    #   plugins/<CVE>/<main>.php          (plugin diekstrak langsung)
    main = V.find_main(pdir)
    src = pdir
    if not main:
        subs = [d for d in os.listdir(pdir) if os.path.isdir(os.path.join(pdir, d))]
        for d in subs:
            m = V.find_main(os.path.join(pdir, d))
            if m:
                main, src = m, os.path.join(pdir, d)
                break
        if not main:
            return {"cve": cve, "verdict": "NO_MAIN_FILE", "dirs": subs[:8]}
    if not main:
        return {"cve": cve, "verdict": "NO_MAIN_FILE", "dirs": subs[:6]}

    V.down()
    if os.path.isdir(V.ACTIVE):
        subprocess.run(["sudo", "-A", "rm", "-rf", V.ACTIVE], env=V.SUDO_ENV, timeout=120)
    os.makedirs(V.ACTIVE, exist_ok=True)
    shutil.copytree(src, os.path.join(V.ACTIVE, "plugin"))

    ok, err = V.up(PORT, slug)
    if not ok:
        V.down()
        return {"cve": cve, "verdict": "UP_FAIL", "err": err}
    if not V.wait_ready(PORT, timeout=160):
        V.down()
        return {"cve": cve, "verdict": "LAB_NOT_READY"}
    seeded = V.seed(PORT, slug)
    if "ACTIVATED" not in seeded:
        V.wait_ready(PORT, timeout=90)
        seeded += "\n--retry--\n" + V.seed(PORT, slug)
    if "ACTIVATED" not in seeded:
        V.down()
        return {"cve": cve, "slug": slug, "verdict": "SEED_FAIL", "seed": seeded[-500:]}
    if main not in seeded:
        V.down()
        return {"cve": cve, "slug": slug, "verdict": "WRONG_PLUGIN",
                "expected": main, "seed": seeded[-300:]}

    before = state()
    # tandai waktu supaya file lama tidak terhitung
    stamp = time.time()

    argv = engine_args if engine_args is not None else []
    cmd = [sys.executable, os.path.join(LABS, "engine_runner.py"),
           os.path.join("/home/fayrieren", cve), str(PORT)] + argv
    try:
        pr = subprocess.run(cmd, capture_output=True, text=True, timeout=330,
                            stdin=subprocess.DEVNULL)
        out = (pr.stdout or "") + (pr.stderr or "")
    except subprocess.TimeoutExpired:
        out = "[runner] TIMEOUT 330s"

    after = state()
    changes = diff_state(before, after)
    shells = V.disk_shell_proof(PORT, cve)

    # bukti uid dari output engine juga dihitung, tapi hanya bila shell ada di disk
    uid_in_out = bool(re.search(r"uid=\d+\([^)]+\)", out))
    verdict = "REVIEW2"
    if shells:
        verdict = "LAB-VERIFIED"
    elif changes:
        verdict = "LAB-VERIFIED"
    elif uid_in_out:
        # uid tanpa file = mencurigakan (soft-404 / echo) -> tidak dipercaya
        verdict = "REVIEW2-UID-UNBACKED"
    elif re.search(r"not vulnerable|not exploitable|not affected", out, re.I):
        verdict = "ENGINE-NOT-VULN"
    elif "arguments are required" in out or "unrecognized arguments" in out:
        verdict = "ARG-FAIL"

    rec = {"cve": cve, "slug": slug, "verdict": verdict,
           "state_before": before, "state_after": after, "changes": changes,
           "shells": shells, "uid_in_out": uid_in_out,
           "out_tail": out[-1400:], "elapsed_s": round(time.time() - stamp, 1)}
    V.down()
    return rec


def main():
    only = set(sys.argv[1:])
    done = set()
    if os.path.exists(OUT):
        for line in open(OUT):
            try:
                done.add(json.loads(line)["cve"])
            except Exception:
                pass
    fh = open(OUT, "a")
    for cve, slug in TARGETS:
        if only and cve not in only:
            continue
        if cve in done and not only:
            print(f"[skip] {cve}")
            continue
        print(f"\n=== {cve} ({slug}) ===", flush=True)
        t0 = time.time()
        try:
            rec = run_one(cve, slug)
        except Exception as e:
            rec = {"cve": cve, "verdict": "EXC", "error": f"{type(e).__name__}: {e}"}
            try:
                V.down()
            except Exception:
                pass
        fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
        fh.flush()
        os.fsync(fh.fileno())
        print(f"  -> {rec.get('verdict')} ({time.time()-t0:.0f}s) "
              f"changes={rec.get('changes')} shells={len(rec.get('shells') or [])}")
    fh.close()


if __name__ == "__main__":
    main()
