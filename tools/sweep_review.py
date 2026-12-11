#!/usr/bin/env python3
"""Sapu ulang REVIEW pass-2 dengan:
  - seed fix (REQUEST_URI='/', siteurl/home) -> bug #37
  - engine_runner baru (argumen wajib -id/-t/subcommand) -> bug #39
  - proof check objektif (file di disk + uid / active_plugins / option)

Output: work/LAB-EVIDENCE-PASS3.jsonl
"""
import json, os, re, subprocess, sys, time
LABS = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, LABS)
import verify_cve as V

WORK = os.path.dirname(LABS)
PLUG = os.path.join(LABS, "plugins")

# dari LAB-EVIDENCE-PASS2.jsonl, yang REVIEW dan belum dituntaskan
REVIEW = [
 "CVE-2020-36842","CVE-2023-47668","CVE-2023-51409","CVE-2024-0235-PoC",
 "CVE-2024-10629","CVE-2024-10924-Exploit","CVE-2024-11972-PoC","CVE-2024-12558-exploit",
 "CVE-2024-12849-Poc","CVE-2024-54262","CVE-2024-56264","CVE-2024-6366-PoC",
 "CVE-2024-6460","CVE-2024-7985-PoC","CVE-2024-9234","CVE-2024-9707-Poc",
 "CVE-2024-9933","CVE-2024-9935","CVE-2025-3102","CVE-2025-3604",
 "CVE-2025-5304","CVE-2025-5961","CVE-2025-9286","CVE-2026-10818",
 "CVE-2026-15981","CVE-2026-18366","CVE-2026-96451",
]

def main():
    out_path = os.path.join(WORK, "LAB-EVIDENCE-PASS3.jsonl")
    done = set()
    if os.path.exists(out_path):
        for l in open(out_path):
            try: done.add(json.loads(l)["cve"])
            except Exception: pass
    fh = open(out_path, "a")
    for cve in REVIEW:
        if cve in done:
            print(f"[skip] {cve}"); continue
        pdir = os.path.join(PLUG, cve)
        if not os.path.isdir(pdir):
            rec = {"cve": cve, "verdict": "NO_PLUGIN_DIR"}; fh.write(json.dumps(rec)+"\n"); fh.flush()
            print(f"[no-dir] {cve}"); continue
        # struktur: plugins/<CVE>/<plugin-dir>/<main>.php
        subs = [d for d in os.listdir(pdir) if os.path.isdir(os.path.join(pdir, d))]
        if not subs:
            rec = {"cve": cve, "verdict": "NO_PLUGIN_SUBDIR"}; fh.write(json.dumps(rec)+"\n"); fh.flush()
            print(f"[no-dir] {cve}"); continue
        plugdir = os.path.join(pdir, subs[0])
        main = V.find_main(plugdir)
        if not main:
            rec = {"cve": cve, "verdict": "NO_MAIN_FILE", "dir": subs[0]}; fh.write(json.dumps(rec)+"\n"); fh.flush()
            print(f"[no-main] {cve} in {subs[0]}"); continue
        slug = subs[0]
        print(f"\n=== {cve} (slug={slug}) ===", flush=True)
        V.down()
        # BUG #41 (2026-12-09): sweep dulu TIDAK menyalin plugin ke active/plugin,
        # jadi bind mount menunjuk sisa plugin CVE sebelumnya (mis. yaymail).
        # Semua CVE mengaktifkan plugin yang sama -> hasil tidak sah.
        # Urutan benar (V.copytree setelah down, bukan saat container hidup):
        import shutil as _sh
        if os.path.isdir(V.ACTIVE):
            subprocess.run(["sudo", "-A", "rm", "-rf", V.ACTIVE], env=V.SUDO_ENV, timeout=120)
        os.makedirs(V.ACTIVE, exist_ok=True)
        _sh.copytree(plugdir, os.path.join(V.ACTIVE, "plugin"))
        ok, err = V.up(8095, slug)
        if not ok:
            rec = {"cve": cve, "verdict": "UP_FAIL", "err": err}; fh.write(json.dumps(rec)+"\n"); fh.flush()
            print("  up fail:", err[-160:]); continue
        if not V.wait_ready(8095, timeout=150):
            rec = {"cve": cve, "verdict": "LAB_NOT_READY"}; fh.write(json.dumps(rec)+"\n"); fh.flush()
            print("  LAB_NOT_READY"); V.down(); continue
        seed = V.seed(8095, slug)
        if "INSTALLED" not in seed and "ACTIVATED" not in seed:
            V.wait_ready(8095, timeout=90)
            seed += "\n--retry--\n" + V.seed(8095, slug)
        if "ACTIVATED" not in seed:
            rec = {"cve": cve, "slug": slug, "verdict": "SEED_FAIL", "seed": seed[-500:]}
            fh.write(json.dumps(rec, ensure_ascii=False)+"\n"); fh.flush()
            print("  SEED_FAIL:", seed[-160:].replace("\n"," | ")); V.down(); continue
        if main not in seed:
            rec = {"cve": cve, "slug": slug, "verdict": "WRONG_PLUGIN",
                   "expected_main": main, "seed": seed[-400:]}
            fh.write(json.dumps(rec, ensure_ascii=False)+"\n"); fh.flush()
            print(f"  WRONG_PLUGIN expected={main} got={seed[-120:]}"); V.down(); continue
        print("  seed:", seed[-160:].replace("\n", " | "))
        # jalankan engine dengan runner baru
        pr = subprocess.run([sys.executable, os.path.join(LABS, "engine_runner.py"),
                             os.path.join("/home/fayrieren", cve), "8095"],
                            capture_output=True, text=True, timeout=320)
        out = (pr.stdout or "") + (pr.stderr or "")
        shells = V.disk_shell_proof(8095, cve) if hasattr(V, "disk_shell_proof") else []
        rec = {"cve": cve, "slug": slug, "seed": seed[-300:], "out_tail": out[-700:],
               "shells": shells,
               "verdict": "LAB-VERIFIED" if shells else "REVIEW2"}
        fh.write(json.dumps(rec, ensure_ascii=False)+"\n"); fh.flush()
        print("  verdict:", rec["verdict"], "| shells:", len(shells))
        V.down()
    fh.close()

if __name__ == "__main__":
    main()