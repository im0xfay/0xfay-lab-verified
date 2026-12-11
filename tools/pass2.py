#!/usr/bin/env python3
"""Pass 2: panggil engine_orig.py langsung (argv dari argparse-nya), simpan output penuh."""
import json, os, sys, time, shutil, subprocess, re
sys.path.insert(0, "/home/fayrieren/0xfay-lab-verified/work/labs")
from verify_cve import up, seed, down, disk_shell_proof, PLUGINS, ACTIVE, find_main

OUT = "/home/fayrieren/0xfay-lab-verified/work/LAB-EVIDENCE-PASS2.jsonl"
FULL = "/home/fayrieren/0xfay-lab-verified/work/labs/out2"
os.makedirs(FULL, exist_ok=True)
plan = {p["cve"]: p["slug"] for p in json.load(open("/home/fayrieren/0xfay-lab-verified/work/lab_plan40.json"))}
pass1 = {}
for line in open("/home/fayrieren/0xfay-lab-verified/work/LAB-EVIDENCE.jsonl"):
    if line.strip():
        r = json.loads(line); pass1[r["cve"]] = r.get("verdict")

todo = [c for c, v in pass1.items() if v in ("RAN-NO-PROOF", "MISSING-DEP", "VERSION-MISMATCH", "NEEDS-PAYLOAD")]
print(f"pass2 targets: {len(todo)}", flush=True)

for i, cve in enumerate(todo):
    slug = plan.get(cve)
    src = os.path.join(PLUGINS, cve)
    line = dict(cve=cve, slug=slug, pass1=pass1.get(cve))
    if not slug or not os.path.isdir(src):
        line["verdict"] = "NO_PLUGIN"
        open(OUT, "a").write(json.dumps(line) + "\n"); continue
    subs = [os.path.join(src, d) for d in os.listdir(src) if os.path.isdir(os.path.join(src, d))]
    root = subs[0] if subs else src
    shutil.rmtree(ACTIVE, ignore_errors=True); os.makedirs(ACTIVE, exist_ok=True)
    shutil.copytree(root, os.path.join(ACTIVE, "plugin"))
    ok, err = up(8095, slug)
    if not ok:
        down(); line.update(verdict="COMPOSE_FAIL", err=str(err)[:200])
        open(OUT, "a").write(json.dumps(line) + "\n"); continue
    time.sleep(14)
    sd = seed(8095, slug)
    line["seed"] = sd[-300:]
    eng = f"/home/fayrieren/{cve}/engine_orig.py"
    out = ""
    if os.path.exists(eng):
        try:
            pr = subprocess.run([sys.executable, "/home/fayrieren/0xfay-lab-verified/work/labs/engine_runner.py",
                                 f"/home/fayrieren/{cve}", "8095"],
                                capture_output=True, text=True, timeout=300)
            out = (pr.stdout or "") + (pr.stderr or "")
        except subprocess.TimeoutExpired:
            out = "TIMEOUT"
    else:
        out = "NO_ENGINE"
    line["disk_shells"] = disk_shell_proof(8095, cve)
    down()
    open(os.path.join(FULL, cve + ".txt"), "w").write(out)
    line["out_tail"] = out[-900:]
    if line["disk_shells"]:
        line["verdict"] = "LAB-VERIFIED"
    elif "NO_ENGINE" in out:
        line["verdict"] = "NO_ENGINE"
    else:
        line["verdict"] = "REVIEW"
    print(f"[{i+1}/{len(todo)}] {cve} {line['verdict']}", flush=True)
    with open(OUT, "a") as f:
        f.write(json.dumps(line, ensure_ascii=False) + "\n"); f.flush(); os.fsync(f.fileno())
print("PASS2 DONE", flush=True)
