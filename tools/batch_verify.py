#!/usr/bin/env python3
"""Batch verify all lab-possible CVEs. One lab at a time (serial, since single Docker host)."""
import json, os, sys, time, subprocess
sys.path.insert(0,".")
from verify_cve import run_cve, down

PLAN_FILE = "/home/fayrieren/0xfay-lab-verified/work/lab_plan40.json"
OUT = "/home/fayrieren/0xfay-lab-verified/work/LAB-EVIDENCE.jsonl"
results = {}

# Load existing progress
if os.path.exists(OUT):
    for line in open(OUT):
        try:
            r = json.loads(line)
            results[r["cve"]] = r
        except: pass

plan = json.load(open(PLAN_FILE))
print(f"plan: {len(plan)} CVEs, already done: {len(results)}")

for i, p in enumerate(plan):
    cve, slug = p["cve"], p["slug"]
    if cve in results:
        print(f"[{i+1}/{len(plan)}] SKIP {cve} (done: {results[cve].get('verdict','?')})")
        continue
    # Skip ones with no plugin download
    pdir = f"/home/fayrieren/0xfay-lab-verified/work/labs/plugins/{cve}"
    if not os.path.isdir(pdir):
        print(f"[{i+1}/{len(plan)}] NO_PLUGIN {cve}")
        results[cve] = dict(cve=cve, verdict="NO_PLUGIN")
        with open(OUT,"a") as f: f.write(json.dumps(results[cve])+"\n"); f.flush()
        continue
    print(f"[{i+1}/{len(plan)}] VERIFY {cve} ({slug})... ", end="", flush=True)
    t0=time.time()
    try:
        r = run_cve(cve, slug, port=8095)
        # Determine verdict
        ds = r.get("proof",{}).get("disk_shells",[])
        poc = r.get("poc_out","")
        if ds:
            r["verdict"] = "LAB-VERIFIED"
            r["evidence"] = f"disk shell: {ds[0]['proof']} @ {ds[0]['path']}"
        elif "[RCE]" in poc or "[SHELL]" in poc or "uid=" in poc:
            r["verdict"] = "POC-REPORTS-RCE"
        elif "No ZIP file" in poc or "No PDF" in poc or "payload" in poc.lower() and "found in" in poc:
            r["verdict"] = "NEEDS-PAYLOAD"
        elif "ModuleNotFoundError" in poc or "ImportError" in poc:
            r["verdict"] = "MISSING-DEP"
        elif "not vulnerable" in poc.lower() or "not exploitable" in poc.lower():
            r["verdict"] = "VERSION-MISMATCH"
        elif "Login failed" in poc or "login failed" in poc:
            r["verdict"] = "AUTH-FAIL"
        elif r.get("status") == "RAN":
            r["verdict"] = "RAN-NO-PROOF"
        else:
            r["verdict"] = r.get("status","UNKNOWN")
        elapsed = time.time()-t0
        print(f"{r['verdict']} ({elapsed:.0f}s)")
    except Exception as e:
        r = dict(cve=cve, verdict="EXC", error=str(e)[:200])
        print(f"EXC {e}")
        down()
    results[cve] = r
    with open(OUT,"a") as f:
        f.write(json.dumps(r, ensure_ascii=False)+"\n"); f.flush(); os.fsync(f.fileno())

# Summary
from collections import Counter
c = Counter(r.get("verdict","?") for r in results.values())
print(f"\n=== SUMMARY ===\n{dict(c)}\nLAB-VERIFIED: {c.get('LAB-VERIFIED',0)}")
json.dump(results, open("/home/fayrieren/0xfay-lab-verified/work/LAB-EVIDENCE-FULL.json","w"), indent=1, ensure_ascii=False)
