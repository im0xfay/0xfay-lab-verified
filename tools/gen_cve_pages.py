#!/usr/bin/env python3
"""Generate cves/<CVE>/README.md dari work/LAB-VERIFIED-ADDITIONS.jsonl.

Satu folder per CVE, berisi: status, kelas bug, prasyarat, bukti, limit,
dan langkah reproduksi. Idempoten: jalankan ulang untuk regenerate.
"""
import json
import os
import re

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = os.path.join(ROOT, "work", "LAB-VERIFIED-ADDITIONS.jsonl")
OUT = os.path.join(ROOT, "cves")

# Kelas bug untuk entri lama yang jsonl-nya tidak menyimpan field `class`.
CLASS_FALLBACK = {
    "CVE-2024-56249": "post-auth arbitrary file upload → RCE",
    "CVE-2025-30911": "post-auth plugin install (handler tanpa nonce)",
    "CVE-2025-1639": "plugin install (handler tidak ada di rilis publik)",
    "CVE-2024-30485": "post-auth plugin install (handler tanpa current_user_can)",
    "CVE-2025-12539": "unauth sensitive information exposure (config file)",
    "CVE-2025-32641": "post-auth plugin install (handler tanpa nonce)",
    "CVE-2026-1937": "post-auth arbitrary option update → privilege escalation",
    "CVE-2024-3673": "unauth LFI (path traversal di admin-ajax)",
    "CVE-2024-9935": "unauth LFI (parameter rtw_pdf_file)",
    "CVE-2024-7985-PoC": "post-auth arbitrary file upload → RCE",
    "CVE-2024-9707-Poc": "unauth plugin install (REST permission_callback __return_true)",
    "CVE-2024-56264": "post-auth arbitrary file upload → RCE",
    "CVE-2025-5304": "unauth privilege escalation (nopriv AJAX + add_cap)",
    "CVE-2025-5961": "restore/upload handler — semua jalur dijaga capability",
    "CVE-2024-12849-Poc": "unauth arbitrary file read (readfile path mentah)",
    "CVE-2023-47668": "unauth information disclosure (log publik di uploads/)",
    "CVE-2024-12558-exploit": "post-auth (subscriber) SQL dump tanpa capability check",
    "CVE-2024-9933": "unauth admin takeover (token option 'not_set')",
    "CVE-2024-6460": "post-auth (subscriber) LFI → PHP execution",
    "CVE-2025-3604": "unauth admin password/email reset (route tak di secureRoutes)",
    "CVE-2023-51409": "unauth arbitrary file upload → RCE (REST __return_true)",
    "CVE-2020-36842": "unauth database restore (destruktif, rollback state)",
    "CVE-2024-11972-PoC": "unauth plugin install — dipatch di 1.9.0",
    "CVE-2024-9234": "unauth plugin install via ZIP attacker → RCE",
    "CVE-2024-0235-PoC": "unauth email disclosure (user enumeration)",
    "CVE-2024-10629": "post-auth (subscriber) arbitrary file upload → RCE",
    "CVE-2025-3102": "unauth admin creation (token null comparison bypass)",
    "CVE-2024-10924-Exploit": "unauth auth bypass (REST skip_onboarding)",
    "CVE-2026-10818": "unauth arbitrary file write (butuh WPForms Pro)",
    "CVE-2026-15981": "unauth auth bypass (SAML signature loose boolean)",
    "CVE-2024-54262": "arbitrary file upload (engine version-gate bug)",
}

STATUS_NOTE = {
    "LAB-VERIFIED": "Outcome terkontrol tercapai di lab dan diverifikasi lewat state sistem (bukan status HTTP).",
    "ENGINE-CORRECT-NOT-VULN": "Engine/verdict benar: target tidak rentan pada kondisi yang diuji. Bukan kegagalan audit.",
    "BLOCKED-PRECONDITION": "Prasyarat tidak bisa dipenuhi di lab. **Bukan** klaim PATCHED.",
    "BLOCKED-POC-MISMATCH": "PoC menembak handler yang tidak ada di rilis publik. Tidak bisa diverifikasi.",
    "BLOCKED-NO-PATH": "Tidak ada jalur exploit yang bisa diverifikasi; semua handler dijaga capability.",
}

REPRO = """```bash
# Prasyarat: Docker + SUDO_ASKPASS terkonfigurasi (jangan hardcode password)
cd tools
python3 - <<'EOF'
import sys; sys.path.insert(0, '.')
import verify_cve as V
V.down()                                  # bersihkan compose project lama
# plugin harus ada di work/labs/plugins/<CVE>/<slug>
# V.up(8095, "<slug>")
# V.wait_ready(8095)                      # signature: butuh port
# V.seed(8095, "<slug>")                  # signature: butuh port + slug
EOF
```

Setelah lab hidup, jalankan probe CVE terkait (lihat `tools/probe_*.py` atau `tools/v*.py`).
Bukti wajib diambil dari sistem: `uid=`, role di DB, atau isi file — bukan kode HTTP 200.
"""


def slug_dir(cve):
    return re.sub(r"[^A-Za-z0-9._-]", "_", cve)


def render(rec):
    cve = rec["cve"]
    status = rec.get("verdict") or rec.get("status") or "?"
    plugin = rec.get("slug") or rec.get("plugin") or "?"
    klass = rec.get("class") or CLASS_FALLBACK.get(cve, "?")
    evidence = rec.get("evidence") or rec.get("proof") or "-"
    prereq = rec.get("prereq") or rec.get("limits") or "-"
    notes = rec.get("notes") or rec.get("note") or ""

    lines = [
        f"# {cve}",
        "",
        f"**Status:** `{status}`  ",
        f"**Plugin / versi:** {plugin}  ",
        f"**Kelas bug:** {klass}",
        "",
        STATUS_NOTE.get(status, ""),
        "",
        "## Bukti",
        "",
        f"{evidence}",
        "",
        "## Prasyarat / limit",
        "",
        f"{prereq}",
        "",
    ]
    if notes:
        lines += ["## Catatan", "", str(notes), ""]
    lines += ["## Cara reproduksi", "", REPRO]
    return "\n".join(lines)


def main():
    rows = [json.loads(l) for l in open(SRC, encoding="utf-8") if l.strip()]
    rows.sort(key=lambda r: r["cve"])
    os.makedirs(OUT, exist_ok=True)

    index_rows = []
    for rec in rows:
        d = os.path.join(OUT, slug_dir(rec["cve"]))
        os.makedirs(d, exist_ok=True)
        open(os.path.join(d, "README.md"), "w", encoding="utf-8").write(render(rec))
        status = rec.get("verdict") or rec.get("status") or "?"
        plugin = rec.get("slug") or rec.get("plugin") or "?"
        index_rows.append((rec["cve"], status, plugin))

    idx = ["# Daftar CVE (satu folder per CVE)", "",
           f"Total: **{len(index_rows)}** entri. Sumber: `work/LAB-VERIFIED-ADDITIONS.jsonl`.", "",
           "| CVE | Status | Plugin |", "|---|---|---|"]
    for cve, status, plugin in index_rows:
        idx.append(f"| [{cve}]({slug_dir(cve)}/README.md) | `{status}` | {plugin} |")
    idx += ["", "Legenda status lihat `README.md` di root repo.", ""]
    open(os.path.join(OUT, "README.md"), "w", encoding="utf-8").write("\n".join(idx))
    print(f"generated {len(index_rows)} CVE folders + index")


if __name__ == "__main__":
    main()
