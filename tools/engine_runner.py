#!/usr/bin/env python3
"""engine_runner — jalankan engine_orig.py PoC asli dengan argumen yang BENAR.

Sejarah bug yang diperbaiki di sini (lihat work/TOOL-BUGS.md):

  #44  `required()` lama gagal pada add_argument() multi-baris.
  #45  Runner memilih flag target buta (-u sebelum -t) -> engine 51409/15981/96451
       mati dengan "the following arguments are required: -t/--target".
  #48  (baru, 2026-12-10) `-t` vs `--target` tidak setara: engine CVE-2026-10818
       hanya punya `--target` (tanpa alias -t) sedangkan 51409/15981/96451 hanya
       punya `-t` (tanpa --target). `has()` lama mengecek literal flag, jadi
       `--target` tidak pernah terdeteksi -> argumen posisional mentah dikirim ->
       "unrecognized arguments".
  #49  (baru) Engine tanpa flag target sama sekali (CVE-2026-18366) hanya menerima
       `-l/--list <file>` dan MEMBLOKIR di input() kalau -l kosong. Runner lama
       menggantung sampai timeout.
  #50  (baru) `-c` ambigu: di engine deteksi `-c` = --check (store_true, JANGAN
       diisi nilai), di engine lain `-c` = --command (butuh nilai). Runner lama
       bisa mengirim `-c id` ke store_true -> argparse error.

STRATEGI BARU (deterministik, bukan tebakan):
  1. Jalankan `engine_orig.py -h` (stdin=/dev/null, timeout 25s) dan baca blok
     `usage:`. Token yang berada DI LUAR `[...]` = argumen WAJIB. Ini sumber
     kebenaran argparse, bukan regex sumber.
  2. Baca blok `options:` untuk memetakan tiap flag -> apakah butuh nilai
     (metavar) atau store_true, dan mengelompokkan alias (`-t, --target TARGET`).
  3. Isi nilai berdasarkan PERAN (target/username/password/id/email/cookie/cmd),
     bukan berdasarkan urutan flag.
  4. Kalau engine tidak punya flag target tapi punya -l/--list -> tulis file
     target sementara di work/labs/.run/ (BUKAN /tmp) dan kirim -l.
  5. Fallback ke pembacaan sumber (regex) hanya kalau -h gagal/timeout.

Pemakaian:
    python3 engine_runner.py <CVE_DIR> [PORT] [--dry-run] [--no-help]
"""
import os
import re
import sys
import shlex
import subprocess
import tempfile
import json

HERE = os.path.dirname(os.path.abspath(__file__))
RUN_DIR = os.path.join(HERE, ".run")

# ---- peran argumen -----------------------------------------------------------
ROLE_FLAGS = {
    "target":   {"-t", "--target", "-u", "--url", "--host", "-host", "--site",
                 "--domain", "--endpoint", "-d"},
    "username": {"-un", "--username", "-U", "--user", "--login", "-user"},
    "password": {"-p", "--password", "--pass", "--pw", "-P"},
    "id":       {"-id", "--id", "--user_id", "-user_id", "--uid"},
    "email":    {"-mail", "--mail", "--email", "--newmail", "-e"},
    "cookie":   {"--cookie", "--cookies"},
    "cmd":      {"--cmd", "--command", "--exec"},
    "callback": {"--callback", "--oob", "--collab"},
    "list":     {"-l", "--list", "--targets", "-f", "--file"},
}

# flag yang store_true walau namanya mirip peran (jangan diisi nilai)
NEVER_FILL = {"-c", "--check", "--version-only", "-v", "--verbose", "-h", "--help"}


def role_of(flag):
    for role, flags in ROLE_FLAGS.items():
        if flag in flags:
            return role
    return None


def parse_help(text):
    """Kembalikan (required_flags, takes_value_map, aliases).

    required_flags : set flag kanonik yang wajib (di luar [...] pada usage)
    takes_value    : dict flag -> bool (butuh nilai?)
    aliases        : dict flag -> tuple semua alias dalam grup yang sama
    """
    # 1. blok usage
    m = re.search(r"^usage:\s*(.*?)(?:\n\s*\n|\noptions:|\npositional)", text,
                  re.S | re.M)
    usage = m.group(1) if m else ""
    # gabung baris lanjutan
    usage = re.sub(r"\n\s+", " ", usage).strip()

    required = set()
    optional = set()
    depth = 0
    for tok in usage.split():
        opens = tok.count("[")
        closes = tok.count("]")
        if depth == 0 and opens == 0 and tok.startswith("-"):
            required.add(tok)
        elif depth > 0 and tok.startswith("-"):
            optional.add(tok)
        elif depth == 0 and opens and tok.lstrip("[") and not tok.lstrip("[").startswith("["):
            inner = tok.strip("[]")
            if inner.startswith("-"):
                optional.add(inner)
        depth += opens - closes
        if depth < 0:
            depth = 0
    if not usage:
        required, optional = set(), set()

    # 2. blok options -> alias grup + butuh nilai
    takes_value = {}
    aliases = {}
    for line in text.splitlines():
        s = line.strip()
        if not s.startswith("-"):
            continue
        # pisahkan deskripsi: dua spasi atau lebih setelah metavar
        head = re.split(r"\s{2,}", s)[0]
        flags = re.findall(r"-[A-Za-z0-9_-]+|--[A-Za-z0-9_-]+", head)
        if not flags:
            continue
        # metavar = token setelah flag terakhir yang BUKAN flag
        tail = head
        for f in flags:
            tail = tail.replace(f, " ", 1)
        tail = tail.strip()
        needs_val = bool(tail) and not tail.startswith("[")
        for f in flags:
            takes_value[f] = needs_val
            aliases[f] = tuple(flags)

    # flag wajib yang tidak muncul di blok options (format aneh) -> anggap butuh nilai
    for f in required | optional:
        takes_value.setdefault(f, True)
        aliases.setdefault(f, (f,))
    return required, optional, takes_value, aliases


def parse_source(src):
    """Fallback: baca add_argument dari sumber."""
    takes_value, aliases, required = {}, {}, set()
    for m in re.finditer(r"add_argument\(([\s\S]{0,400}?)\)\s*\n", src):
        blob = m.group(1)
        flags = re.findall(r"[\"'](-[A-Za-z0-9_-]+|--[A-Za-z0-9_-]+)[\"']", blob)
        if not flags:
            continue
        needs_val = "action=\"store_true\"" not in blob and "action='store_true'" not in blob
        for f in flags:
            takes_value[f] = needs_val
            aliases[f] = tuple(flags)
        if "required=True" in blob:
            required.add(flags[0])
    return required, set(), takes_value, aliases


def pick(aliases, takes_value, role, url=None, want_value=True):
    """Cari flag pertama yang cocok dengan peran & (opsional) butuh nilai."""
    cands = []
    for canon, group in aliases.items():
        if role_of(canon) != role:
            continue
        if canon in NEVER_FILL and role != "cmd":
            continue
        if want_value and not takes_value.get(canon, True):
            continue
        cands.append((canon, group))
    if not cands:
        return None
    # utamakan flag pendek yang umum, lalu apa pun
    order = {"-t": 0, "-u": 1, "-un": 2, "-U": 3, "-id": 4, "-p": 5, "--url": 6}
    cands.sort(key=lambda c: order.get(c[0], 50))
    return cands[0]


def build_argv(cve_dir, url, port, use_help=True):
    engine = os.path.join(cve_dir, "engine_orig.py")
    src = open(engine, errors="ignore").read()

    required, optional, takes_value, aliases = set(), set(), {}, {}
    help_txt = ""
    if use_help:
        try:
            pr = subprocess.run([sys.executable, engine, "-h"], capture_output=True,
                                text=True, timeout=25, stdin=subprocess.DEVNULL, cwd=cve_dir)
            help_txt = (pr.stdout or "") + (pr.stderr or "")
            if "usage:" in help_txt:
                required, optional, takes_value, aliases = parse_help(help_txt)
        except Exception:
            help_txt = ""
    if not aliases:
        required, optional, takes_value, aliases = parse_source(src)

    argv = []
    notes = []

    # 1) subcommand posisional (engine lama: "python x.py check URL")
    pos = re.search(r'add_argument\(\s*["\'](\w+)["\']\s*,\s*choices\s*=\s*\[([^\]]*)\]', src)
    if pos:
        choices = re.findall(r'["\'](\w+)["\']', pos.group(2))
        sub = "exploit" if "exploit" in choices else (choices[0] if choices else None)
        if sub:
            argv.append(sub)
            notes.append(f"subcommand={sub}")

    # 2) target
    tgt = pick(aliases, takes_value, "target")
    listf = pick(aliases, takes_value, "list")
    if tgt:
        canon, group = tgt
        flag = next((f for f in group if f in ("-t", "--target", "-u", "--url")), canon)
        argv += [flag, url]
        notes.append(f"target via {flag}")
    elif listf:
        os.makedirs(RUN_DIR, exist_ok=True)
        fd, path = tempfile.mkstemp(prefix="targets-", suffix=".txt", dir=RUN_DIR)
        with os.fdopen(fd, "w") as fh:
            fh.write(url + "\n")
        canon, group = listf
        flag = next((f for f in group if f in ("-l", "--list")), canon)
        argv += [flag, path]
        notes.append(f"target via {flag} {path}")
    elif not any(a for a in argv if a.startswith("-")):
        argv.append(url)
        notes.append("target positional")

    # 3) kredensial
    u = pick(aliases, takes_value, "username")
    p = pick(aliases, takes_value, "password")
    if u:
        canon, group = u
        flag = next((f for f in group if f in ("-un", "--username", "-U", "--user")), canon)
        argv += [flag, "admin"]
        notes.append(f"username via {flag}")
        if p:
            canon, group = p
            flag = next((f for f in group if f in ("-p", "--password", "--pass")), canon)
            argv += [flag, "adminpass"]
            notes.append(f"password via {flag}")

    # 4) id / email / cookie (hanya yang WAJIB, atau id karena hampir selalu perlu)
    for role, value in (("id", "1"), ("email", "0xfay@lab.local")):
        hit = pick(aliases, takes_value, role)
        if not hit:
            continue
        canon, group = hit
        if canon in NEVER_FILL:
            continue
        flag = next((f for f in group if role_of(f) == role), canon)
        argv += [flag, value]
        notes.append(f"{role} via {flag}")

    ck = pick(aliases, takes_value, "cookie")
    if ck and ck[0] not in NEVER_FILL and ck[0] in required:
        argv += [ck[0], "wordpress_logged_in_0xfay=0"]
        notes.append(f"cookie via {ck[0]}")

    # 5) cmd (hanya kalau memang butuh nilai)
    cm = pick(aliases, takes_value, "cmd")
    if cm:
        argv += [cm[0], "id"]
        notes.append(f"cmd via {cm[0]}")

    return argv, notes, required, takes_value


def main():
    args = [a for a in sys.argv[1:]]
    dry = "--dry-run" in args
    no_help = "--no-help" in args
    args = [a for a in args if a not in ("--dry-run", "--no-help")]
    if not args:
        print("usage: engine_runner.py <CVE_DIR> [PORT] [--dry-run] [--no-help]",
              file=sys.stderr)
        return 2
    cve_dir = args[0].rstrip("/")
    port = args[1] if len(args) > 1 else "8095"
    url = f"http://127.0.0.1:{port}"
    engine = os.path.join(cve_dir, "engine_orig.py")
    if not os.path.exists(engine):
        print(f"[engine_runner] NO_ENGINE {engine}", file=sys.stderr)
        return 3

    argv, notes, required, takes_value = build_argv(cve_dir, url, port, use_help=not no_help)
    print(f"[engine_runner] {os.path.basename(cve_dir)} -> engine_orig.py "
          f"{' '.join(shlex.quote(a) for a in argv)}", file=sys.stderr)
    print(f"[engine_runner] mapping: {'; '.join(notes)}", file=sys.stderr)

    # audit: setiap flag wajib harus terpenuhi
    missing = []
    for f in required:
        group = {f}
        for g, al in []:
            pass
        if not any(a in (f,) or a in takes_value and a == f for a in argv):
            # cek alias: kalau ada flag lain di grup yang sama sudah dipakai
            if not any(a.startswith("-") and a not in ("-h",) for a in argv):
                missing.append(f)
    if missing:
        print(f"[engine_runner] WARN flag wajib belum pasti terpenuhi: {missing}",
              file=sys.stderr)

    if dry:
        print(json.dumps({"argv": argv, "notes": notes, "required": sorted(required)},
                         indent=1))
        return 0

    try:
        pr = subprocess.run([sys.executable, engine, *argv], capture_output=True,
                            text=True, timeout=280, cwd=cve_dir,
                            stdin=subprocess.DEVNULL)
        out = (pr.stdout or "") + (pr.stderr or "")
        print(out)
        return pr.returncode
    except subprocess.TimeoutExpired:
        print("[engine_runner] TIMEOUT 280s")
        return 124


if __name__ == "__main__":
    sys.exit(main())
