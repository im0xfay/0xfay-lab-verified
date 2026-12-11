"""Bangun argumen poc.py sesuai konvensi engine (posisional vs -u, kredensial)."""
import os, re
def build(poc, port, src=None):
    if src is None:
        src = open(poc, errors="ignore").read()
    url = f"http://127.0.0.1:{port}"
    args = [url]                                    # positional default
    # if engine wants -u/--url flag
    m = re.search(r"add_argument\(\s*['\"](-u|--url|--target|--host)['\"]", src)
    if m:
        args = [m.group(1), url]
    # credentials
    un = re.search(r"add_argument\(\s*['\"](-un|--username|-U|--user|--login)['\"]", src)
    pw = re.search(r"add_argument\(\s*['\"](-p|--password|--pass|--pw)['\"]", src)
    if un:
        args += [un.group(1), "admin"]
    if pw:
        args += [pw.group(1), "adminpass"]
    return args
