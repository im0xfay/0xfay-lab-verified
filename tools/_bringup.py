import os, shutil, subprocess, sys
sys.path.insert(0,'.')
import verify_cve as V
cve, slug = sys.argv[1], sys.argv[2]
pdir=f"plugins/{cve}"
main=V.find_main(pdir); src=pdir
if not main:
    for d in [x for x in os.listdir(pdir) if os.path.isdir(os.path.join(pdir,x))]:
        m=V.find_main(os.path.join(pdir,d))
        if m: main,src=m,os.path.join(pdir,d); break
print("main",main,"src",src)
V.down()
if os.path.isdir(V.ACTIVE):
    subprocess.run(["sudo","-A","rm","-rf",V.ACTIVE],env=V.SUDO_ENV,timeout=120)
os.makedirs(V.ACTIVE,exist_ok=True)
shutil.copytree(src,os.path.join(V.ACTIVE,"plugin"))
ok,err=V.up(8095,slug); print("up",ok,err[-150:] if err else "")
print("ready",V.wait_ready(8095,timeout=160))
print("seed:",V.seed(8095,slug)[-300:])
