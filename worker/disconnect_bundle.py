"""Template for the non-root disconnect lab bundle. Not a standalone dispatcher."""
import base64
import hashlib
import os
from pathlib import Path
import re
import stat
import sys

BUNDLE = None  # replaced with exact manifest-verified source bytes by the runner


def require(ok, reason):
    if not ok:
        raise RuntimeError(reason)


def main():
    os.umask(0o077)
    require(os.geteuid()!=0 and sys.platform=='linux','NON_ROOT_LINUX_REQUIRED')
    p=Path(__file__).absolute()
    match=re.fullmatch(r'integra-v0417-disconnect-([0-9a-f]{32})\.py',p.name)
    require(match is not None and p.parent==Path.home(),'INVALID_BUNDLE_LOCATION')
    require(BUNDLE is not None,'TEMPLATE_NOT_EXECUTABLE')
    root=p.parent/('.integra-disconnect-'+match.group(1))
    args=sys.argv[1:]
    require(args==['start'] or (len(args)==2 and args[0]=='recover' and len(args[1])<=4096),'ARGUMENT_DENIED')
    if args==['start']:
        root.mkdir(mode=0o700)
    st=root.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.geteuid() and stat.S_IMODE(st.st_mode)==0o700,'UNSAFE_LAB_DIRECTORY')
    for name,(encoded,expected) in BUNDLE.items():
        require(re.fullmatch(r'[a-z_-]+\.py',name) is not None,'INVALID_MODULE_NAME')
        data=base64.b64decode(encoded,validate=True)
        require(hashlib.sha256(data).hexdigest()==expected,'BUNDLE_INTEGRITY_FAILED')
        target=root/name
        if args==['start']:
            with target.open('xb') as f:
                f.write(data)
        st=target.lstat()
        require(stat.S_ISREG(st.st_mode) and st.st_uid==os.geteuid() and st.st_nlink==1 and not st.st_mode&0o077,'UNSAFE_MODULE')
        require(hashlib.sha256(target.read_bytes()).hexdigest()==expected,'MODULE_INTEGRITY_FAILED')
    os.execv(sys.executable,[sys.executable,'-I','-B',str(root/'disconnect_lab.py'),*args])


if __name__=='__main__':
    main()
