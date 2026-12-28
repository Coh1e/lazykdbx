"""Run ONLY inside 'xvfb-run -a' with a fresh synthetic X display."""
import ctypes as c
import os, pty, select, subprocess, sys, time, tempfile
from pathlib import Path

# xvfb-run creates a private Xauthority. Don't run against the user's desktop.
assert 'xvfb-run.' in os.environ.get('XAUTHORITY','')
x=c.CDLL('libX11.so.6')
P=c.c_void_p
U=c.c_ulong
def fn(name,result,*args):
    f=getattr(x,name)
    f.restype=result
    f.argtypes=args
    return f

d=fn('XOpenDisplay',P,c.c_char_p)(None)
assert d
atom=fn('XInternAtom',U,P,c.c_char_p,c.c_int)(d,b'CLIPBOARD',0)
root=fn('XDefaultRootWindow',U,P)(d)
owner=fn('XGetSelectionOwner',U,P,U)
set_owner=fn('XSetSelectionOwner',c.c_int,P,U,U,U)
with tempfile.TemporaryDirectory() as tmp:
    a,b=pty.openpty()
    p=subprocess.Popen([sys.argv[1],'init',str(Path(tmp)/'test.kdbx')],stdin=b,stdout=b,stderr=b)
    os.close(b)
    def wait_for(target,seconds=10):
        start=time.monotonic()
        while time.monotonic()-start<seconds:
            if select.select([a],[],[],.05)[0]:
                os.read(a,65536)
            if target(owner(d,atom)):
                return time.monotonic()-start
            assert p.poll() is None
        raise AssertionError("unexpected clipboard owner")
    try:
        assert select.select([a],[],[],5)[0]
        os.read(a,65536)
        os.write(a,b'synthetic\rsynthetic\raSynthetic\r2y')
        wait_for(bool)
        elapsed=wait_for(lambda value:not value,18)
        assert 14.5<elapsed<17
        os.write(a,b'y')
        wait_for(bool)
        set_owner(d,atom,root,0)
        assert owner(d,atom)==root
        os.write(a,b'L')
        time.sleep(.3)
        assert owner(d,atom)==root
        os.write(a,b'synthetic\rqy')
        while p.poll() is None and select.select([a],[],[],3)[0]:
            try: os.read(a,65536)
            except OSError: break
        assert p.wait(timeout=4)==0 and owner(d,atom)==root
        print('PASS isolated X11 expiry %.2fs and later selection preserved on lock/exit'%elapsed)
    finally:
        if p.poll() is None: p.kill()
        os.close(a)
