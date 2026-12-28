"""POSIX pseudo-terminal tests. Use only generated, synthetic databases."""
import signal, struct, fcntl
import os, pty, select, subprocess, sys, time, tempfile, termios, pathlib, re

exe = os.path.abspath(sys.argv[1])
folder = pathlib.Path(tempfile.mkdtemp(prefix='tui-', dir='build')).absolute()
path = folder/'vault.kdbx'
transcript = bytearray()

def launch(*args):
    global master, slave, process, original, offset
    master, slave = pty.openpty()
    original = termios.tcgetattr(slave)
    process = subprocess.Popen([exe,*args], stdin=slave,stdout=slave,stderr=slave,cwd=folder)
    offset = len(transcript)

def wait(marker):
    global offset
    deadline=time.monotonic()+20
    while True:
        idx=transcript.find(marker.encode(),offset)
        if idx!=-1:
            offset=idx+len(marker.encode())
            return
        if time.monotonic()>deadline or process.poll() is not None:
            process.kill()
            print('last screen',re.sub(rb'\x1b\[[0-9;?]*[A-Za-z]',b'',transcript[-280:]).decode(errors='replace'))
            raise AssertionError(marker)
        if select.select([master],[],[],.2)[0]:
            transcript.extend(os.read(master,65536))

def send(keys,marker):
    os.write(master,keys.encode())
    wait(marker)

def finish():
    os.write(master,b'q')
    assert process.wait(timeout=8)==0
    assert original==termios.tcgetattr(slave)
    os.close(master)
    os.close(slave)

pw='synthetic-tui'
launch('init',path)
wait('New master')
send(pw+'\r','Repeat new')
send(pw+'\r','Unlocked')
def resize(rows,cols):
    fcntl.ioctl(slave,termios.TIOCSWINSZ,struct.pack('HHHH',rows,cols,0,0))
    process.send_signal(signal.SIGWINCH)
resize(15,60)
wait('Resize to 66 x 18')
send('q','Resize to 66 x 18')
resize(24,80)
wait('Directory ─')
send('?','Keyboard shortcuts')
send('l','Reveal for 5 sec')
send('l','Change master key')
send('?','1 Directory')
initial=path.read_bytes()
send('a中文同名\r','Changed in memory')
send('a中文同名\r','Changed in memory')
send('/title:中文','1 / 2')
send('\x1b[B','2 / 2')
send('\r','Matches')
send('\x1b','Directory ─')
send('2jehidden-user\r','Changed in memory')
send('\x1a','Undone')
send('\x19','Redone')
send('e\x05','hidden-user')
send('\x1b[D\x7fZ\x1b[C','hidden-usZr')
send('\x1b','Directory ─')
send('gy','Changed in memory')
send('H','Entry history')
send('j','Esc Close')
send('q','1 Directory')
send('fPrivate\rsecret-example\r','Changed in memory')
payload=bytes(range(256))*240
(folder/'demo.bin').write_bytes(payload)
send('bdemo.bin\r','Changed in memory')
send('H','File  ')
send('q','1 Directory')
send('2jjjjjjjjxout.bin\r','Attachment exported')
assert (folder/'out.bin').read_bytes()==payload
send('Dy','Changed in memory')
send('\x1a','Undone')
assert path.read_bytes()==initial
send('L','Master password')
send('wrongpass\r','Authentication failed')
send(pw+'\r','Unlocked')
send('/中文\r','Matches')
send('\x13','Saved and verified')
saved=path.read_bytes()
assert initial!=saved
send('\x1b','Directory ─')
send('aConflict\r','Changed in memory')
path.write_bytes(initial)
send('\x13','File changed')
assert path.read_bytes()==initial
send('Sother.kdbx\r','Saved and verified')
finish()
assert b"secret-example" not in transcript
assert pw.encode() not in transcript and b'secret-example' not in transcript
launch('other.kdbx')
wait('Master password')
send(pw+'\r','Conflict')
send('AAccounts\r','Changed in memory')
send('jjjjjj','New group')
send('aInside\r','Changed in memory')
send('/Inside\r','Matches')
send('rRecovered\r','Changed in memory')
send('\x1b','Directory ─')
send('/Recovered\r','Matches')
send('H','Esc Close')
send('q','Matches')
send('H','Recovered')
send('R','Confirm restore')
send('\r','Restored in memory')
send('H','Restore #1')
send('j','Recovered')
send('d','HEAD → #2')
send('R','Confirm restore')
send('q','Esc Close')
send('q','Directory ─')
send('\x13','Saved and verified')
finish()
launch('other.kdbx')
wait('Master password')
send(pw+'\r','Unlocked')
send('/Inside\r','Matches')
send('H','Restore #1')
send('q','Matches')
send('/Inside\r','Matches')
send('dy','Changed in memory')
send('/中文\r','Matches')
send(' j m','Choose destination')
send('j\r','Changed in memory')
send('1','中文同名')
send('2v','Visible for 5 seconds')
send('1','Directory   2 Entry')
send('Knew-synthetic\rnew-synthetic\r','New password active')
send('\x13','Saved and verified')
finish()
launch('other.kdbx')
wait('Master password')
send(pw+'\r','Authentication failed')
send('new-synthetic\r','Unlocked')
finish()
print('PTY OK',folder.name)
