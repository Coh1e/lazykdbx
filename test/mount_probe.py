"""Run only the synthetic C probe. Never mount an existing directory."""
import os
import select
import subprocess as sp
import tempfile
import time
from pathlib import Path


def check(condition, message):
    if not condition:
        raise RuntimeError(message)


def exercise(server, root, reader):
    for _ in range(100):
        if os.path.ismount(root):
            break
        check(server.poll() is None, "mount process exited")
        time.sleep(0.05)
    check(os.path.ismount(root), "mount timed out")
    a, b = root / "alpha", root / "bravo"
    check(sorted(os.listdir(root)) == ["alpha", "bravo"], "directory listing")
    check(a.stat().st_size == 16, "metadata")

    def prompt():
        check(select.select([server.stdout], [], [], 5)[0], "missing prompt")
        check(server.stdout.readline() == b"prompt\n", "invalid prompt")

    def answer(value):
        server.stdin.write(value)
        server.stdin.flush()

    def cat(path):
        return sp.run(["cat", path], capture_output=True, timeout=5)

    with a.open("rb", buffering=0) as handle:
        check(not select.select([server.stdout], [], [], .1)[0], "metadata prompted")
        with sp.Popen(["cat", a], stdout=sp.PIPE) as first:
            try:
                prompt()
                other = cat(b)
                check(other.returncode and not other.stdout, "second read leaked")
                answer(b"y")
                check(first.communicate(timeout=5)[0] == b"synthetic alpha\n", "first read")
            finally:
                if first.poll() is None:
                    first.kill()
        check(handle.read(3) == b"syn", "read before expiry")
        time.sleep(1.25)
        check(cat(b).stdout == b"synthetic bravo\n", "shared window")
        time.sleep(1.0)
        # Pass an already open descriptor, with a nonzero offset, to another reader.
        with sp.Popen(reader, stdin=handle, stdout=sp.PIPE, stderr=sp.PIPE) as stale:
            try:
                prompt()
                answer(b"n")
                # cat can fall back from splice to read on failure. Deny each
                # new request as well, without pre-authorizing a later command.
                for _ in range(100):
                    if stale.poll() is not None:
                        break
                    if select.select([server.stdout], [], [], .03)[0]:
                        prompt()
                        answer(b"n")
                data, _ = stale.communicate(timeout=5)
                check(stale.returncode and not data, "expired handle returned data")
            finally:
                if stale.poll() is None:
                    stale.kill()
        with sp.Popen(["cat", b], stdout=sp.PIPE) as retry:
            try:
                prompt()
                answer(b"y")
                check(retry.communicate(timeout=5)[0] == b"synthetic bravo\n", "retry")
            finally:
                if retry.poll() is None:
                    retry.kill()


root = Path(tempfile.mkdtemp(prefix="lazykdbx-probe-"))
try:
    with sp.Popen(["build/fuse_probe", "-f", "-o", "ro", root],
                  stdin=sp.PIPE, stdout=sp.PIPE) as server:
        try:
            exercise(server, root, ["cat"])
            time.sleep(2.25)
            exercise(server, root, ["python3", "-c", "import os;os.write(1,os.read(0,13))"])
        finally:
            server.stdin.close()
            try:
                if os.path.ismount(root):
                    sp.run(["fusermount3", "-u", root], timeout=5, check=True)
                server.wait(timeout=5)
            finally:
                if server.poll() is None:
                    server.terminate()
finally:
    root.rmdir()
print("PASS listing, first-only, shared window, fixed expiry, old handle, cancel, retry, unmount")
