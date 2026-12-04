from pathlib import Path
import errno
import os
import pty
import random
import select
import signal
import struct
import subprocess
import tempfile
import termios
import time
import fcntl

ROOT = Path(__file__).resolve().parent
FIXTURE = random.Random(312).randbytes(241_873)
NEGATIVE_CASES = ("tooMany", "nested", "tooLarge", "tooMuchData", "checksum")


def relay(shell, process):
    streams = [shell, process.stdout.fileno(), process.stdin.fileno()]
    for fd in streams:
        os.set_blocking(fd, False)
    pending = {shell: bytearray(), streams[2]: bytearray()}
    forward = {shell: streams[2], streams[1]: shell}
    deadline = time.monotonic() + 18
    while time.monotonic() < deadline and process.poll() is None:
        readable = [fd for fd, dest in forward.items() if len(pending[dest]) < 256 * 1024]
        writable = [fd for fd, data in pending.items() if data]
        selected = select.select(readable, writable, [], 0.2)
        for fd in selected[0]:
            try:
                data = os.read(fd, 4096)
            except OSError as error:
                if error.errno != errno.EIO:
                    raise
                data = b""
            if data:
                pending[forward[fd]].extend(data)
            else:
                forward.pop(fd)
        for fd in selected[1]:
            try:
                count = os.write(fd, pending[fd])
            except BrokenPipeError:
                count = len(pending[fd])
            del pending[fd][:count]
    if process.poll() is None:
        raise RuntimeError("native transfer did not restore the shell within the fixture deadline")

def wait_for_prompt(shell):
    suffix = b""
    deadline = time.monotonic() + 4
    while time.monotonic() < deadline:
        if not select.select([shell], [], [], 0.2)[0]:
            continue
        suffix = suffix + os.read(shell, 4096)
        if b"fixture$ " in suffix:
            return
        suffix = suffix[-32:]
    raise RuntimeError("fixture shell prompt did not appear")


def check(variant, tmux=None):
    with tempfile.TemporaryDirectory(prefix="cloudssh-trzsz-native-") as temp:
        fixture = Path(temp).resolve()
        remote = fixture / "remote"
        remote.mkdir()
        name = "quote's fixture.bin"
        upload = fixture / name
        download = fixture / "download"
        upload.write_bytes(FIXTURE)
        if variant == "cancel":
            (remote/name).write_bytes(FIXTURE * 16)
        elif variant == "receive":
            (remote/name).write_bytes(FIXTURE)
        arg = str(upload) if variant == "send" else name
        if variant in NEGATIVE_CASES:
            import sys
            replacement = fixture / "tsz"
            replacement.write_text(f"#!{sys.executable}\n" + (ROOT / "negative_peer.py").read_text())
            replacement.chmod(0o700)
        pid, shell = pty.fork()
        if pid == 0:
            os.chdir(remote)
            os.environ["PATH"] = str(ROOT) + os.pathsep + os.environ["PATH"]
            if variant in NEGATIVE_CASES:
                os.environ["PATH"] = str(fixture) + os.pathsep + os.environ["PATH"]
                os.environ["CLOUDSSH_TRZSZ_CASE"] = variant
            os.environ["TERM"] = "xterm-256color"
            os.environ["PS1"] = "fixture$ "
            os.environ.pop("TMUX", None)
            for key in ("BASH_ENV", "ENV", "ZDOTDIR"):
                os.environ.pop(key, None)
            if tmux:
                os.environ["PATH"] = str(Path(tmux).parent) + os.pathsep + os.environ["PATH"]
                os.execv(tmux, [tmux, "-u", "-f", "/dev/null", "-S", str(fixture/"tmux.sock"),
                                "new-session", "-x", "80", "-y", "24", "/bin/sh"])
            os.execv("/bin/sh", ["sh"])
        fcntl.ioctl(shell, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        process = None
        try:
            wait_for_prompt(shell)
            process = subprocess.Popen([ROOT/"NativeProbe", variant, arg, download],
                                       stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            relay(shell, process)
            assert process.wait(timeout=2) == 0, process.stderr.read(3000).decode(errors="replace")
            if variant == "send":
                assert (remote/name).read_bytes() == FIXTURE
            if variant == "receive":
                assert download.read_bytes() == FIXTURE
            if variant in ("cancel", "missing", *NEGATIVE_CASES):
                assert not download.exists()
            print(f"native {variant} passed ({'tmux' if tmux else 'PTY'})", flush=True)
        finally:
            if process is not None:
                process.kill()
                process.wait()
            os.close(shell)
            try:
                os.kill(pid, signal.SIGHUP)
            except ProcessLookupError:
                pass
            os.waitpid(pid, 0)


tmux = os.environ.get("TRZSZ_TEST_TMUX")
for mode in ("send", "receive", "cancel", "missing"):
    check(mode, tmux)
if not tmux:
    for mode in NEGATIVE_CASES:
        check(mode)
