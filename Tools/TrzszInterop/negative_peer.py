"""One controlled PTY peer for native parser regression cases."""
import base64
import os
import sys
import termios
import tty
import zlib


def send(data):
    sys.stdout.buffer.write(data)
    sys.stdout.buffer.flush()


def expect(prefix):
    assert sys.stdin.buffer.readline(128 * 1024).startswith(prefix)


def frame(kind, data):
    send(b"#" + kind + b":" + base64.b64encode(zlib.compress(data)) + b"\n")


def transfer(scenario):
    send(b"::TRZSZ:TRANSFER:S:1.2.0:1234567890100:0\n")
    expect(b"#ACT:")
    frame(b"CFG", b'{"protocol":1,"bufsize":65536}')
    if scenario == "tooMany":
        send(b"#NUM:2\n")
        expect(b"#fail:")
        return
    send(b"#NUM:1\n")
    expect(b"#SUCC:1")
    if scenario == "nested":
        frame(b"NAME", b"nested/file.bin")
        expect(b"#fail:")
        return
    frame(b"NAME", b"fixture.bin")
    expect(b"#SUCC:")
    if scenario == "tooLarge":
        send(b"#SIZE:524288001\n")
        expect(b"#fail:")
        return
    send(b"#SIZE:5\n")
    expect(b"#SUCC:5")
    if scenario == "tooMuchData":
        frame(b"DATA", b"123456")
    else:
        frame(b"DATA", b"hello")
        expect(b"#SUCC:5")
        frame(b"MD5", bytes(16))
    expect(b"#fail:")


settings = termios.tcgetattr(0)
try:
    tty.setraw(0)
    transfer(os.environ["CLOUDSSH_TRZSZ_CASE"])
finally:
    termios.tcsetattr(0, termios.TCSANOW, settings)
