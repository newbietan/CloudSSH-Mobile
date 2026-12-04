import os
import pathlib
import plistlib
import pty
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time

root = pathlib.Path(__file__).resolve().parent
app = root / "Probe.app"
bundle = "org.cloudssh.trzsz-verification"
native = sys.argv[1:] == ["native"]
with (app/"Info.plist").open("wb") as stream:
    plistlib.dump(dict(CFBundleIdentifier=bundle, CFBundleExecutable="TerminalTransferProbe", CFBundlePackageType="APPL",
        CFBundleDevelopmentRegion="en", CFBundleVersion="1", CFBundleSupportedPlatforms=["iPhoneSimulator"],
        UILaunchScreen={}, UIApplicationSceneManifest={"UIApplicationSupportsMultipleScenes":False}), stream)
def run(*args, **kwargs):
    return subprocess.run(args, check=True, **kwargs)
def output(*args):
    return subprocess.check_output(args, text=True).strip()

run("codesign", "--force", "--sign", "-", str(app), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

def relay(fd, peer):
    deadline = time.monotonic() + 18
    while time.monotonic() < deadline:
        ready = select.select([fd, peer], [], [], 0.2)[0]
        if fd in ready:
            try: data = os.read(fd, 4096)
            except OSError: break
            if not data: break
            peer.sendall(data)
        if peer in ready:
            data = peer.recv(4096)
            if not data: break
            remaining = memoryview(data)
            while remaining:
                remaining = remaining[os.write(fd, remaining):]
    else: raise RuntimeError("PTY peer did not exit within the fixture deadline")

version = output("xcrun", "--sdk", "iphonesimulator", "--show-sdk-version")
runtime = "com.apple.CoreSimulator.SimRuntime.iOS-" + version.replace(".", "-")
device = output("xcrun", "simctl", "create", "CloudSSH trzsz Check", "com.apple.CoreSimulator.SimDeviceType.iPhone-17e", runtime)
fixture = bytes((i * 37 + 17) & 255 for i in range(96015))
try:
    run("xcrun","simctl","boot",device)
    run("xcrun","simctl","bootstatus",device,"-b",stdout=subprocess.DEVNULL)
    run("xcrun","simctl","install",device,str(app))
    container = pathlib.Path(output("xcrun", "simctl", "get_app_container", device, bundle, "data"))
    docs = container / "Documents"
    for mode in ("receive","send"):
        with tempfile.TemporaryDirectory(prefix="cloudssh-trzsz-peer-") as name:
            scratch = pathlib.Path(name)
            if mode == "receive": (scratch/"spike.bin").write_bytes(fixture)
            status = docs/"spike-status.txt"
            try: status.unlink()
            except FileNotFoundError: pass
            command = str(root / ("tsz" if mode == "receive" else "trz"))
            argument = str(scratch/"spike.bin" if mode == "receive" else scratch)
            with socket.socket() as listener:
                listener.bind(("127.0.0.1",0))
                listener.listen()
                listener.settimeout(8)
                run("xcrun","simctl","launch","--terminate-running-process",device,bundle,
                    str(listener.getsockname()[1]), mode, stdout=subprocess.DEVNULL)
                with listener.accept()[0] as peer:
                    pid, fd = pty.fork()
                    if pid == 0:
                        if native:
                            os.chdir(scratch)
                            os.environ["PATH"] = str(root) + os.pathsep + os.environ["PATH"]
                            os.environ["TERM"] = "xterm-256color"
                            os.environ.pop("ENV", None)
                            os.execv("/bin/sh", ["sh"])
                        os.execv(command, [command, "-B", "16K", "-t", "5", argument])
                    try: relay(fd, peer)
                    finally:
                        os.close(fd)
                        try: os.kill(pid, signal.SIGTERM)
                        except ProcessLookupError: pass
                        os.waitpid(pid,0)
            deadline = time.monotonic()+8
            while not status.is_file() and time.monotonic()<deadline: time.sleep(0.05)
            assert status.read_text() == "1", status.read_text()
            result = docs/"staging"/"spike.bin" if mode == "receive" else scratch/"spike.bin"
            assert result.read_bytes() == fixture, f"mismatched iOS bytes for {mode}"
            print(f"iOS {mode} matched {len(fixture)} bytes", flush=True)
finally:
    subprocess.run(["xcrun","simctl","shutdown",device], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    subprocess.run(["xcrun","simctl","delete",device], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
