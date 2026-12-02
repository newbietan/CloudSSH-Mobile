#!/usr/bin/env python3
"""Build and verify the SideStore source and checksum from the final unsigned IPA."""

import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path, PurePosixPath
import plistlib
import re
import subprocess
import tempfile
from zipfile import BadZipFile, ZipFile


SOURCE = "cloudssh-altstore.json"
SUMS = "SHA256SUMS.txt"
ICON = "iOS/CloudSSHMobile/Assets.xcassets/AppIcon.appiconset/AppIcon-1024.png"
BUNDLE_ID = "org.cloudssh.mobile.development"
SWIFT_SPAN = ("Frameworks", "libswiftCompatibilitySpan.dylib")
DATE_FORMAT = "%Y-%m-%dT%H:%M:%SZ"


def release_paths(repo, tag):
    if not re.fullmatch(r"[A-Za-z0-9-]+/[A-Za-z0-9_.-]+", repo) or repo.split("/")[1] in (".", ".."):
        raise ValueError("expected a GitHub owner/repository")
    match = re.fullmatch(r"ios-v((?:0|[1-9][0-9]*)(?:\.(?:0|[1-9][0-9]*)){2})", tag)
    if not match:
        raise ValueError("expected tag ios-vX.Y.Z")
    version = match[1]
    return version, f"CloudSSH-iOS-{version}-unsigned.ipa", f"https://raw.githubusercontent.com/{repo}/{tag}/{ICON}"


def app_info(ipa):
    with ZipFile(ipa) as archive:
        names = archive.namelist()
        apps = set()
        for name in names:
            parts = PurePosixPath(name).parts
            if (not parts or parts[0] != "Payload" or ".." in parts or "\\" in name
                    or (len(parts) > 1 and not parts[1].endswith(".app"))):
                raise ValueError(f"unexpected IPA path: {name}")
            if len(parts) > 1:
                apps.add(parts[1])
            nested = parts[2:]
            if nested != SWIFT_SPAN and any(
                part.endswith((".app", ".appex", ".framework", ".dylib", ".entitlements"))
                or part in ("embedded.mobileprovision", "_CodeSignature") for part in nested
            ):
                raise ValueError(f"unexpected code or signing data in IPA: {name}")
        if len(apps) != 1 or len(names) != len(set(names)):
            raise ValueError("expected one app and unique archive entries")
        app = f"Payload/{apps.pop()}"
        info = plistlib.loads(archive.read(f"{app}/Info.plist"))
        exe = info["CFBundleExecutable"]
        if not isinstance(exe, str) or not exe or "/" in exe or f"{app}/{exe}" not in names:
            raise ValueError("missing IPA executable")
        return info


def release_metadata(directory, repo, tag, date):
    if dt.datetime.strptime(date, DATE_FORMAT).strftime(DATE_FORMAT) != date:
        raise ValueError("expected a UTC timestamp in the source")
    version, name, icon = release_paths(repo, tag)
    ipa = directory / name
    info = app_info(ipa)
    if info["CFBundleIdentifier"] != BUNDLE_ID:
        raise ValueError("unexpected preview Bundle ID")
    if info.get("CFBundleSupportedPlatforms") != ["iPhoneOS"]:
        raise ValueError("not an iOS device app")
    if info["CFBundleShortVersionString"] != version:
        raise ValueError("IPA marketing version does not match the tag")
    build, min_os = info["CFBundleVersion"], info["MinimumOSVersion"]
    if not re.fullmatch(r"[1-9][0-9]*", build) or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){1,2}", min_os):
        raise ValueError("invalid IPA build number or iOS deployment target")
    privacy = {key: value for key, value in info.items() if key.endswith("UsageDescription")}
    if (not {"NSCameraUsageDescription", "NSLocalNetworkUsageDescription"} <= privacy.keys()
            or any(not isinstance(value, str) or not value.strip() for value in privacy.values())):
        raise ValueError("missing or invalid privacy permission descriptions")
    digest = hashlib.sha256()
    with ipa.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    sha = digest.hexdigest()
    source = {
        "name": "CloudSSH iOS Preview",
        "identifier": f"{BUNDLE_ID}.altstore",
        "iconURL": icon,
        "apps": [{
            "name": "CloudSSH",
            "bundleIdentifier": BUNDLE_ID,
            "developerName": "CloudSSH",
            "localizedDescription": "CloudSSH 原生 iPhone 开发预览；以自己的 Apple 账号签名并定期续签。",
            "iconURL": icon,
            # This distribution deliberately has no extensions or extra entitlements.
            "appPermissions": {"entitlements": [], "privacy": privacy},
            "versions": [{
                "version": version,
                "buildVersion": build,
                "date": date,
                "localizedDescription": "见本版 GitHub Release。",
                "downloadURL": f"https://github.com/{repo}/releases/download/{tag}/{name}",
                "size": ipa.stat().st_size,
                "sha256": sha,
                "minOSVersion": min_os,
            }],
        }],
        "news": [],
    }
    return source, f"{sha}  {name}\n"


def verify(directory, repo, tag):
    current = json.loads((directory / SOURCE).read_text(encoding="utf-8"))
    entry = current["apps"][0]["versions"][0]
    source, sums = release_metadata(directory, repo, tag, entry["date"])
    # Compare normalized JSON, not Python values (e.g. true and 1 must not compare equal).
    if json.dumps(current, sort_keys=True) != json.dumps(source, sort_keys=True):
        raise ValueError("SideStore source does not match the IPA or release URLs")
    if (directory / SUMS).read_bytes() != sums.encode("ascii"):
        raise ValueError("SHA256SUMS.txt does not match the IPA")
    print(f"Verified {tag}: build {entry['buildVersion']}, iOS {entry['minOSVersion']}+, "
          f"{entry['size']} bytes, SHA-256 {entry['sha256']}")


def generate(directory, repo, tag):
    paths = (directory / SOURCE, directory / SUMS)
    if any(path.exists() or path.is_symlink() for path in paths):
        raise ValueError("will not replace release metadata; use a fresh output directory")
    date = dt.datetime.now(dt.timezone.utc).strftime(DATE_FORMAT)
    source, sums = release_metadata(directory, repo, tag, date)
    for path, text in zip(paths, (json.dumps(source, ensure_ascii=False, indent=2) + "\n", sums)):
        with path.open("x", encoding="utf-8", newline="\n") as stream:
            stream.write(text)


def verify_public(repo, tag):
    _, name, icon = release_paths(repo, tag)
    base = f"https://github.com/{repo}/releases"
    with tempfile.TemporaryDirectory(prefix="cloudssh-ios-") as tmp:
        directory = Path(tmp)
        for filename, url in (
            (SOURCE, f"{base}/latest/download/{SOURCE}"),
            (name, f"{base}/download/{tag}/{name}"),
            (SUMS, f"{base}/download/{tag}/{SUMS}"),
            ("icon.png", icon),
        ):
            subprocess.run(["curl", "-q", "-fsSL", "--proto", "=https", "--proto-redir", "=https",
                            "--max-time", "300", "-o", str(directory / filename), url], check=True)
        with (directory / "icon.png").open("rb") as stream:
            if stream.read(8) != b"\x89PNG\r\n\x1a\n":
                raise ValueError("public icon is not a PNG")
        verify(directory, repo, tag)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    for command in ("generate", "verify", "verify-public"):
        operation = commands.add_parser(command)
        operation.add_argument("repo", help="GitHub owner/repository")
        operation.add_argument("tag", help="ios-vX.Y.Z")
        if command != "verify-public":
            operation.add_argument("directory", type=Path, help="directory containing the IPA and release assets")
    args = parser.parse_args()
    try:
        if args.command == "verify-public":
            verify_public(args.repo, args.tag)
        else:
            handler = generate if args.command == "generate" else verify
            handler(args.directory, args.repo, args.tag)
    except (OSError, ValueError, TypeError, KeyError, IndexError, BadZipFile, subprocess.CalledProcessError) as exc:
        parser.exit(1, f"iOS release: {exc}\n")


if __name__ == "__main__":
    main()
