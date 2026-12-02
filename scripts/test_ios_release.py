import contextlib
import hashlib
import io
import json
from pathlib import Path
import plistlib
import tempfile
import unittest
from zipfile import ZipFile

from ios_release import BUNDLE_ID, SOURCE, SUMS, generate, release_paths, verify


class IOSReleaseTests(unittest.TestCase):
    repo = "newbietan/CloudSSH-Mobile"
    tag = "ios-v0.1.0"
    plist = {
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleSupportedPlatforms": ["iPhoneOS"],
        "CFBundleExecutable": "CloudSSHMobile",
        "CFBundleShortVersionString": "0.1.0",
        "CFBundleVersion": "1",
        "MinimumOSVersion": "17.0",
        "NSCameraUsageDescription": "Pair with CloudSSH.",
        "NSLocalNetworkUsageDescription": "Connect to a local SSH host.",
    }

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.ipa = self.directory / "CloudSSH-iOS-0.1.0-unsigned.ipa"
        self.source = self.directory / SOURCE

    def write_ipa(self, extra=None, **overrides):
        with ZipFile(self.ipa, "w") as archive:
            archive.writestr("Payload/CloudSSH.app/Info.plist", plistlib.dumps({**self.plist, **overrides}))
            archive.writestr("Payload/CloudSSH.app/CloudSSHMobile", b"fixture executable")
            if extra:
                archive.writestr(extra, b"fixture file")

    def generate(self):
        generate(self.directory, self.repo, self.tag)

    def verify(self):
        with contextlib.redirect_stdout(io.StringIO()):
            verify(self.directory, self.repo, self.tag)

    def test_metadata_is_from_final_ipa(self):
        self.write_ipa(extra="Payload/CloudSSH.app/Frameworks/libswiftCompatibilitySpan.dylib",
                       CFBundleVersion="42", MinimumOSVersion="18.1")
        self.generate()
        self.verify()
        source = json.loads(self.source.read_text(encoding="utf-8"))
        app = source["apps"][0]
        entry = app["versions"][0]
        sha = hashlib.sha256(self.ipa.read_bytes()).hexdigest()
        self.assertEqual(entry["sha256"], sha)
        self.assertEqual(entry["size"], self.ipa.stat().st_size)
        self.assertEqual(entry["buildVersion"], "42")
        self.assertEqual(entry["minOSVersion"], "18.1")
        self.assertEqual(entry["downloadURL"],
                         f"https://github.com/{self.repo}/releases/download/{self.tag}/{self.ipa.name}")
        self.assertIn(f"/{self.repo}/{self.tag}/", source["iconURL"])
        self.assertEqual(app["appPermissions"]["privacy"]["NSCameraUsageDescription"], "Pair with CloudSSH.")
        self.assertEqual((self.directory / SUMS).read_text(), f"{sha}  {self.ipa.name}\n")

    def test_invalid_fixtures_do_not_emit_release_metadata(self):
        for kwargs in ({"CFBundleShortVersionString": "0.1.1"}, {"CFBundleIdentifier": "org.example.app"},
                       {"CFBundleSupportedPlatforms": ["iPhoneSimulator"]}, {"NSCameraUsageDescription": ""},
                       {"extra": "Payload/Other.app"}, {"extra": "Payload/CloudSSH.app/embedded.mobileprovision"},
                       {"extra": "Payload/CloudSSH.app/PlugIns/Extra.appex/Info.plist"},
                       {"extra": "Payload/CloudSSH.app/Frameworks/Unknown.dylib"}):
            with self.subTest(kwargs=kwargs):
                self.write_ipa(**kwargs)
                with self.assertRaises(ValueError):
                    self.generate()
                self.assertFalse(self.source.exists())

    def test_modified_ipa_detected(self):
        self.write_ipa()
        self.generate()
        self.write_ipa(CFBundleVersion="2")
        with self.assertRaises(ValueError):
            self.verify()

    def test_latest_url_is_rejected_and_metadata_not_overwritten(self):
        self.write_ipa()
        self.generate()
        with self.assertRaises(ValueError):
            self.generate()
        source = json.loads(self.source.read_text(encoding="utf-8"))
        source["apps"][0]["versions"][0]["downloadURL"] = f"https://github.com/{self.repo}/releases/latest/download/{self.ipa.name}"
        self.source.write_text(json.dumps(source), encoding="utf-8")
        with self.assertRaises(ValueError):
            self.verify()

    def test_requires_a_release_tag_and_valid_repo(self):
        for repo, tag in ((self.repo, "ios-v0.1.0-beta"), (self.repo, "ios-v00.1.0"), ("https://example.org", self.tag)):
            with self.subTest(repo=repo, tag=tag), self.assertRaises(ValueError):
                release_paths(repo, tag)


if __name__ == "__main__":
    unittest.main()
