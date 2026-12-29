"""Offline fixtures. No credentials, remote calls or published releases."""
import argparse
import json
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

release = runpy.run_path(str(Path(__file__).with_name("finalize-release.py")))


class DraftTest(unittest.TestCase):
    def setUp(self):
        td = tempfile.TemporaryDirectory()
        self.addCleanup(td.cleanup)
        self.dir = Path(td.name)
        self.files = {"signed.zip": b"trusted"}
        self.a = argparse.Namespace(gh="fake-gh", tag="v1.2.3", version="1.2.3",
                                    action="verify-draft", work=self.dir, confirm_tag=None)
        self.draft = True
        self.calls = []
        self.asset = self.dir / "signed.zip"
        self.asset.write_bytes(b"trusted")
        self.digests = {"signed.zip": release["sha"](self.asset)}

    def fake(self, args):
        action = args[2]
        self.calls.append(action)
        if action == "view":
            return json.dumps(dict(isDraft=self.draft, tagName=self.a.tag,
                                   assets=[{"name": n} for n in self.files])).encode()
        if action == "download":
            for name, data in self.files.items():
                (Path(args[args.index("--dir")+1])/name).write_bytes(data)
        if action == "delete-asset":
            del self.files[args[6]]
        if action == "edit":
            self.assertIn("--draft=false", args)
            self.assertIn("--prerelease=false", args)
        return b""

    def invoke(self):
        with patch("subprocess.check_output", self.fake):
            release["remote"](self.a, self.digests)

    def test_corrupt_remote(self):
        self.files["signed.zip"] = b"damaged"
        self.a.action, self.a.confirm_tag = "publish", self.a.tag
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertNotIn("edit", self.calls)

    def test_upload_is_not_publish(self):
        self.files[release["UNSIGNED"]] = b"temporary"
        self.a.action = "upload-draft"
        self.invoke()
        self.assertIn("upload", self.calls)
        self.assertNotIn("edit", self.calls)
        self.assertNotIn(release["UNSIGNED"], self.files)

    def test_reject_non_draft_and_extra_assets(self):
        self.a.action = "upload-draft"
        self.draft = False
        with self.assertRaises(ValueError):
            self.invoke()
        self.draft = True
        self.files["unexpected"] = b"other"
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertNotIn("upload", self.calls)

    def test_requires_explicit_confirmation(self):
        self.a.action = "publish"
        with self.assertRaises(ValueError):
            self.invoke()
        self.assertNotIn("edit", self.calls)
        self.a.confirm_tag = self.a.tag
        self.invoke()
        self.assertEqual(self.calls.count("edit"), 1)

    def test_wrong_arch(self):
        self.asset.write_bytes(b"\x7fELF\x02\x01" + bytes(12) + b"\xb7\x00")
        with self.assertRaises(ValueError):
            release["check_binary"](self.asset, "linux", "amd64", "1.2.3")


if __name__ == "__main__":
    unittest.main()
