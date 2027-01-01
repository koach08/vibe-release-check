"""Synthetic local Windows fixtures only; no real scan, network or admin changes."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import review

@unittest.skipUnless(sys.platform == "win32", "requires native Windows API")
class TestNativeWindows(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name).resolve()
        self.project = self.root / "project"
        self.project.mkdir()

    def tearDown(self):
        self.temp.cleanup()

    def test_native_handle_regular(self):
        file = self.project / "fixture.py"
        raw = b'secret="synthetic-only-value"\n'
        file.write_bytes(raw)
        self.assertTrue(review.windows_fixed_drive(self.project))
        self.assertEqual(review.read_bounded(self.project, file, 1024), raw)
        self.assertEqual(review.scan(str(self.project))["files_read"], 1)
        self.assertEqual(file.read_bytes(), raw)

    def test_native_handle_hardlink(self):
        file = self.project / "original.py"
        file.write_text("print('synthetic')")
        link = self.project / "linked.py"
        os.link(file, link)
        with self.assertRaises(ValueError):
            review.read_bounded(self.project, file, 1024)
        with self.assertRaises(ValueError):
            review.read_bounded(self.project, link, 1024)
        self.assertEqual(review.scan(str(self.project))["files_read"], 0)

    def test_native_junction_no_content_read(self):
        sibling = self.root / "sibling"
        sibling.mkdir()
        (sibling / "fixture.py").write_text('secret="synthetic-only-value"')
        junction = self.project / "junction"
        # cmd's built-in mklink is only used here, with fixed, generated fixture
        # paths. No production code runs it. Restrict shell metacharacters first.
        values = [str(junction), str(sibling)]
        self.assertFalse(any(c in v for v in values for c in '&|<>^%"!\r\n'))
        proc = subprocess.run([os.environ["ComSpec"], "/d", "/v:off", "/c", "mklink", "/J", *values],
                              capture_output=True, timeout=10, check=False)
        self.assertEqual(proc.returncode, 0, "synthetic NTFS junction creation failed")
        try:
            self.assertTrue(review.is_reparse(os.lstat(junction)))
            with self.assertRaises(ValueError):
                review.read_bounded(self.project, junction / "fixture.py", 1024)
            self.assertEqual(review.scan(str(self.project))["files_read"], 0)
        finally:
            junction.rmdir()  # removes only the synthetic junction, not its target
        self.assertTrue((sibling / "fixture.py").exists())

    def test_unc_device_and_ads_rejected_before_filesystem(self):
        # Deliberately fictional UNC name; assert lstat never called, so no
        # actual network lookup or Windows device interaction.
        for raw in [r"\\\\invalid.example\\synthetic", r"\\\\.\\PhysicalDrive0",
                    r"\\\\?\\C:\\synthetic", r"C:\\work\\file.py:stream"]:
            with patch("review.os.lstat") as probe:
                with self.assertRaises(ValueError):
                    review.validate_root(raw)
                probe.assert_not_called()

    def test_real_ads_path_rejected_without_read(self):
        base = self.project / "sample.py"
        base.write_text("print('synthetic')")
        ads = str(base) + ":test_stream"
        # Only a temp-file ADS, never a user file.
        with open(ads, "w", encoding="utf-8") as handle:
            handle.write("synthetic")
        with self.assertRaises(ValueError):
            review.read_bounded(self.project, Path(ads), 1024)
        self.assertEqual(review.scan(str(self.project))["files_read"], 1)

if __name__ == "__main__":
    unittest.main()
