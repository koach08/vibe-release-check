import os
from pathlib import Path
import tempfile
import unittest
import review
from mail_review import examine, inspect

class ReviewTests(unittest.TestCase):
    def test_windows_paths(self):
        for p in [r"C:\\work\\project", r"D:\\test\\file.txt"]:
            self.assertTrue(review.win_path_is_local(p))
        for p in [r"\\\\server\\share",r"\\\\?\\C:\\work",r"\\\\.\\PhysicalDrive0", r"C:\\x\\a:stream",r"C:\\x\\CON.txt",r"C:\\x\\LPT1",r"C:\\x\\..\\a",r"C:\\x\\foo.",r"C:relative"]:
            self.assertFalse(review.win_path_is_local(p),p)
    def test_reparse(self):
        class Fake: st_file_attributes = 0x400
        self.assertTrue(review.is_reparse(Fake()))
    def test_scan_privacy_limits(self):
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp).resolve()
            secret="mocksecret-123456789"
            (p/"a.py").write_text(f'api_key="{secret}"')
            (p/"schema.sql").write_text("alter table a disable row level security;")
            (p/".env").write_text('secret="should-not-be-read-123"')
            (p/"sk-abcdef0123456789.py").write_text(f'api_key="{secret}"')
            (p/"big.py").write_bytes(b"a"*(review.MAX_BYTES+1))
            (p/"binary.py").write_bytes(b"\x00")
            symlink_created = True
            try:
                os.symlink(p/"a.py",p/"link.py")
            except OSError:
                if os.name != "nt": raise
                symlink_created = False  # normal Windows accounts may lack this privilege
            os.link(p/"a.py",p/"hard.py")
            r=review.scan(str(p),include_paths=True)
            self.assertNotIn(secret,str(r)); self.assertNotIn(str(p),str(r))
            self.assertNotIn("sk-abcdef0123456789",str(r)); self.assertIn("[redacted]",str(r))
            self.assertEqual({f["rule"] for f in r["findings"]},{"rls_disabled","credential_literal","environment_file_present_not_read"})
            self.assertEqual(r["files_read"],3)
            self.assertGreaterEqual(r["skipped"],4 if symlink_created else 3)
            self.assertNotIn("schema.sql",str(review.scan(str(p))))
    def test_broad_refusal(self):
        with self.assertRaises(ValueError): review.validate_root(str(Path.home()))
    def test_mail_synthetic(self):
        raw=b"From: a@example.com\r\nReply-To: b@example.org\r\nAuthentication-Results: fake spf=fail\r\n\r\nhttp://site.example/test"
        r=examine(raw)
        self.assertEqual(len(r["alerts"]),3)
        self.assertNotIn("example",str(r))
        with self.assertRaises(ValueError): examine(b"x"*(256*1024+1))
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp).resolve()/"test.eml"
            p.write_bytes(raw)
            self.assertEqual(inspect(str(p)),r)
    def test_non_mutation(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp).resolve()
            f=p/"a.py"; f.write_text('secret="synthetic-only-value"')
            before=f.read_bytes(); review.scan(str(p))
            self.assertEqual(f.read_bytes(),before)

if __name__ == "__main__":
    unittest.main()
